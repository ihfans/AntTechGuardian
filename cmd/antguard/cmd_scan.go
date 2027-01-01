// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/policy"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// maxListedGaps is how many coverage gaps the text summary lists before
// pointing to --verbose or the JSON output.
const maxListedGaps = 20

// scanFlags are the flags of "antguard scan".
type scanFlags struct {
	output       string
	allowPartial bool
	dbPath       string
}

func registerScanCmd(a *app, root *cobra.Command) {
	var f scanFlags
	cmd := &cobra.Command{
		Use:     "scan [path]",
		Short:   a.loc.T("scan_short"),
		Long:    a.loc.T("scan_long"),
		Example: "  antguard scan\n  antguard scan ./project --output json\n  antguard scan --allow-partial",
		Args:    a.maxOneArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "."
			if len(args) == 1 {
				target = args[0]
			}
			return a.runScan(cmd.Context(), cmd.OutOrStdout(), target, f, scanner.Options{AllowPartial: f.allowPartial})
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&f.output, "output", "o", outputText, a.loc.T("scan_flag_output"))
	fl.BoolVar(&f.allowPartial, "allow-partial", false, a.loc.T("scan_flag_allow_partial"))
	fl.StringVar(&f.dbPath, "db-path", "", a.loc.T("db_flag_db_path"))
	fl.BoolVar(&a.flags.registryLookup, registryLookupFlag, false, a.loc.T("lookup_flag"))
	_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(
		[]cobra.Completion{outputText, outputJSON}, cobra.ShellCompDirectiveNoFileComp))
	root.AddCommand(cmd)
}

// maxOneArg accepts at most one positional argument.
func (a *app) maxOneArg(cmd *cobra.Command, args []string) error {
	if len(args) <= 1 {
		return nil
	}
	return newUsageError(cmd.CommandPath(), a.loc.T("err_too_many_args", map[string]any{
		"Command": cmd.CommandPath(),
		"Max":     1,
		"Args":    strings.Join(args, " "),
	}))
}

// runScan scans target and writes the report to w. The returned error
// carries the exit code: nil for a complete scan (or an accepted partial
// one), an [exitcode.Error] with the highest-priority reason otherwise.
func (a *app) runScan(ctx context.Context, w io.Writer, target string, f scanFlags, opts scanner.Options) error {
	if f.output != outputText && f.output != outputJSON {
		return newUsageError("antguard scan", a.loc.T("err_invalid_output", map[string]any{
			"Value":     fmt.Sprintf("%q", f.output),
			"Supported": outputText + ", " + outputJSON,
		}))
	}
	if err := a.checkPolicy(); err != nil {
		return err
	}
	if err := a.allowLookup("antguard scan"); err != nil {
		return err
	}
	started := clock()
	progress := a.startProgress(ctx)
	opts.Progress = &progress.files
	defer a.status.Stop() // Before any error is printed.
	res, err := a.scanTarget(ctx, "antguard scan", target, opts)
	if err != nil {
		return err
	}

	progress.packages.Store(int64(res.Graph.Len()))
	mo, err := a.matchScan(ctx, res, f.dbPath)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if mo.cooldown == nil {
		// Matching did not get as far as an open database.
		if err := a.scanCooldown(ctx, res, mo, nil); err != nil {
			return err
		}
	}
	if mo.cooldown.saveLookup != nil {
		mo.cooldown.saveLookup()
	}
	if mo.result != nil {
		a.logger.Info("matching finished", "packages", mo.result.Packages, "advisories", mo.result.Advisories,
			"findings", len(mo.result.Findings), "undetermined", len(mo.result.Undetermined))
	}

	progress.checking.Store(true)
	now := clock()
	integrity, err := a.checkIntegrity(res, now)
	if err != nil {
		return err
	}
	confusion, err := a.checkConfusion(res, now)
	if err != nil {
		return err
	}
	hardening, err := a.checkHardening(ctx, target, res, mo, now)
	if err != nil {
		return err
	}
	pol, err := a.evaluatePolicy(ctx, mo, slices.Concat(integrity.Findings, confusion.Findings, hardening.Findings), now)
	if err != nil {
		return err
	}
	reasons := domain.SortExitReasons(slices.Concat(res.ExitReasons(now), mo.reasons, mo.cooldown.reasons, pol.result.ExitReasons()))
	var exit exitcode.Result
	exit.AddExitReasons(reasons)
	rep := newScanReport(target, res, &exit, a.cfg.Scope.AcknowledgeUnsupported, now)
	rep.ConfigWarnings = a.configWarnings()
	rep.addMatch(mo)
	if rep.Mirrors, err = a.newMirrorReport(res, mo.sources); err != nil {
		return err
	}
	rep.Archives = newArchivesReport(mo)
	rep.Cooldown = newCooldownReport(mo.cooldown, pol)
	rep.Integrity = newIntegrityReport(integrity)
	rep.Confusion = newConfusionReport(confusion)
	rep.Hardening = newHardeningReport(hardening)
	rep.Policy = a.newPolicyReport(pol, exit.Code())
	rep.addFindings(res.Graph, mo, integrity.Findings, confusion.Findings, hardening.Findings, pol)
	rep.Packages = inventoryJSON(res, mo)
	if err := a.setCommands(target, res, mo.remediation); err != nil {
		return err
	}
	rep.Remediations = []scanRemediation{}
	if mo.result != nil {
		rep.Remediations = remediationsJSON(mo, mo.result.Findings)
	}
	if rep.Compromise, err = a.scanCompromise(ctx, target, res, mo); err != nil {
		return err
	}

	rep.Scan = scanTimes{StartedAt: started.UTC(), FinishedAt: clock().UTC()}

	a.status.Stop() // The report may go to the same terminal.
	switch f.output {
	case outputJSON:
		a.hideLocalPaths(&rep, target, mo.db.Path)
		if err := writeSafeJSON(w, rep); err != nil {
			return err
		}
	default:
		if err := a.writeScanText(w, rep, res); err != nil {
			return err
		}
	}
	if len(reasons) == 0 {
		return nil
	}
	// SortExitReasons puts the highest-priority reason first, so its exit
	// code is the exit code of the run.
	key := "scan_err_incomplete"
	if rep.Summary.ParseErrors > 0 {
		key = "scan_err_parse"
	}
	switch reasons[0].Code {
	case domain.ReasonScopeEmpty:
		key = "exclude_err_scope_empty"
	case domain.ReasonPolicyFail:
		key = "policy_err_failed"
		if policyRules(rep.Policy, domain.PolicyFail) == policy.RuleReleaseCooldown {
			key = "cooldown_err_violations"
		}
	case domain.ReasonDBMissing, domain.ReasonDBStale:
		key = "scan_err_database"
	case domain.ReasonMatchIncomplete:
		key = "scan_err_undetermined"
	}
	text := a.loc.T
	if key == "scan_err_database" {
		text = a.updateText
	}
	return exitcode.New(reasons[0].Code, fmt.Errorf("%s", text(key, map[string]any{
		"Code":  int(exit.Code()),
		"Count": len(reasons),
		"Files": rep.Summary.ParseErrors,
		"Rules": policyRules(rep.Policy, domain.PolicyFail),
	})))
}

// scanTarget scans the directory target, relative to the working
// directory, with the acknowledgements of the configuration applied. A
// target that is missing or not a directory is a usage error of the
// command cmdPath.
func (a *app) scanTarget(ctx context.Context, cmdPath, target string, opts scanner.Options) (*scanner.Result, error) {
	dir := a.targetDir(target)
	start := time.Now()
	acks, err := a.scanAcknowledgements(start)
	if err != nil {
		return nil, err
	}
	opts.Acknowledgements = acks
	opts.Now = clock()
	if opts.Exclusions, err = a.scanExclusions(opts.Now); err != nil {
		return nil, err
	}
	a.logger.Info("scan started", "target", target, "allow_partial", opts.AllowPartial,
		"acknowledgements", len(acks), "exclusions", len(opts.Exclusions))
	res, err := scanner.Scan(ctx, dir, opts)
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, fs.ErrNotExist):
		return nil, newUsageError(cmdPath, a.loc.T("scan_err_not_found", map[string]any{"Path": quote(target)}))
	case errors.Is(err, scanner.ErrNotDirectory):
		return nil, newUsageError(cmdPath, a.loc.T("scan_err_not_directory", map[string]any{"Path": quote(target)}))
	default:
		return nil, exitcode.New(domain.ReasonScanError, fmt.Errorf("%s", a.loc.T("scan_err_failed", map[string]any{
			"Path": quote(target), "Error": err.Error(),
		})))
	}
	a.warnUnusedConfig(target)
	a.logger.Info("scan finished", "files", len(res.Coverage.Files), "skipped", len(res.Skipped),
		"packages", res.Graph.Len(), "duration", time.Since(start).Round(time.Millisecond))
	return res, nil
}

// scanAcknowledgements returns the acknowledged unsupported files of the
// configuration, keyed by path. An acknowledgement that expires more than
// [config.MaxAcknowledgementTerm] after now is a configuration error: a
// gap accepted for longer would stop being reviewed.
func (a *app) scanAcknowledgements(now time.Time) (map[string]domain.Acknowledgement, error) {
	entries := a.cfg.Scope.AcknowledgeUnsupported
	if len(entries) == 0 {
		return nil, nil
	}
	out := make(map[string]domain.Acknowledgement, len(entries))
	for _, e := range entries {
		if e.Expires.Sub(now) > config.MaxAcknowledgementTerm {
			return nil, exitcode.New(domain.ReasonConfigInvalid, fmt.Errorf("%s", a.loc.T("scan_err_ack_term", map[string]any{
				"Path":    quote(e.Path),
				"Expires": formatExpiry(e.Expires),
				"Days":    int(config.MaxAcknowledgementTerm / (24 * time.Hour)),
			})))
		}
		out[e.Path] = domain.Acknowledgement{Reason: e.Reason, Expires: e.Expires}
	}
	return out, nil
}

// formatExpiry shows an expiry as a date when it is midnight UTC, the
// form a date in the configuration file takes, and as an RFC 3339 time
// otherwise.
func formatExpiry(t time.Time) string {
	t = t.UTC()
	if t.Equal(t.Truncate(24 * time.Hour)) {
		return t.Format(time.DateOnly)
	}
	return t.Format(time.RFC3339)
}

// Statuses of an acknowledgement in the scan report.
const (
	// ackApplied: the file is unsupported and the acknowledgement has not
	// expired, so the gap is accepted.
	ackApplied = "applied"
	// ackExpired: the file is unsupported but the acknowledgement expired,
	// so the gap fails the scan again.
	ackExpired = "expired"
	// ackParseError: the file failed to parse, which cannot be
	// acknowledged.
	ackParseError = "parse_error"
	// ackScanned: the file was parsed; the acknowledgement is not needed.
	ackScanned = "scanned"
	// ackNotFound: no candidate file has this path.
	ackNotFound = "not_found"
	// ackExcluded: scope.exclude leaves the path out of the scan.
	ackExcluded = "excluded"
)

// scanSchemaVersion is the version of the JSON report. The major number
// names the schema file api/scan-report.v1.schema.json and changes when a
// field is removed, renamed or changes meaning; the minor number changes
// when a field or a value is added.
const scanSchemaVersion = "1.4"

// scanReport is the JSON form of "antguard scan". Field names are stable
// and never translated. The published schema in api/ describes every field;
// a change here needs the same change there.
type scanReport struct {
	SchemaVersion string           `json:"schema_version"`
	Tool          scanTool         `json:"tool"`
	Project       scanProject      `json:"project"`
	Target        string           `json:"target"`
	Scan          scanTimes        `json:"scan"`
	Summary       scanSummary      `json:"summary"`
	Coverage      scanCoverage     `json:"coverage"`
	Skipped       []scanSkipped    `json:"skipped"`
	Unresolved    []scanUnresolved `json:"unresolved"`
	// Acknowledgements lists every scope.acknowledge_unsupported entry
	// with its outcome, in configuration order.
	Acknowledgements []scanAck `json:"acknowledgements"`
	// Exclusions lists every scope.exclude entry with what it left out, in
	// configuration order; absent when there are none.
	Exclusions []scanExclusion `json:"exclusions,omitempty"`
	// Mirrors lists every public_mirrors entry; absent when there are none.
	Mirrors []scanMirror `json:"public_mirrors,omitempty"`
	// ConfigWarnings lists the settings that have no effect; absent when
	// there are none.
	ConfigWarnings []configWarning `json:"config_warnings,omitempty"`
	// Database describes the vulnerability database the scan used.
	Database scanDatabase `json:"database"`
	// Packages is the inventory of the scan, sorted by Package URL.
	Packages []scanInventoryPackage `json:"packages"`
	// Findings are the findings of every check, most urgent first. Those
	// without a risk assessment come last.
	Findings []scanFinding `json:"findings"`
	// Remediations suggest an upgrade for every package with an advisory
	// finding, or say why there is none.
	Remediations []scanRemediation `json:"remediations"`
	// Undetermined lists advisories for which the scan could not decide
	// whether the installed version is affected (exit code 3).
	Undetermined []scanUndetermined `json:"undetermined"`
	// SetAside lists the advisories that do not affect the installed version
	// by their release ranges and also have a git range, which was not
	// evaluated.
	SetAside []scanSetAside `json:"git_ranges_set_aside"`
	// NotChecked lists dependencies whose advisories are open: the version
	// is not known, or the package is not from the public registry.
	NotChecked []scanNotChecked `json:"not_checked"`
	// NotMatched lists packages of ecosystems that are not matched with
	// advisories: container image references.
	NotMatched []scanNotMatched `json:"not_matched"`
	// unnamedActions counts the GitHub Actions without a version to compare
	// that no advisory names. Packages lists them with Compared false.
	unnamedActions int
	// Archives is the comparison of package hashes with the malicious package
	// files that advisories record.
	Archives scanArchives `json:"package_hashes"`
	// Cooldown is the outcome of the release cooldown.
	Cooldown scanCooldownReport `json:"release_cooldown"`
	// Integrity is the result of the lockfile integrity rules.
	Integrity scanIntegrity `json:"lockfile_integrity"`
	// Confusion is the result of the dependency confusion rules.
	Confusion scanConfusion `json:"dependency_confusion"`
	// Hardening is the result of the CI hardening rules.
	Hardening scanHardening `json:"ci_hardening"`
	// Compromise is what to do about malicious packages; absent when none
	// was found.
	Compromise *scanCompromise `json:"compromise,omitempty"`
	// Policy is the policy evaluated over the findings of every check.
	Policy      scanPolicy           `json:"policy"`
	Exit        exitcode.Summary     `json:"exit"`
	Attribution attribution.Metadata `json:"attribution"`
}

// scanTool identifies the program that wrote a report, with the attribution
// that machine-readable formats carry in their tool metadata.
type scanTool struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Commit       string `json:"commit,omitempty"`
	Organization string `json:"organization"`
	URL          string `json:"url"`
}

// scanProject identifies what was scanned without naming where it is on the
// disk.
type scanProject struct {
	// Name is the name of the scanned directory.
	Name string `json:"name"`
}

type scanTimes struct {
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
}

type scanSummary struct {
	Files       int `json:"files"`
	Scanned     int `json:"scanned"`
	Unsupported int `json:"unsupported"`
	ParseErrors int `json:"parse_errors"`
	// Gaps counts every coverage gap, also those accepted with
	// --allow-partial (every gap except ParseErrors).
	Gaps       int `json:"gaps"`
	Packages   int `json:"packages"`
	Direct     int `json:"direct"`
	Transitive int `json:"transitive"`
	// Unresolved counts declared dependencies whose version the scanned
	// files do not determine (low confidence).
	Unresolved int `json:"unresolved"`
	// Acknowledged counts the gaps accepted by an acknowledgement that has
	// not expired. They are included in Gaps.
	Acknowledged int `json:"acknowledged"`
	// Excluded counts the manifests and lockfiles that scope.exclude left
	// out. They are in none of the counts above.
	Excluded int `json:"excluded,omitempty"`
	// Compared counts the packages compared with the database by version.
	Compared int `json:"compared"`
	// Advisories counts the advisory records that were evaluated.
	Advisories int `json:"advisories"`
	// Undetermined counts advisories that could not be decided.
	Undetermined int `json:"undetermined"`
	// SetAside counts the advisories in git_ranges_set_aside, once per
	// package version.
	SetAside int `json:"git_ranges_set_aside"`
	// NotChecked counts the entries of not_checked.
	NotChecked int `json:"not_checked"`
	// NotMatched counts packages of ecosystems without advisory data.
	NotMatched int `json:"not_matched"`
	// Findings counts the findings of every check.
	Findings int `json:"findings"`
	// ByRisk counts the findings per risk level, with every level present.
	// Unrated counts those without a risk assessment (release cooldown).
	ByRisk  map[string]int `json:"by_risk"`
	Unrated int            `json:"unrated"`
	// ByAction counts the findings per policy action.
	ByAction map[string]int `json:"by_action"`
	// ByCheck counts the findings per check. A check that did not run is
	// null, never 0.
	ByCheck map[string]*int `json:"by_check"`
	// The following counts are null when they were not checked: without a
	// database, and for the KEV counts without a KEV catalog.
	Malicious           *int `json:"malicious"`
	Vulnerabilities     *int `json:"vulnerabilities"`
	FixAvailable        *int `json:"fix_available"`
	Exploited           *int `json:"exploited"`
	ExploitedRansomware *int `json:"exploited_ransomware"`
}

// scanAck is one scope.acknowledge_unsupported entry and its outcome.
type scanAck struct {
	Path    string `json:"path"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
	// Status is applied, expired, parse_error, scanned, not_found or
	// excluded.
	Status string `json:"status"`
}

// scanFileAck is the acknowledgement attached to an unsupported file.
type scanFileAck struct {
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
	Expired bool   `json:"expired"`
}

// scanUnresolved is a declared dependency without a determined version.
type scanUnresolved struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name,omitempty"`
	Specifier string `json:"specifier,omitempty"`
	Kind      string `json:"kind"`
	Source    string `json:"source,omitempty"`
	Editable  bool   `json:"editable,omitempty"`
	Marker    string `json:"marker,omitempty"`
	Path      string `json:"path"`
	Line      int    `json:"line,omitempty"`
	// Confidence is always "low": nothing derived from an unresolved
	// dependency can be more certain than its unknown version.
	Confidence string `json:"confidence"`
}

type scanCoverage struct {
	Complete     bool       `json:"complete"`
	AllowPartial bool       `json:"allow_partial"`
	Files        []scanFile `json:"files"`
}

type scanFile struct {
	Path      string `json:"path"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	// Acknowledgement is set on an unsupported file the user accepted.
	Acknowledgement *scanFileAck `json:"acknowledgement,omitempty"`
}

type scanSkipped struct {
	Path       string `json:"path"`
	Reason     string `json:"reason"`
	Incomplete bool   `json:"incomplete"`
	Detail     string `json:"detail,omitempty"`
}

func newScanTool() scanTool {
	b := buildinfo.Get()
	return scanTool{
		Name: "AntTechGuardian", Version: b.Version, Commit: b.Commit,
		Organization: attribution.Organization, URL: attribution.URL,
	}
}

func newScanReport(target string, res *scanner.Result, exit *exitcode.Result, acks []config.Acknowledgement, now time.Time) scanReport {
	cov := res.Coverage
	rep := scanReport{
		SchemaVersion: scanSchemaVersion,
		Tool:          newScanTool(),
		Target:        target,
		Summary: scanSummary{
			Files:       len(cov.Files),
			Scanned:     cov.Count(domain.FileScanned),
			Unsupported: cov.Count(domain.FileUnsupported),
			ParseErrors: cov.Count(domain.FileParseError),
			Gaps:        res.Gaps(),
			Packages:    res.Graph.Len(),
		},
		Coverage: scanCoverage{
			Complete:     cov.Complete(now) && res.Gaps() == 0 && !res.ExclusionsApplied(),
			AllowPartial: cov.AllowPartial,
			Files:        []scanFile{},
		},
		Skipped:          []scanSkipped{},
		Unresolved:       []scanUnresolved{},
		Acknowledgements: []scanAck{},
		Exclusions:       newExclusionReport(res),
		Exit:             exit.Summary(),
		Attribution:      attribution.Meta(),
	}
	rep.Summary.Excluded = countExcluded(rep.Exclusions)
	for _, n := range res.Graph.Nodes() {
		switch n.Package.Relationship {
		case domain.RelationshipDirect:
			rep.Summary.Direct++
		case domain.RelationshipTransitive:
			rep.Summary.Transitive++
		}
	}
	byPath := make(map[string]domain.FileStatus, len(cov.Files))
	for _, f := range cov.Files {
		byPath[f.Path] = f.Status
		sf := scanFile{Path: f.Path, Ecosystem: string(f.Ecosystem), Status: string(f.Status), Detail: f.Detail}
		if a := f.Acknowledgement; a != nil {
			expired := !now.Before(a.Expires)
			sf.Acknowledgement = &scanFileAck{Reason: a.Reason, Expires: a.Expires.UTC().Format(time.RFC3339), Expired: expired}
			if !expired {
				rep.Summary.Acknowledged++
			}
		}
		rep.Coverage.Files = append(rep.Coverage.Files, sf)
	}
	for _, a := range acks {
		st := ackNotFound
		switch byPath[a.Path] {
		case domain.FileUnsupported:
			st = ackApplied
			if !now.Before(a.Expires) {
				st = ackExpired
			}
		case domain.FileParseError:
			st = ackParseError
		case domain.FileScanned:
			st = ackScanned
		case "":
			if res.Excluded(a.Path) {
				st = ackExcluded
			}
		}
		rep.Acknowledgements = append(rep.Acknowledgements, scanAck{
			Path: a.Path, Reason: a.Reason, Expires: a.Expires.UTC().Format(time.RFC3339), Status: st,
		})
	}
	for _, s := range res.Skipped {
		rep.Skipped = append(rep.Skipped, scanSkipped{
			Path: s.Path, Reason: string(s.Reason), Incomplete: s.Reason.Incomplete(), Detail: s.Detail,
		})
	}
	for _, q := range res.Unresolved() {
		rep.Unresolved = append(rep.Unresolved, scanUnresolved{
			Ecosystem: string(q.Ecosystem), Name: q.Name, Specifier: q.Specifier, Kind: string(q.Kind),
			Source: q.Source, Editable: q.Editable, Marker: q.Marker,
			Path: q.Location.Path, Line: q.Location.Line, Confidence: domain.ConfidenceLow.String(),
		})
	}
	rep.Summary.Unresolved = len(rep.Unresolved)
	return rep
}

// quote returns s unchanged when it is printable, and as a Go quoted
// string otherwise, so file names from the scanned directory cannot inject
// terminal control sequences.
func quote(s string) string {
	if !utf8.ValidString(s) || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return strconv.Quote(s)
	}
	return s
}
