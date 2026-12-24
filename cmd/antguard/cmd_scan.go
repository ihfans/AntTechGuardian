// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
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
	res, err := a.scanTarget(ctx, "antguard scan", target, opts)
	if err != nil {
		return err
	}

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
	if mo.result != nil {
		a.logger.Info("matching finished", "packages", mo.result.Packages, "advisories", mo.result.Advisories,
			"findings", len(mo.result.Findings), "undetermined", len(mo.result.Undetermined))
	}

	now := clock()
	integrity, err := a.checkIntegrity(res, now)
	if err != nil {
		return err
	}
	confusion, err := a.checkConfusion(res, now)
	if err != nil {
		return err
	}
	pol, err := a.evaluatePolicy(ctx, mo, slices.Concat(integrity.Findings, confusion.Findings), now)
	if err != nil {
		return err
	}
	reasons := domain.SortExitReasons(slices.Concat(res.ExitReasons(now), mo.reasons, mo.cooldown.reasons, pol.result.ExitReasons()))
	var exit exitcode.Result
	exit.AddExitReasons(reasons)
	rep := newScanReport(target, res, &exit, a.cfg.Scope.AcknowledgeUnsupported, now)
	rep.addMatch(mo, pol)
	rep.Cooldown = newCooldownReport(mo.cooldown, pol)
	rep.Integrity = newIntegrityReport(integrity, pol)
	rep.Confusion = newConfusionReport(confusion, pol)
	rep.Policy = a.newPolicyReport(pol, exit.Code())
	if rep.Compromise, err = a.scanCompromise(ctx, target, mo); err != nil {
		return err
	}

	switch f.output {
	case outputJSON:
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
	return exitcode.New(reasons[0].Code, fmt.Errorf("%s", a.loc.T(key, map[string]any{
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
	dir := target
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(a.inv.workdir, dir)
	}
	start := time.Now()
	acks, err := a.scanAcknowledgements(start)
	if err != nil {
		return nil, err
	}
	opts.Acknowledgements = acks
	a.logger.Info("scan started", "target", target, "allow_partial", opts.AllowPartial,
		"acknowledgements", len(acks))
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
)

// scanReport is the JSON form of "antguard scan". Field names are stable
// and never translated.
type scanReport struct {
	Tool       scanTool         `json:"tool"`
	Target     string           `json:"target"`
	Summary    scanSummary      `json:"summary"`
	Coverage   scanCoverage     `json:"coverage"`
	Skipped    []scanSkipped    `json:"skipped"`
	Unresolved []scanUnresolved `json:"unresolved"`
	// Acknowledgements lists every scope.acknowledge_unsupported entry
	// with its outcome, in configuration order.
	Acknowledgements []scanAck `json:"acknowledgements"`
	// Database describes the vulnerability database the scan used.
	Database scanDatabase `json:"database"`
	// Findings are the packages affected by an advisory, sorted by ID.
	Findings []scanFinding `json:"findings"`
	// Undetermined lists advisories for which the scan could not decide
	// whether the installed version is affected (exit code 3).
	Undetermined []scanUndetermined `json:"undetermined"`
	// NotChecked lists dependencies without a known version for which
	// advisories exist; they were not compared.
	NotChecked []scanNotChecked `json:"not_checked"`
	// NotMatched lists packages of ecosystems that have no advisory data,
	// such as container image references; they were not matched.
	NotMatched []scanNotMatched `json:"not_matched"`
	// Cooldown is the outcome of the release cooldown.
	Cooldown scanCooldownReport `json:"cooldown"`
	// Integrity is the result of the lockfile integrity rules.
	Integrity *scanIntegrity `json:"lockfile_integrity"`
	// Confusion is the result of the dependency confusion rules.
	Confusion *scanConfusion `json:"dependency_confusion"`
	// Compromise is what to do about malicious packages; absent when none
	// was found.
	Compromise *scanCompromise `json:"compromise,omitempty"`
	// Policy is the policy evaluated over the findings of every check.
	Policy      scanPolicy           `json:"policy"`
	Exit        exitcode.Summary     `json:"exit"`
	Attribution attribution.Metadata `json:"attribution"`
}

type scanTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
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
	// Compared counts the packages compared with the database by version.
	Compared int `json:"compared"`
	// Advisories counts the advisory records that were evaluated.
	Advisories int `json:"advisories"`
	// Findings counts every finding; Malicious those for malicious
	// packages.
	Findings  int `json:"findings"`
	Malicious int `json:"malicious"`
	// Undetermined counts advisories that could not be decided.
	Undetermined int `json:"undetermined"`
	// NotChecked counts dependencies without a known version that have
	// advisories.
	NotChecked int `json:"not_checked"`
	// NotMatched counts packages of ecosystems without advisory data.
	NotMatched int `json:"not_matched"`
	// ByRisk counts findings per risk level.
	ByRisk map[string]int `json:"by_risk"`
}

// scanAck is one scope.acknowledge_unsupported entry and its outcome.
type scanAck struct {
	Path    string `json:"path"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
	// Status is applied, expired, parse_error, scanned or not_found.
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

func newScanReport(target string, res *scanner.Result, exit *exitcode.Result, acks []config.Acknowledgement, now time.Time) scanReport {
	cov := res.Coverage
	rep := scanReport{
		Tool:   scanTool{Name: "AntTechGuardian", Version: buildinfo.Get().Version},
		Target: target,
		Summary: scanSummary{
			Files:       len(cov.Files),
			Scanned:     cov.Count(domain.FileScanned),
			Unsupported: cov.Count(domain.FileUnsupported),
			ParseErrors: cov.Count(domain.FileParseError),
			Gaps:        res.Gaps(),
			Packages:    res.Graph.Len(),
		},
		Coverage: scanCoverage{
			Complete:     cov.Complete(now) && res.Gaps() == 0,
			AllowPartial: cov.AllowPartial,
			Files:        []scanFile{},
		},
		Skipped:          []scanSkipped{},
		Unresolved:       []scanUnresolved{},
		Acknowledgements: []scanAck{},
		Exit:             exit.Summary(),
		Attribution:      attribution.Meta(),
	}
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

// writeScanText writes the human-readable summary. It distinguishes a
// scan that completed from a clean security result: this command does not
// match vulnerabilities yet, and says so.
func (a *app) writeScanText(w io.Writer, rep scanReport, res *scanner.Result) error {
	s := rep.Summary
	var b strings.Builder
	b.WriteString(a.loc.T("scan_title") + "\n\n")

	type field struct{ label, value string }
	coverage := a.loc.T("scan_coverage_complete")
	switch {
	case rep.Coverage.Complete:
	case s.Acknowledged > 0:
		coverage = a.loc.T("scan_coverage_acknowledged", map[string]any{"Gaps": s.Gaps, "Acknowledged": s.Acknowledged})
	default:
		coverage = a.loc.T("scan_coverage_incomplete", map[string]any{"Gaps": s.Gaps})
	}
	fields := []field{
		{a.loc.T("scan_label_target"), quote(rep.Target)},
		{a.loc.T("scan_label_files"), a.loc.T("scan_files_value", map[string]any{
			"Files": s.Files, "Scanned": s.Scanned, "Unsupported": s.Unsupported, "ParseErrors": s.ParseErrors,
		})},
		{a.loc.T("scan_label_packages"), a.loc.T("scan_packages_value", map[string]any{
			"Packages": s.Packages, "Direct": s.Direct, "Transitive": s.Transitive,
		})},
		{a.loc.T("scan_label_coverage"), coverage},
	}
	fields = append(fields, field{a.loc.T("scan_label_database"), a.databaseText(rep.Database, s.NotMatched)})
	if rep.Database.Status != dbNotNeeded && rep.Database.Status != dbMissing {
		fields = append(fields, field{a.loc.T("scan_label_matching"), a.loc.T("scan_matching_value", map[string]any{
			"Packages": s.Compared, "Advisories": s.Advisories, "Findings": s.Findings, "Undetermined": s.Undetermined,
		})})
	}
	fields = append(fields, field{a.loc.T("cooldown_label"), a.cooldownText(rep.Cooldown)})
	if s.Unresolved > 0 {
		fields = append(fields, field{a.loc.T("scan_label_unresolved"),
			a.loc.T("scan_unresolved_value", map[string]any{"Count": s.Unresolved})})
	}
	width := 0
	for _, f := range fields {
		width = max(width, utf8.RuneCountInString(f.label))
	}
	for _, f := range fields {
		fmt.Fprintf(&b, "%s%s : %s\n", f.label, strings.Repeat(" ", width-utf8.RuneCountInString(f.label)), f.value)
	}

	// List the gaps: unsupported files, parse errors and incomplete skips.
	// Unsupported files with a current acknowledgement are listed apart.
	type gap struct{ status, path, detail string }
	var gaps, acked []gap
	for _, f := range rep.Coverage.Files {
		if f.Status == string(domain.FileScanned) {
			continue
		}
		status := a.loc.T("scan_status_parse_error")
		if f.Status == string(domain.FileUnsupported) {
			status = a.loc.T("scan_status_unsupported")
		}
		detail := f.Detail
		if ack := f.Acknowledgement; ack != nil {
			exp, _ := time.Parse(time.RFC3339, ack.Expires)
			if !ack.Expired {
				acked = append(acked, gap{path: f.Path, detail: a.loc.T("scan_ack_item", map[string]any{
					"Path": quote(f.Path), "Reason": quote(ack.Reason), "Expires": formatExpiry(exp),
				})})
				continue
			}
			detail = a.loc.T("scan_ack_expired_detail", map[string]any{"Expires": formatExpiry(exp)})
			if f.Detail != "" {
				detail += "; " + f.Detail
			}
		}
		gaps = append(gaps, gap{status, f.Path, detail})
	}
	for _, sk := range res.Skipped {
		if sk.Reason.Incomplete() {
			gaps = append(gaps, gap{a.loc.T("scan_status_skipped"), sk.Path, sk.Detail})
		}
	}
	if len(gaps) > 0 {
		b.WriteString("\n" + a.loc.T("scan_gaps_heading") + "\n")
		limit := len(gaps)
		if a.cfg.LogLevel != config.LogInfo && a.cfg.LogLevel != config.LogDebug {
			limit = min(limit, maxListedGaps)
		}
		for _, g := range gaps[:limit] {
			line := fmt.Sprintf("  %-13s %s", g.status, quote(g.path))
			if g.detail != "" {
				line += ": " + g.detail
			}
			b.WriteString(line + "\n")
		}
		if rest := len(gaps) - limit; rest > 0 {
			b.WriteString("  " + a.loc.T("scan_gaps_more", map[string]any{"Count": rest}) + "\n")
		}
	}

	if len(acked) > 0 {
		b.WriteString("\n" + a.loc.T("scan_ack_heading") + "\n")
		for _, g := range acked {
			b.WriteString("  " + g.detail + "\n")
		}
	}
	var unused []string
	for _, ack := range rep.Acknowledgements {
		var why string
		switch ack.Status {
		case ackNotFound:
			why = a.loc.T("scan_ack_not_found")
		case ackParseError:
			why = a.loc.T("scan_ack_parse_error")
		case ackScanned:
			why = a.loc.T("scan_ack_scanned")
		default:
			continue
		}
		unused = append(unused, "  "+quote(ack.Path)+": "+why)
	}
	if len(unused) > 0 {
		b.WriteString("\n" + a.loc.T("scan_ack_unused_heading") + "\n" + strings.Join(unused, "\n") + "\n")
	}

	a.writeMatchText(&b, rep)
	a.writeCompromiseText(&b, rep.Compromise, false)
	a.writeCooldownText(&b, rep.Cooldown)
	a.writeIntegrityText(&b, rep.Integrity)
	a.writeConfusionText(&b, rep.Confusion)
	a.writeExceptionsText(&b, rep.Policy)

	if len(rep.Unresolved) > 0 {
		b.WriteString("\n" + a.loc.T("scan_unresolved_heading") + "\n")
		limit := len(rep.Unresolved)
		if a.cfg.LogLevel != config.LogInfo && a.cfg.LogLevel != config.LogDebug {
			limit = min(limit, maxListedGaps)
		}
		for _, u := range rep.Unresolved[:limit] {
			what := u.Name
			if u.Specifier != "" {
				what += " " + u.Specifier
			}
			if u.Source != "" {
				what = strings.TrimSpace(what + " " + u.Source)
			}
			where := u.Path
			if u.Line > 0 {
				where += ":" + strconv.Itoa(u.Line)
			}
			fmt.Fprintf(&b, "  %-8s %s (%s)\n", u.Kind, quote(what), quote(where))
		}
		if rest := len(rep.Unresolved) - limit; rest > 0 {
			b.WriteString("  " + a.loc.T("scan_gaps_more", map[string]any{"Count": rest}) + "\n")
		}
	}

	// --allow-partial accepts every gap except files that failed to parse.
	accepted := s.Gaps - s.ParseErrors
	partial := rep.Coverage.AllowPartial && accepted > 0
	b.WriteString("\n")
	switch {
	case s.Files == 0:
		b.WriteString(a.loc.T("scan_result_nothing") + "\n")
	case partial || rep.Exit.Code == domain.ExitIncomplete:
		if partial {
			warn := a.loc.T("scan_result_partial", map[string]any{"Gaps": accepted})
			if a.colorOut {
				warn = console.Yellow(warn)
			}
			b.WriteString(warn + "\n")
		}
		if rep.Exit.Code == domain.ExitIncomplete {
			msg := a.loc.T("scan_result_incomplete", map[string]any{"Code": int(rep.Exit.Code)})
			if a.colorOut {
				msg = console.Red(msg)
			}
			b.WriteString(msg + "\n")
		}
	case s.Acknowledged > 0:
		b.WriteString(a.loc.T("scan_result_acknowledged", map[string]any{"Count": s.Acknowledged}) + "\n")
	default:
		b.WriteString(a.loc.T("scan_result_complete") + "\n")
	}
	b.WriteString(a.matchVerdict(rep) + "\n")
	b.WriteString(a.policyStatusText(rep.Policy) + "\n")

	if a.cfg.LogLevel != config.LogError {
		b.WriteString("\n" + attribution.Terminal() + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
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
