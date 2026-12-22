// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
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
	dir := target
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(a.inv.workdir, dir)
	}
	a.logger.Info("scan started", "target", target, "allow_partial", opts.AllowPartial)
	start := time.Now()
	res, err := scanner.Scan(ctx, dir, opts)
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, fs.ErrNotExist):
		return newUsageError("antguard scan", a.loc.T("scan_err_not_found", map[string]any{"Path": quote(target)}))
	case errors.Is(err, scanner.ErrNotDirectory):
		return newUsageError("antguard scan", a.loc.T("scan_err_not_directory", map[string]any{"Path": quote(target)}))
	default:
		return exitcode.New(domain.ReasonScanError, fmt.Errorf("%s", a.loc.T("scan_err_failed", map[string]any{
			"Path": quote(target), "Error": err.Error(),
		})))
	}
	a.logger.Info("scan finished", "files", len(res.Coverage.Files), "skipped", len(res.Skipped),
		"packages", res.Graph.Len(), "duration", time.Since(start).Round(time.Millisecond))

	reasons := res.ExitReasons(time.Now())
	var exit exitcode.Result
	exit.AddExitReasons(reasons)
	rep := newScanReport(target, res, &exit)

	switch f.output {
	case outputJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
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
	return exitcode.New(reasons[0].Code, fmt.Errorf("%s", a.loc.T("scan_err_incomplete", map[string]any{
		"Code":  int(exit.Code()),
		"Count": len(reasons),
	})))
}

// scanReport is the JSON form of "antguard scan". Field names are stable
// and never translated.
type scanReport struct {
	Tool        scanTool             `json:"tool"`
	Target      string               `json:"target"`
	Summary     scanSummary          `json:"summary"`
	Coverage    scanCoverage         `json:"coverage"`
	Skipped     []scanSkipped        `json:"skipped"`
	Unresolved  []scanUnresolved     `json:"unresolved"`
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
	// --allow-partial.
	Gaps       int `json:"gaps"`
	Packages   int `json:"packages"`
	Direct     int `json:"direct"`
	Transitive int `json:"transitive"`
	// Unresolved counts declared dependencies whose version the scanned
	// files do not determine (low confidence).
	Unresolved int `json:"unresolved"`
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
}

type scanSkipped struct {
	Path       string `json:"path"`
	Reason     string `json:"reason"`
	Incomplete bool   `json:"incomplete"`
	Detail     string `json:"detail,omitempty"`
}

func newScanReport(target string, res *scanner.Result, exit *exitcode.Result) scanReport {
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
			Complete:     cov.Complete(time.Now()) && res.Gaps() == 0,
			AllowPartial: cov.AllowPartial,
			Files:        []scanFile{},
		},
		Skipped:     []scanSkipped{},
		Unresolved:  []scanUnresolved{},
		Exit:        exit.Summary(),
		Attribution: attribution.Meta(),
	}
	for _, n := range res.Graph.Nodes() {
		switch n.Package.Relationship {
		case domain.RelationshipDirect:
			rep.Summary.Direct++
		case domain.RelationshipTransitive:
			rep.Summary.Transitive++
		}
	}
	for _, f := range cov.Files {
		rep.Coverage.Files = append(rep.Coverage.Files, scanFile{
			Path: f.Path, Ecosystem: string(f.Ecosystem), Status: string(f.Status), Detail: f.Detail,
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
	if !rep.Coverage.Complete {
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
	type gap struct{ status, path, detail string }
	var gaps []gap
	for _, f := range res.Coverage.Files {
		if f.Status != domain.FileScanned {
			status := a.loc.T("scan_status_parse_error")
			if f.Status == domain.FileUnsupported {
				status = a.loc.T("scan_status_unsupported")
			}
			gaps = append(gaps, gap{status, f.Path, f.Detail})
		}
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

	b.WriteString("\n")
	switch {
	case s.Files == 0:
		b.WriteString(a.loc.T("scan_result_nothing") + "\n")
	case rep.Coverage.AllowPartial && s.Gaps > 0:
		warn := a.loc.T("scan_result_partial", map[string]any{"Gaps": s.Gaps})
		if a.colorOut {
			warn = console.Yellow(warn)
		}
		b.WriteString(warn + "\n")
	case rep.Exit.Code != domain.ExitOK:
		msg := a.loc.T("scan_result_incomplete", map[string]any{"Code": int(rep.Exit.Code)})
		if a.colorOut {
			msg = console.Red(msg)
		}
		b.WriteString(msg + "\n")
	default:
		b.WriteString(a.loc.T("scan_result_complete") + "\n")
	}
	b.WriteString(a.loc.T("scan_no_matching") + "\n")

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
