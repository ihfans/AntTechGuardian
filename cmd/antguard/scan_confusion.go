// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// scanConfusion is the dependency confusion part of the scan report.
type scanConfusion struct {
	// Declared lists the names of internal_packages. It is empty when none
	// are configured; the check then has nothing to compare.
	Declared []scanInternalPattern `json:"declared"`
	// Records counts the examined entries of internal packages:
	// Private come from a configured registry that is not known to be
	// public, OtherSource from git or local files. The rest are findings
	// or listed in NotChecked.
	Records     int `json:"records"`
	Private     int `json:"private_registry"`
	OtherSource int `json:"other_source"`
	// NotChecked lists the entries whose registry is not known, so that
	// they are never mistaken for a passed check.
	NotChecked []scanConfusionGap `json:"not_checked"`
}

type scanInternalPattern struct {
	Ecosystem string `json:"ecosystem"`
	Pattern   string `json:"pattern"`
	// Names counts the distinct package names of the scan it covers.
	Names int `json:"names"`
}

type scanConfusionGap struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Reason  string `json:"reason"`
}

// checkConfusion compares the packages of a scan with the declared internal
// names.
func (a *app) checkConfusion(res *scanner.Result, now time.Time) (*lockintegrity.ConfusionResult, error) {
	patterns, err := a.cfg.InternalPackages.Patterns()
	if err != nil {
		return nil, exitcode.New(domain.ReasonConfigInvalid, err)
	}
	if len(patterns) == 0 {
		return &lockintegrity.ConfusionResult{}, nil
	}
	allowed, err := a.cfg.Registries.ByEcosystem()
	if err != nil {
		return nil, exitcode.New(domain.ReasonConfigInvalid, err)
	}
	mirrors, err := a.cfg.PublicMirrors.ByEcosystem()
	if err != nil {
		return nil, exitcode.New(domain.ReasonConfigInvalid, err)
	}
	in := lockintegrity.ConfusionInput{Internal: patterns}
	in.Mirrors = mirrors
	in.Requirements, in.Registries, in.Allowed = res.Requirements, res.Registries, allowed
	for _, n := range res.Graph.Nodes() {
		in.Packages = append(in.Packages, n.Package)
	}
	return lockintegrity.CheckConfusion(in, now)
}

func newConfusionReport(r *lockintegrity.ConfusionResult) scanConfusion {
	out := scanConfusion{
		Declared: []scanInternalPattern{}, Records: r.Records, Private: r.Private, OtherSource: r.Other,
		NotChecked: []scanConfusionGap{},
	}
	for _, p := range r.Patterns {
		out.Declared = append(out.Declared, scanInternalPattern{
			Ecosystem: string(p.Pattern.Ecosystem()), Pattern: p.Pattern.String(), Names: p.Names,
		})
	}
	for _, g := range r.Gaps {
		out.NotChecked = append(out.NotChecked, scanConfusionGap{
			Path: g.Location.Path, Line: g.Location.Line, Name: g.Name, Version: g.Version, Reason: g.Reason,
		})
	}
	return out
}

// Messages of the rules and of the reasons for a missing check.
var (
	confusionRuleKeys = map[string]string{
		lockintegrity.RulePublic:   "confusion_rule_public",
		lockintegrity.RuleSearched: "confusion_rule_searched",
	}
	confusionGapKeys = map[string]string{
		lockintegrity.GapNotRecorded:   "confusion_gap_not_recorded",
		lockintegrity.GapManifest:      "confusion_gap_manifest",
		lockintegrity.GapNotConfigured: "confusion_gap_not_configured",
		lockintegrity.GapUnreadable:    "confusion_gap_unreadable",
		lockintegrity.GapBundled:       "confusion_gap_bundled",
		lockintegrity.GapEnvironment:   "confusion_gap_environment",
	}
)

// acceptedRank is 1 for a finding that a policy exception accepts.
func acceptedRank(f *scanFinding) int {
	if f.Policy != nil && f.Policy.Action == domain.PolicyIgnore {
		return 1
	}
	return 0
}

// writeConfusionText adds the dependency confusion section to the text
// report when internal packages are declared.
func (a *app) writeConfusionText(b *strings.Builder, rep *scanReport) {
	c, findings := rep.Confusion, rep.findingsOf(checkConfusion)
	if len(c.Declared) == 0 {
		return
	}
	limit := func(n int) int {
		if a.cfg.LogLevel == config.LogInfo || a.cfg.LogLevel == config.LogDebug {
			return n
		}
		return min(n, maxListedGaps)
	}
	more := func(rest int) {
		if rest > 0 {
			b.WriteString("  " + a.loc.T("scan_gaps_more", map[string]any{"Count": rest}) + "\n")
		}
	}
	at := func(path string, line int) string {
		if line > 0 {
			path += ":" + strconv.Itoa(line)
		}
		return quote(path)
	}
	b.WriteString("\n" + a.loc.T("confusion_heading", map[string]any{
		"Records": c.Records, "Private": c.Private, "Other": c.OtherSource, "Count": len(findings), "NotChecked": len(c.NotChecked),
	}) + "\n")
	// Accepted findings come last, so that they never push one that fails
	// the scan out of a shortened list.
	slices.SortStableFunc(findings, func(x, y *scanFinding) int { return cmp.Compare(acceptedRank(x), acceptedRank(y)) })
	n := limit(len(findings))
	for _, f := range findings[:n] {
		first := f.Evidence[0].Facts
		subject := quoteASCII(first["name"])
		if p := f.Package; p != nil {
			subject = fmt.Sprintf("%s %s (%s)", quoteASCII(p.Name), quote(p.Version), p.Ecosystem)
		}
		fmt.Fprintf(b, "  %s %s  %s\n", a.riskTag(f.Risk.Level), f.RuleID, subject)
		b.WriteString("      " + a.loc.T(confusionRuleKeys[f.RuleID], map[string]any{"Pattern": quoteASCII(first["pattern"])}) + "\n")
		for _, e := range f.Evidence {
			line := a.loc.T("scan_finding_file", map[string]any{"Path": at(e.Location.Path, e.Location.Line)})
			b.WriteString("      " + line + ": " + quoteASCII(e.Facts["source"]) + "\n")
			if e.Facts["issue"] == lockintegrity.IssueMirror {
				b.WriteString("      " + a.loc.T("confusion_mirror") + "\n")
			}
			if s := e.Facts["searched"]; s != "" {
				b.WriteString("      " + a.loc.T("confusion_searched", map[string]any{"Registries": quoteASCII(s)}) + "\n")
			}
		}
		b.WriteString(a.verdictText(f.Policy))
	}
	more(len(findings) - n)
	if len(c.NotChecked) > 0 {
		b.WriteString("  " + a.loc.T("confusion_not_checked_heading") + "\n")
		n = limit(len(c.NotChecked))
		for _, g := range c.NotChecked[:n] {
			name := quoteASCII(g.Name)
			if g.Version != "" {
				name += " " + quote(g.Version)
			}
			b.WriteString("    " + a.loc.T("confusion_not_checked_item", map[string]any{
				"Path": at(g.Path, g.Line), "Name": name, "Reason": a.loc.T(confusionGapKeys[g.Reason]),
			}) + "\n")
		}
		more(len(c.NotChecked) - n)
	}
	var unused []string
	for _, p := range c.Declared {
		if p.Names == 0 {
			unused = append(unused, fmt.Sprintf("%s (%s)", p.Pattern, p.Ecosystem))
		}
	}
	if len(unused) > 0 {
		n = limit(len(unused))
		b.WriteString("  " + a.loc.T("confusion_unused", map[string]any{"Patterns": strings.Join(unused[:n], ", ")}) + "\n")
		more(len(unused) - n)
	}
}
