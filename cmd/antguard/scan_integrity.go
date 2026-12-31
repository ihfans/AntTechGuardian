// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// scanIntegrity is the lockfile integrity part of the scan report.
type scanIntegrity struct {
	// Records counts the lockfile entries that were examined.
	Records int `json:"records"`
	// NotChecked lists what the files do not record, so that it is never
	// mistaken for a passed check.
	NotChecked []scanIntegrityGap `json:"not_checked"`
}

type scanIntegrityGap struct {
	Path     string `json:"path"`
	Check    string `json:"check"`
	Reason   string `json:"reason"`
	Packages int    `json:"packages"`
	// Aliases names the packages of the reason alias_not_confirmed, at most
	// maxReportedAliases of AliasesTotal.
	Aliases      []scanOpenAlias `json:"aliases,omitempty"`
	AliasesTotal int             `json:"aliases_total,omitempty"`
}

// scanOpenAlias is a package installed under a name that only the lockfile
// declares.
type scanOpenAlias struct {
	InstalledAs string `json:"installed_as"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Line        int    `json:"line,omitempty"`
}

// Limits for the aliases listed per file: in the report, and in the text
// without --verbose.
const (
	maxReportedAliases = 100
	maxListedAliases   = 5
)

// checkIntegrity applies the lockfile integrity rules to a scan.
func (a *app) checkIntegrity(res *scanner.Result, now time.Time) (*lockintegrity.Result, error) {
	allowed, err := a.cfg.Registries.ByEcosystem()
	if err != nil {
		return nil, exitcode.New(domain.ReasonConfigInvalid, err)
	}
	in := lockintegrity.Input{Requirements: res.Requirements, Registries: res.Registries, Allowed: allowed}
	for _, n := range res.Graph.Nodes() {
		in.Packages = append(in.Packages, n.Package)
	}
	return lockintegrity.Check(in, now)
}

func newIntegrityReport(r *lockintegrity.Result) scanIntegrity {
	out := scanIntegrity{Records: r.Records, NotChecked: []scanIntegrityGap{}}
	for _, g := range r.Gaps {
		gap := scanIntegrityGap{Path: g.Path, Check: g.Check, Reason: g.Reason, Packages: g.Packages}
		if g.Reason == lockintegrity.GapAlias {
			list := r.Aliases[g.Path]
			gap.AliasesTotal = len(list)
			for _, x := range list[:min(len(list), maxReportedAliases)] {
				gap.Aliases = append(gap.Aliases, scanOpenAlias{InstalledAs: x.Name, Name: x.Package, Version: x.Version, Line: x.Line})
			}
		}
		out.NotChecked = append(out.NotChecked, gap)
	}
	return out
}

// Messages of the rules, the checks and the reasons for a missing check.
var (
	integrityRuleKeys = map[string]string{
		lockintegrity.RuleHost:     "integrity_rule_host",
		lockintegrity.RuleGit:      "integrity_rule_git",
		lockintegrity.RuleInsecure: "integrity_rule_insecure",
		lockintegrity.RuleHash:     "integrity_rule_hash",
		lockintegrity.RuleRegistry: "integrity_rule_registry",
		lockintegrity.RuleIdentity: "integrity_rule_identity",
	}
	integrityCheckKeys = map[string]string{
		lockintegrity.CheckHost:     "integrity_check_host",
		lockintegrity.CheckHash:     "integrity_check_hash",
		lockintegrity.CheckIdentity: "integrity_check_identity",
		lockintegrity.CheckAll:      "integrity_check_all",
	}
	integrityGapKeys = map[string]string{
		lockintegrity.GapNotRecorded: "integrity_gap_not_recorded",
		lockintegrity.GapPlatform:    "integrity_gap_platform",
		lockintegrity.GapBundled:     "integrity_gap_bundled",
		lockintegrity.GapLocal:       "integrity_gap_local",
		lockintegrity.GapURLShape:    "integrity_gap_url_shape",
		lockintegrity.GapEnvironment: "integrity_gap_environment",
		lockintegrity.GapAlias:       "integrity_gap_alias",
		lockintegrity.GapUnreadable:  "integrity_gap_unreadable",
		lockintegrity.GapFormat:      "integrity_gap_format",
	}
)

// integrityRuleKey returns the message for the rule of a finding. A finding
// about an alias has evidence of that kind only, as it is part of its
// identity.
func integrityRuleKey(f *scanFinding) string {
	if len(f.Evidence) > 0 {
		switch f.Evidence[0].Facts["issue"] {
		case lockintegrity.IssueAlias:
			return "integrity_rule_alias"
		case lockintegrity.IssueUnhashedFile:
			return "integrity_rule_unhashed_file"
		}
	}
	return integrityRuleKeys[f.RuleID]
}

// writeIntegrityText adds the lockfile integrity section to the text
// report.
func (a *app) writeIntegrityText(b *strings.Builder, rep *scanReport) {
	in, findings := rep.Integrity, rep.findingsOf(checkIntegrity)
	if in.Records == 0 && len(findings) == 0 {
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
	b.WriteString("\n" + a.loc.T("integrity_heading", map[string]any{"Records": in.Records, "Count": len(findings)}) + "\n")
	n := limit(len(findings))
	for _, f := range findings[:n] {
		head := fmt.Sprintf("  %s %s", a.riskTag(f.Risk.Level), f.RuleID)
		if p := f.Package; p != nil {
			head += fmt.Sprintf("  %s %s (%s)", quote(p.Name), quote(p.Version), p.Ecosystem)
		}
		b.WriteString(head + "\n      " + a.loc.T(integrityRuleKey(f)) + "\n")
		for _, e := range f.Evidence {
			if e.Facts["issue"] == lockintegrity.IssueUnhashedFile {
				b.WriteString("      " + a.loc.T("scan_finding_file", map[string]any{"Path": quote(e.Location.Path)}) + ": " +
					a.loc.T("integrity_unhashed_count", map[string]any{
						"Packages": e.Facts["packages"], "Entries": e.Facts["entries"], "Examined": e.Facts["entries_examined"],
					}) + "\n")
				continue
			}
			where := e.Location.Path
			if e.Location.Line > 0 {
				where += ":" + strconv.Itoa(e.Location.Line)
			}
			line := a.loc.T("scan_finding_file", map[string]any{"Path": quote(where)})
			if s := e.Facts["source"]; s != "" {
				line += ": " + quoteASCII(s)
			}
			if s := e.Facts["package"]; s != "" {
				line += ": " + a.loc.T("integrity_example", map[string]any{"Package": quoteASCII(s)})
			}
			b.WriteString("      " + line + "\n")
			if s := e.Facts["installed_as"]; s != "" {
				b.WriteString("      " + a.loc.T("integrity_alias", map[string]any{
					"Name": quoteASCII(s), "Declared": quote(e.Facts["declared_in"]),
				}) + "\n")
			}
			if s := e.Facts["expected"]; s != "" {
				b.WriteString("      " + a.loc.T("integrity_expected", map[string]any{"Expected": quoteASCII(s)}) + "\n")
			}
		}
		b.WriteString(a.verdictText(f.Policy))
	}
	more(len(findings) - n)
	if len(in.NotChecked) == 0 {
		return
	}
	b.WriteString("  " + a.loc.T("integrity_not_checked_heading") + "\n")
	n = limit(len(in.NotChecked))
	for _, g := range in.NotChecked[:n] {
		b.WriteString("    " + a.loc.T("integrity_not_checked_item", map[string]any{
			"Path": quote(g.Path), "Check": a.loc.T(integrityCheckKeys[g.Check]),
			"Reason": a.loc.T(integrityGapKeys[g.Reason]), "Count": g.Packages,
		}) + "\n")
		shown := len(g.Aliases)
		if a.cfg.LogLevel != config.LogInfo && a.cfg.LogLevel != config.LogDebug {
			shown = min(shown, maxListedAliases)
		}
		for _, x := range g.Aliases[:shown] {
			b.WriteString("      " + a.loc.T("integrity_open_alias", map[string]any{
				"Name": quoteASCII(x.InstalledAs), "Package": quoteASCII(x.Name), "Version": quoteASCII(x.Version),
			}) + "\n")
		}
		if rest := g.AliasesTotal - shown; rest > 0 {
			b.WriteString("      " + a.loc.T("scan_gaps_more", map[string]any{"Count": rest}) + "\n")
		}
	}
	more(len(in.NotChecked) - n)
}

// quoteASCII shows text of a lockfile with everything outside printable
// ASCII escaped, so that a host written with look-alike letters is visible.
func quoteASCII(s string) string {
	if q := strconv.QuoteToASCII(s); q != `"`+s+`"` {
		return q
	}
	return s
}
