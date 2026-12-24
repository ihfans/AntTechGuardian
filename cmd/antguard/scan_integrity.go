// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// scanIntegrity is the lockfile integrity part of the scan report.
type scanIntegrity struct {
	// Records counts the lockfile entries that were examined.
	Records  int                    `json:"records"`
	Findings []scanIntegrityFinding `json:"findings"`
	// NotChecked lists what the files do not record, so that it is never
	// mistaken for a passed check.
	NotChecked []scanIntegrityGap `json:"not_checked"`
}

type scanIntegrityFinding struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	RuleID string `json:"rule_id"`
	// Package is absent for a registry declared by a file and for a
	// dependency without a known version.
	Package    *scanPackage      `json:"package,omitempty"`
	Location   scanLocation      `json:"location"`
	Evidence   []scanEvidence    `json:"evidence"`
	Confidence scanConfidence    `json:"confidence"`
	Risk       scanIntegrityRisk `json:"risk"`
	Policy     *scanVerdict      `json:"policy"`
}

type scanIntegrityRisk struct {
	Level       domain.RiskLevel `json:"level"`
	Model       string           `json:"model"`
	Rules       []string         `json:"rules"`
	EvaluatedAt time.Time        `json:"evaluated_at"`
}

type scanIntegrityGap struct {
	Path     string `json:"path"`
	Check    string `json:"check"`
	Reason   string `json:"reason"`
	Packages int    `json:"packages"`
}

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

func newIntegrityReport(r *lockintegrity.Result, pol *policyOutcome) *scanIntegrity {
	out := &scanIntegrity{Records: r.Records, Findings: ruleFindingsJSON(r.Findings, pol), NotChecked: []scanIntegrityGap{}}
	for _, g := range r.Gaps {
		out.NotChecked = append(out.NotChecked, scanIntegrityGap(g))
	}
	return out
}

// ruleFindingsJSON returns the JSON form of rule findings.
func ruleFindingsJSON(findings []domain.Finding, pol *policyOutcome) []scanIntegrityFinding {
	out := []scanIntegrityFinding{}
	for i := range findings {
		f := &findings[i]
		sf := scanIntegrityFinding{
			ID: string(f.ID), Kind: string(f.Kind), RuleID: f.RuleID,
			Location:   scanLocation{Path: f.Location.Path, Line: f.Location.Line},
			Evidence:   []scanEvidence{},
			Confidence: scanConfidence{PackageIdentification: f.Confidence.PackageIdentification},
			Risk:       scanIntegrityRisk{Level: f.Risk.Level, Model: f.Risk.Model, Rules: f.Risk.Rules, EvaluatedAt: f.Risk.EvaluatedAt},
			Policy:     pol.verdict(f.ID),
		}
		if f.Package != nil {
			p := packageJSON(f.Package)
			sf.Package = &p
		}
		for _, e := range f.Evidence {
			sf.Evidence = append(sf.Evidence, scanEvidence{
				Kind: string(e.Kind), Source: e.Source, Facts: e.Facts,
				Location: &scanLocation{Path: e.Location.Path, Line: e.Location.Line},
			})
		}
		out = append(out, sf)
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
		lockintegrity.GapFormat:      "integrity_gap_format",
	}
)

// writeIntegrityText adds the lockfile integrity section to the text
// report.
func (a *app) writeIntegrityText(b *strings.Builder, in *scanIntegrity) {
	if in == nil || (in.Records == 0 && len(in.Findings) == 0) {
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
	b.WriteString("\n" + a.loc.T("integrity_heading", map[string]any{"Records": in.Records, "Count": len(in.Findings)}) + "\n")
	n := limit(len(in.Findings))
	for _, f := range in.Findings[:n] {
		level := strings.ToUpper(a.loc.T(riskKeys[f.Risk.Level]))
		if a.colorOut {
			switch f.Risk.Level {
			case domain.RiskCritical, domain.RiskHigh:
				level = console.Red(level)
			case domain.RiskMedium:
				level = console.Yellow(level)
			}
		}
		head := fmt.Sprintf("  [%s] %s", level, f.RuleID)
		if p := f.Package; p != nil {
			head += fmt.Sprintf("  %s %s (%s)", quote(p.Name), quote(p.Version), p.Ecosystem)
		}
		b.WriteString(head + "\n      " + a.loc.T(integrityRuleKeys[f.RuleID]) + "\n")
		for _, e := range f.Evidence {
			where := e.Location.Path
			if e.Location.Line > 0 {
				where += ":" + strconv.Itoa(e.Location.Line)
			}
			line := a.loc.T("scan_finding_file", map[string]any{"Path": quote(where)})
			if s := e.Facts["source"]; s != "" {
				line += ": " + quoteASCII(s)
			}
			b.WriteString("      " + line + "\n")
			if s := e.Facts["expected"]; s != "" {
				b.WriteString("      " + a.loc.T("integrity_expected", map[string]any{"Expected": quoteASCII(s)}) + "\n")
			}
		}
		b.WriteString(a.verdictText(f.Policy))
	}
	more(len(in.Findings) - n)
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
