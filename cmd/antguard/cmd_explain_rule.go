// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// Answers of "antguard explain" for a rule.
const (
	// explainRuleFindings: the rule has findings in this project.
	explainRuleFindings = "rule_findings"
	// explainRuleClear: it has none. What it could not check is listed.
	explainRuleClear = "rule_no_findings"
)

// lockRulePrefix starts the identifiers of the lockfile integrity rules.
const lockRulePrefix = "AG-LOCK-"

// ruleChecks names the checks behind each rule, to select what was not
// checked.
var ruleChecks = map[string]string{
	lockintegrity.RuleHost:     lockintegrity.CheckHost,
	lockintegrity.RuleGit:      lockintegrity.CheckHost,
	lockintegrity.RuleInsecure: lockintegrity.CheckHost,
	lockintegrity.RuleHash:     lockintegrity.CheckHash,
	lockintegrity.RuleRegistry: lockintegrity.CheckHost,
	lockintegrity.RuleIdentity: lockintegrity.CheckIdentity,
}

// runExplainRule explains a lockfile integrity rule: what it reports, its
// findings in the project and what it could not check. No vulnerability
// database is needed for that.
func (a *app) runExplainRule(ctx context.Context, w io.Writer, cmdPath string, q explainQuery, target, output string) error {
	res, err := a.scanTarget(ctx, cmdPath, target, scanner.Options{})
	if err != nil {
		return err
	}
	now := clock()
	integrity, err := a.checkIntegrity(res, now)
	if err != nil {
		return err
	}
	reasons := res.ExitReasons(now)
	var exit exitcode.Result
	exit.AddExitReasons(reasons)
	mo := &matchOutcome{db: scanDatabase{
		Status: dbNotNeeded, Sources: []scanDBSource{}, Licenses: []licenseJSON{}, MissingEcosystems: []string{},
	}}

	e := &explanation{status: explainRuleClear}
	rep := newExplainReport(q, target, e, res, mo, &exit, now)
	rep.ConfigWarnings = a.configWarnings()
	part := newIntegrityReport(integrity)
	part.NotChecked = slices.DeleteFunc(part.NotChecked, func(g scanIntegrityGap) bool {
		return g.Check != ruleChecks[q.ID] && g.Check != lockintegrity.CheckAll
	})
	rep.Integrity = &part
	for i := range integrity.Findings {
		f := &integrity.Findings[i]
		if f.RuleID != q.ID {
			continue
		}
		rep.Status = explainRuleFindings
		out := explainFinding{scanFinding: findingJSON(checkIntegrity, f, res.Graph, nil), PathsTotalExact: true}
		if f.Package != nil {
			key := f.Package.Key()
			lp := newLookupPaths(res.Graph, key, matching.MaxPaths)
			out.Depth, _ = res.Graph.Depth(key)
			out.PathsTotal, out.PathsTotalExact = lp.PathsTotal, lp.PathsTotalExact
		}
		rep.Findings = append(rep.Findings, out)
	}

	if output == outputJSON {
		rep.Target = a.reportTarget(target)
		err = writeSafeJSON(w, rep)
	} else {
		err = a.writeExplainRuleText(w, &rep)
	}
	if err != nil {
		return err
	}
	return a.lookupError(reasons)
}

func (a *app) writeExplainRuleText(w io.Writer, rep *explainReport) error {
	var b strings.Builder
	b.WriteString(a.loc.T("explain_title", map[string]any{"ID": rep.Query.ID}) + "\n\n")
	writeFields(&b, "", []textField{
		{a.loc.T("scan_label_target"), quote(rep.Target)},
		a.coverageField(rep.Coverage),
		{a.loc.T("explain_label_rule"), a.loc.T(integrityRuleKeys[rep.Query.ID])},
	})
	part := scanReport{Integrity: *rep.Integrity}
	for _, f := range rep.Findings {
		part.Findings = append(part.Findings, f.scanFinding)
	}
	a.writeIntegrityText(&b, &part)
	a.writeGaps(&b, rep.Coverage)
	key := "explain_result_rule_clear"
	if rep.Status == explainRuleFindings {
		key = "explain_result_rule_findings"
	}
	b.WriteString("\n" + a.loc.T(key, map[string]any{"ID": rep.Query.ID, "Count": len(rep.Findings)}) + "\n")
	if rep.Coverage.Files == 0 {
		b.WriteString(a.warn(a.loc.T("lookup_nothing_scanned")) + "\n")
	}
	a.writeExcludedNote(&b, rep.Coverage)
	if len(rep.Exit.Reasons) > 0 && rep.Coverage.Files > 0 {
		b.WriteString(a.warn(a.loc.T("lookup_incomplete_coverage")) + "\n")
	}
	return a.finishText(w, &b)
}
