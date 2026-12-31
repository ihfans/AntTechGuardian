// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cihardening"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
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

// explainRule is what "antguard explain" knows about a rule.
type explainRule struct {
	// check is the scan check that applies the rule.
	check string
	// text is the message that says what the rule reports.
	text string
	// gap names the check behind a lockfile integrity rule, to select what
	// was not checked.
	gap string
}

// explainRules has every rule identifier that a scan can report.
var explainRules = map[string]explainRule{
	lockintegrity.RuleHost:     {checkIntegrity, integrityRuleKeys[lockintegrity.RuleHost], lockintegrity.CheckHost},
	lockintegrity.RuleGit:      {checkIntegrity, integrityRuleKeys[lockintegrity.RuleGit], lockintegrity.CheckHost},
	lockintegrity.RuleInsecure: {checkIntegrity, integrityRuleKeys[lockintegrity.RuleInsecure], lockintegrity.CheckHost},
	lockintegrity.RuleHash:     {checkIntegrity, integrityRuleKeys[lockintegrity.RuleHash], lockintegrity.CheckHash},
	lockintegrity.RuleRegistry: {checkIntegrity, integrityRuleKeys[lockintegrity.RuleRegistry], lockintegrity.CheckHost},
	lockintegrity.RuleIdentity: {checkIntegrity, integrityRuleKeys[lockintegrity.RuleIdentity], lockintegrity.CheckIdentity},

	lockintegrity.RulePublic:   {check: checkConfusion, text: "explain_rule_confusion_public"},
	lockintegrity.RuleSearched: {check: checkConfusion, text: "explain_rule_confusion_searched"},

	cihardening.RuleUnpinned:          {check: checkHardening, text: "explain_rule_ci_unpinned"},
	cihardening.RuleAdvisory:          {check: checkHardening, text: "explain_rule_ci_advisory"},
	cihardening.RuleUntrustedCheckout: {check: checkHardening, text: "explain_rule_ci_checkout"},
	cihardening.RulePermissions:       {check: checkHardening, text: "explain_rule_ci_permissions"},
	cihardening.RuleInjection:         {check: checkHardening, text: "explain_rule_ci_injection"},

	cooldown.RuleID: {check: checkCooldown, text: "explain_rule_cooldown"},
}

// rulePrefixes start the identifiers of the rules. An unknown identifier
// with one of them is an error and not an advisory to look up.
var rulePrefixes = []string{"AG-LOCK-", "AG-CI-", "AG-DEPCONF-", "AG-REL-"}

// isRuleID reports whether the upper case identifier s has the form of a rule.
func isRuleID(s string) bool {
	return slices.ContainsFunc(rulePrefixes, func(p string) bool { return strings.HasPrefix(s, p) })
}

// runExplainRule explains a rule: what it reports, its findings in the
// project and what it could not check. Only the check of the rule runs. The
// vulnerability database is read for the rules that depend on it.
func (a *app) runExplainRule(ctx context.Context, w io.Writer, cmdPath string, q explainQuery, target, dbFlag, output string) error {
	res, err := a.scanTarget(ctx, cmdPath, target, scanner.Options{})
	if err != nil {
		return err
	}
	now := clock()
	rule, reasons := explainRules[q.ID], res.ExitReasons(now)
	mo := &matchOutcome{cooldown: &cooldownOutcome{}, db: scanDatabase{
		Status: dbNotNeeded, Sources: []scanDBSource{}, Licenses: []licenseJSON{}, MissingEcosystems: []string{},
	}}
	if rule.check == checkCooldown || q.ID == cihardening.RuleAdvisory {
		if mo, err = a.matchScan(ctx, res, dbFlag); err != nil {
			return err
		}
		if mo.cooldown == nil {
			// Matching did not get as far as an open database.
			if err := a.scanCooldown(ctx, res, mo, nil); err != nil {
				return err
			}
		}
		reasons = domain.SortExitReasons(slices.Concat(reasons, ruleDatabaseReasons(rule, res, mo)))
	}

	// base has the parts of a scan report that belong to the rule.
	var base scanReport
	var integrity, confusion, hardening []domain.Finding
	pol := &policyOutcome{}
	switch rule.check {
	case checkIntegrity:
		r, err := a.checkIntegrity(res, now)
		if err != nil {
			return err
		}
		integrity, base.Integrity = r.Findings, newIntegrityReport(r)
		base.Integrity.NotChecked = slices.DeleteFunc(base.Integrity.NotChecked, func(g scanIntegrityGap) bool {
			return g.Check != rule.gap && g.Check != lockintegrity.CheckAll
		})
	case checkConfusion:
		r, err := a.checkConfusion(res, now)
		if err != nil {
			return err
		}
		confusion, base.Confusion = r.Findings, newConfusionReport(r)
	case checkHardening:
		r, err := a.checkHardening(ctx, target, res, mo, now)
		if err != nil {
			return err
		}
		hardening, base.Hardening = r.Findings, newHardeningReport(r)
		base.Hardening.NotChecked = slices.DeleteFunc(base.Hardening.NotChecked, func(g scanHardeningGap) bool {
			return g.RuleID != q.ID
		})
	case checkCooldown:
		// Only to tell a violation from one that an exception accepts.
		if pol, err = a.evaluatePolicy(ctx, mo, nil, now); err != nil {
			return err
		}
		base.Cooldown = newCooldownReport(mo.cooldown, pol)
	}
	base.addFindings(res.Graph, mo, integrity, confusion, hardening, pol)

	var exit exitcode.Result
	exit.AddExitReasons(reasons)
	rep := newExplainReport(q, target, &explanation{status: explainRuleClear}, res, mo, &exit, now)
	rep.ConfigWarnings = a.configWarnings()
	switch rule.check {
	case checkIntegrity:
		rep.Integrity = &base.Integrity
	case checkConfusion:
		rep.Confusion = &base.Confusion
	case checkHardening:
		rep.Hardening = &base.Hardening
	case checkCooldown:
		rep.Cooldown = &base.Cooldown
	}
	keys := map[domain.FindingID]string{}
	for _, f := range ruleFindings(mo, integrity, confusion, hardening) {
		if f.Package != nil {
			keys[f.ID] = f.Package.Key()
		}
	}
	for _, f := range base.Findings {
		if f.RuleID != q.ID {
			continue
		}
		rep.Status = explainRuleFindings
		f.Policy = nil
		out := explainFinding{scanFinding: f, PathsTotalExact: true}
		if key, ok := keys[domain.FindingID(f.ID)]; ok {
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

// ruleFindings returns the findings of the checks in domain types.
func ruleFindings(mo *matchOutcome, lists ...[]domain.Finding) []domain.Finding {
	out := slices.Concat(lists...)
	if r := mo.cooldown.result; r != nil {
		for i := range r.Checks {
			out = append(out, r.Checks[i].Findings...)
		}
	}
	return out
}

// ruleDatabaseReasons returns why the database cannot answer the question
// about a rule. Problems with data that the rule does not use are left out.
func ruleDatabaseReasons(rule explainRule, res *scanner.Result, mo *matchOutcome) []domain.ExitReason {
	if rule.check == checkCooldown {
		if mo.cooldown.setting.Age == 0 {
			return nil // Turned off, which the report says.
		}
		if mo.db.Status == dbMissing {
			return mo.reasons
		}
		return mo.cooldown.reasons
	}
	if !slices.Contains(usedEcosystems(res), domain.EcosystemGitHubActions) {
		return nil
	}
	var out []domain.ExitReason
	for _, r := range mo.reasons {
		if r.Code != domain.ReasonDBMissing && r.Code != domain.ReasonDBStale {
			continue
		}
		eco := domain.Ecosystem(strings.TrimPrefix(r.Subject, dbupdate.SourcePrefix))
		if eco == domain.EcosystemGitHubActions || !slices.Contains(advisoryEcosystems, eco) {
			out = append(out, r)
		}
	}
	return out
}

func (a *app) writeExplainRuleText(w io.Writer, rep *explainReport) error {
	var b strings.Builder
	b.WriteString(a.loc.T("explain_title", map[string]any{"ID": rep.Query.ID}) + "\n\n")
	writeFields(&b, "", []textField{
		{a.loc.T("scan_label_target"), quote(rep.Target)},
		a.coverageField(rep.Coverage),
		{a.loc.T("explain_label_rule"), a.loc.T(explainRules[rep.Query.ID].text)},
	})
	var part scanReport
	for _, f := range rep.Findings {
		part.Findings = append(part.Findings, f.scanFinding)
	}
	nothing := ""
	switch {
	case rep.Integrity != nil:
		part.Integrity = *rep.Integrity
		a.writeIntegrityText(&b, &part)
	case rep.Confusion != nil:
		part.Confusion = *rep.Confusion
		a.writeConfusionText(&b, &part)
		if len(part.Confusion.Declared) == 0 {
			nothing = "explain_rule_no_internal"
		}
	case rep.Hardening != nil:
		part.Hardening = *rep.Hardening
		a.writeHardeningText(&b, &part)
		if part.Hardening.Workflows+part.Hardening.Actions == 0 {
			nothing = "explain_rule_no_workflows"
		}
	case rep.Cooldown != nil:
		part.Cooldown = *rep.Cooldown
		writeFields(&b, "", []textField{{a.loc.T("cooldown_label"), a.cooldownText(part.Cooldown)}})
		a.writeCooldownText(&b, &part)
	}
	if nothing != "" {
		b.WriteString("\n" + a.warn(a.loc.T(nothing)) + "\n")
	}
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
	database, coverage := false, false
	for _, r := range rep.Exit.Reasons {
		if r.Code == domain.ReasonDBMissing || r.Code == domain.ReasonDBStale {
			database = true
		} else {
			coverage = true
		}
	}
	if database {
		b.WriteString(a.warn(a.updateText("explain_rule_database")) + "\n")
	}
	if coverage && rep.Coverage.Files > 0 {
		b.WriteString(a.warn(a.loc.T("lookup_incomplete_coverage")) + "\n")
	}
	return a.finishText(w, &b)
}
