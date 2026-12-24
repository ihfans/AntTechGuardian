// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/policy"
)

// Policy statuses of a scan report.
const (
	// policyFail: at least one rule failed.
	policyFail = "fail"
	// policyIncomplete: no rule failed, but the scan is incomplete, so
	// this is not a pass.
	policyIncomplete = "incomplete"
	// policyWarn: no rule failed; at least one finding is a warning.
	policyWarn = "warn"
	// policyPass: no rule failed or warned.
	policyPass = "pass"
)

// scanPolicy is the "policy" object of the JSON report.
type scanPolicy struct {
	Status string `json:"status"`
	// FailSeverity is the lowest risk level that fails the scan.
	FailSeverity domain.RiskLevel `json:"fail_severity"`
	// Rules counts the findings per rule and action, failing rules first.
	Rules      []scanPolicyRule      `json:"rules"`
	Exceptions []scanPolicyException `json:"exceptions"`
}

type scanPolicyRule struct {
	ID       string              `json:"id"`
	Action   domain.PolicyAction `json:"action"`
	Findings int                 `json:"findings"`
}

type scanPolicyException struct {
	Rule    string `json:"rule"`
	Package string `json:"package"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
	// Status is applied, expired or unused.
	Status string `json:"status"`
}

// scanVerdict is the policy verdict of one finding.
type scanVerdict struct {
	Action domain.PolicyAction `json:"action"`
	Rules  []string            `json:"rules"`
	// Reason and Expires are set when an exception ignores the finding.
	Reason  string `json:"reason,omitempty"`
	Expires string `json:"expires,omitempty"`
}

// policyOutcome is the evaluated policy of one scan.
type policyOutcome struct {
	result     *domain.PolicyResult
	verdicts   map[domain.FindingID]policy.Verdict
	exceptions []policy.ExceptionOutcome
}

// verdict returns the JSON form of the verdict for a finding.
func (o *policyOutcome) verdict(id domain.FindingID) *scanVerdict {
	v, ok := o.verdicts[id]
	if !ok {
		return nil
	}
	out := &scanVerdict{Action: v.Action, Rules: v.Rules, Reason: v.Reason}
	if !v.Expires.IsZero() {
		out.Expires = v.Expires.UTC().Format(time.RFC3339)
	}
	return out
}

// checkPolicy reports an invalid policy before anything is scanned.
func (a *app) checkPolicy() error {
	if _, err := policy.New(a.cfg.Policy, clock(), nil); err != nil {
		return a.policyError(err)
	}
	return nil
}

func (a *app) policyError(err error) error {
	return exitcode.New(domain.ReasonPolicyInvalid, fmt.Errorf("%s", a.loc.T("policy_err_invalid", map[string]any{"Error": err.Error()})))
}

// evaluatePolicy applies the policy to every finding of a scan, whichever
// check produced it. rules are the findings of the source rules.
func (a *app) evaluatePolicy(ctx context.Context, mo *matchOutcome, rules []domain.Finding, now time.Time) (*policyOutcome, error) {
	var findings []domain.Finding
	if mo.result != nil {
		findings = append(findings, mo.result.Findings...)
	}
	exempt := map[domain.FindingID]bool{}
	if mo.cooldown != nil && mo.cooldown.result != nil {
		for i := range mo.cooldown.result.Checks {
			c := &mo.cooldown.result.Checks[i]
			findings = append(findings, c.Findings...)
			if c.Status == cooldown.Exempt {
				for _, f := range c.Findings {
					exempt[f.ID] = true
				}
			}
		}
	}
	findings = append(findings, rules...)

	e, err := policy.New(a.cfg.Policy, now, exempt)
	if err != nil {
		return nil, a.policyError(err)
	}
	res, err := e.Evaluate(ctx, &domain.ScanResult{Findings: findings})
	if err != nil {
		return nil, err
	}
	return &policyOutcome{result: res, verdicts: policy.Verdicts(res), exceptions: e.Exceptions(findings)}, nil
}

func (a *app) newPolicyReport(o *policyOutcome, code domain.ExitCode) scanPolicy {
	rep := scanPolicy{
		Status: policyPass, FailSeverity: a.cfg.Policy.FailSeverity,
		Rules: []scanPolicyRule{}, Exceptions: []scanPolicyException{},
	}
	type key struct {
		id     string
		action domain.PolicyAction
	}
	counts := map[key]int{}
	for _, d := range o.result.Decisions {
		counts[key{d.RuleID, d.Action}]++
		if d.Action == domain.PolicyWarn {
			rep.Status = policyWarn
		}
	}
	for k, n := range counts {
		rep.Rules = append(rep.Rules, scanPolicyRule{ID: k.id, Action: k.action, Findings: n})
	}
	order := map[domain.PolicyAction]int{domain.PolicyFail: 0, domain.PolicyWarn: 1, domain.PolicyIgnore: 2}
	slices.SortFunc(rep.Rules, func(x, y scanPolicyRule) int {
		return cmp.Or(order[x.Action]-order[y.Action], strings.Compare(x.ID, y.ID))
	})
	switch {
	case o.result.Failed():
		rep.Status = policyFail
	case code != domain.ExitOK:
		rep.Status = policyIncomplete
	}
	for _, x := range o.exceptions {
		rep.Exceptions = append(rep.Exceptions, scanPolicyException{
			Rule: x.Rule, Package: x.Package, Reason: x.Reason,
			Expires: x.Expires.UTC().Format(time.RFC3339), Status: string(x.Status),
		})
	}
	return rep
}

// policyRules lists the rules with the given action, for example
// "kev-block, severity-threshold".
func policyRules(p scanPolicy, action domain.PolicyAction) string {
	var out []string
	for _, r := range p.Rules {
		if r.Action == action {
			out = append(out, r.ID)
		}
	}
	return strings.Join(out, ", ")
}

// verdictText is the policy line of one finding.
func (a *app) verdictText(v *scanVerdict) string {
	if v == nil {
		return ""
	}
	key := "policy_finding_fail"
	switch v.Action {
	case domain.PolicyWarn:
		key = "policy_finding_warn"
	case domain.PolicyIgnore:
		key = "policy_finding_ignore"
	}
	return "      " + a.loc.T(key, map[string]any{"Rules": strings.Join(v.Rules, ", ")}) + "\n"
}

// writeExceptionsText lists every configured exception with its status, so
// that an accepted violation is never invisible.
func (a *app) writeExceptionsText(b *strings.Builder, p scanPolicy) {
	if len(p.Exceptions) == 0 {
		return
	}
	b.WriteString("\n" + a.loc.T("policy_exceptions_heading") + "\n")
	for _, x := range p.Exceptions {
		exp, _ := time.Parse(time.RFC3339, x.Expires)
		b.WriteString("  " + a.loc.T(policyExceptionKeys[policy.ExceptionStatus(x.Status)], map[string]any{
			"Rule": x.Rule, "Package": quote(x.Package), "Reason": quote(x.Reason), "Expires": formatExpiry(exp),
		}) + "\n")
	}
}

// policyStatusText is the closing policy line. It never calls the project safe.
func (a *app) policyStatusText(p scanPolicy) string {
	var text string
	paint := console.Yellow
	switch p.Status {
	case policyFail:
		text, paint = a.loc.T("policy_status_fail", map[string]any{"Rules": policyRules(p, domain.PolicyFail)}), console.Red
	case policyIncomplete:
		text = a.loc.T("policy_status_incomplete")
	case policyWarn:
		n := 0
		for _, r := range p.Rules {
			if r.Action == domain.PolicyWarn {
				n += r.Findings
			}
		}
		text = a.loc.T("policy_status_warn", map[string]any{"Count": n})
	default:
		text, paint = a.loc.T("policy_status_pass"), func(s string) string { return s }
	}
	if a.colorOut {
		text = paint(text)
	}
	if p.FailSeverity != config.DefaultFailSeverity {
		text += "\n" + a.loc.T("policy_threshold", map[string]any{
			"Level": p.FailSeverity.String(), "Default": config.DefaultFailSeverity.String(),
		})
	}
	return text
}

var policyExceptionKeys = map[policy.ExceptionStatus]string{
	policy.ExceptionApplied: "policy_exception_applied",
	policy.ExceptionExpired: "policy_exception_expired",
	policy.ExceptionUnused:  "policy_exception_unused",
}
