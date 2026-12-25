// SPDX-License-Identifier: AGPL-3.0-or-later

// Package policy decides which findings fail a scan, with a fixed set of
// built-in rules:
//
//   - block-malware: a malicious package fails.
//   - kev-block: a vulnerability in the CISA KEV catalog fails.
//   - kev-ransomware: a KEV entry with known ransomware use fails.
//   - release-cooldown: a version that violates the release cooldown fails,
//     is a warning under the emergency exemption, and is ignored under an
//     exception that has not expired.
//   - severity-threshold: any other finding fails from the configured risk
//     level on (default high) and is a warning below it. A dependency
//     confusion finding is ignored under an exception for its rule.
//   - severity-unknown: a finding without a risk level fails, because
//     missing data is never taken for low risk.
//
// Every finding gets at least one decision, so none can pass unnoticed.
// The first three rules and severity-unknown cannot be relaxed.
package policy

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

// Identifiers of the built-in rules.
const (
	RuleMalware           = "block-malware"
	RuleKEV               = "kev-block"
	RuleKEVRansomware     = "kev-ransomware"
	RuleReleaseCooldown   = config.PolicyReleaseCooldown
	RuleSeverityThreshold = "severity-threshold"
	RuleSeverityUnknown   = "severity-unknown"
)

// Evaluator applies the built-in rules. It implements
// [domain.PolicyEvaluator].
type Evaluator struct {
	settings config.Policy
	now      time.Time
	exempt   map[domain.FindingID]bool
}

var _ domain.PolicyEvaluator = (*Evaluator)(nil)

// New returns an evaluator for the settings at time now. exempt holds the
// cooldown findings to which the emergency exemption applies. An invalid
// policy is an error, which callers report as
// [domain.ReasonPolicyInvalid].
func New(settings config.Policy, now time.Time, exempt map[domain.FindingID]bool) (*Evaluator, error) {
	if settings.Err != nil {
		return nil, settings.Err
	}
	if settings.FailSeverity < domain.RiskLow || !settings.FailSeverity.Valid() {
		return nil, fmt.Errorf("policy.fail_severity: %d is not a threshold", int(settings.FailSeverity))
	}
	for i, x := range settings.Exceptions {
		if x.Expires.Sub(now) > config.MaxExceptionTerm {
			return nil, fmt.Errorf("policy.exceptions[%d]: %w", i, i18n.NewError("cfg_exception_term", map[string]any{"Package": x.Package, "Expires": x.Expires.UTC().Format(time.RFC3339), "Days": int(config.MaxExceptionTerm / (24 * time.Hour))}))
		}
	}
	return &Evaluator{settings: settings, now: now, exempt: exempt}, nil
}

// Evaluate implements [domain.PolicyEvaluator].
func (e *Evaluator) Evaluate(ctx context.Context, r *domain.ScanResult) (*domain.PolicyResult, error) {
	out := &domain.PolicyResult{}
	for i := range r.Findings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out.Decisions = append(out.Decisions, e.decide(&r.Findings[i])...)
	}
	return out, nil
}

func (e *Evaluator) decide(f *domain.Finding) []domain.PolicyDecision {
	var out []domain.PolicyDecision
	add := func(rule string, action domain.PolicyAction) {
		out = append(out, domain.PolicyDecision{RuleID: rule, FindingID: f.ID, Action: action})
	}
	x := e.exception(f)
	if x != nil && !e.now.Before(x.Expires) {
		x = nil
	}
	accept := func(rule string) {
		out = append(out, domain.PolicyDecision{
			RuleID: rule, FindingID: f.ID, Action: domain.PolicyIgnore, Reason: x.Reason, Expires: x.Expires,
		})
	}
	if isCooldown(f) {
		switch {
		case e.exempt[f.ID]:
			add(RuleReleaseCooldown, domain.PolicyWarn)
		case x != nil:
			accept(RuleReleaseCooldown)
		default:
			add(RuleReleaseCooldown, domain.PolicyFail)
		}
		return out
	}
	s := &f.Risk.Signals
	if f.Kind == domain.FindingMalicious || s.Malicious {
		add(RuleMalware, domain.PolicyFail)
	}
	if s.KEV != nil {
		add(RuleKEV, domain.PolicyFail)
		if s.KEV.RansomwareUse == domain.RansomwareKnown {
			add(RuleKEVRansomware, domain.PolicyFail)
		}
	}
	switch {
	case f.Risk.Level == domain.RiskUnknown || !f.Risk.Level.Valid():
		add(RuleSeverityUnknown, domain.PolicyFail)
	case x != nil:
		accept(RuleSeverityThreshold)
	case f.Risk.Level >= e.settings.FailSeverity:
		add(RuleSeverityThreshold, domain.PolicyFail)
	default:
		add(RuleSeverityThreshold, domain.PolicyWarn)
	}
	return out
}

func isCooldown(f *domain.Finding) bool {
	return f.Kind == domain.FindingRule && f.RuleID == cooldown.RuleID
}

// exceptionRule returns the rule whose exceptions can accept f, or "" when
// nothing can.
func exceptionRule(f *domain.Finding) string {
	switch {
	case f.Package == nil:
		return "" // not about one version, such as an unpinned requirement
	case isCooldown(f):
		return config.PolicyReleaseCooldown
	case f.Kind != domain.FindingRule || f.Package.Unresolved || f.Risk.Level == domain.RiskUnknown || !f.Risk.Level.Valid():
		return ""
	}
	switch f.RuleID {
	case lockintegrity.RulePublic:
		return config.PolicyConfusionPublic
	case lockintegrity.RuleSearched:
		return config.PolicyConfusionSearched
	}
	return ""
}

// exception returns the exception for the rule and package version of f,
// expired or not, or nil.
func (e *Evaluator) exception(f *domain.Finding) *config.PolicyException {
	rule := exceptionRule(f)
	if rule == "" {
		return nil
	}
	purl := f.Identity().PURL
	i := slices.IndexFunc(e.settings.Exceptions, func(x config.PolicyException) bool { return x.Rule == rule && x.Package == purl })
	if i < 0 {
		return nil
	}
	return &e.settings.Exceptions[i]
}

// ExceptionStatus is what became of a configured exception.
type ExceptionStatus string

// Exception statuses.
const (
	// ExceptionApplied: the exception accepts a violation of this scan.
	ExceptionApplied ExceptionStatus = "applied"
	// ExceptionExpired: the exception expired and accepts nothing.
	ExceptionExpired ExceptionStatus = "expired"
	// ExceptionUnused: no violation needs the exception.
	ExceptionUnused ExceptionStatus = "unused"
)

// ExceptionOutcome is a configured exception with its status.
type ExceptionOutcome struct {
	config.PolicyException
	Status ExceptionStatus
}

// Exceptions returns the status of every configured exception for the
// findings of a scan, in configuration order.
func (e *Evaluator) Exceptions(findings []domain.Finding) []ExceptionOutcome {
	used := map[*config.PolicyException]bool{}
	for i := range findings {
		if f := &findings[i]; !e.exempt[f.ID] {
			if x := e.exception(f); x != nil {
				used[x] = true
			}
		}
	}
	out := make([]ExceptionOutcome, 0, len(e.settings.Exceptions))
	for i := range e.settings.Exceptions {
		x := &e.settings.Exceptions[i]
		st := ExceptionUnused
		switch {
		case !e.now.Before(x.Expires):
			st = ExceptionExpired
		case used[x]:
			st = ExceptionApplied
		}
		out = append(out, ExceptionOutcome{*x, st})
	}
	return out
}

// Verdict combines the decisions for one finding.
type Verdict struct {
	// Action is the strongest action: fail, then warn, then ignore.
	Action domain.PolicyAction
	// Rules are the rules with that action.
	Rules []string
	// Reason and Expires are those of the exception, for an ignored
	// finding.
	Reason  string
	Expires time.Time
}

// Verdicts groups the decisions of a result by finding.
func Verdicts(r *domain.PolicyResult) map[domain.FindingID]Verdict {
	out := map[domain.FindingID]Verdict{}
	for _, d := range r.Decisions {
		v, seen := out[d.FindingID]
		switch {
		case !seen || rank(d.Action) > rank(v.Action):
			v = Verdict{Action: d.Action, Rules: []string{d.RuleID}, Reason: d.Reason, Expires: d.Expires}
		case d.Action == v.Action && !slices.Contains(v.Rules, d.RuleID):
			v.Rules = append(v.Rules, d.RuleID)
		}
		out[d.FindingID] = v
	}
	return out
}

func rank(a domain.PolicyAction) int {
	switch a {
	case domain.PolicyIgnore:
		return 0
	case domain.PolicyWarn:
		return 1
	}
	return 2 // fail, and anything unknown
}
