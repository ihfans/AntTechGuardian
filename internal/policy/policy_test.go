// SPDX-License-Identifier: AGPL-3.0-or-later

package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/engine/risk"
)

var now = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func finding(t *testing.T, kind domain.FindingKind, subject string, r domain.Risk) domain.Finding {
	t.Helper()
	loc := domain.Location{Path: "requirements.txt"}
	p, err := domain.NewPackage("pkg:pypi/demo@1.0", "demo", domain.ScopeProd, domain.RelationshipDirect, loc)
	if err != nil {
		t.Fatal(err)
	}
	f := domain.Finding{Kind: kind, Package: p, Location: loc, Risk: r}
	if kind == domain.FindingRule {
		f.RuleID = subject
	} else {
		f.AdvisoryID = domain.AdvisoryID(subject)
	}
	if err := f.AssignID(); err != nil {
		t.Fatal(err)
	}
	return f
}

func evaluate(t *testing.T, s config.Policy, exempt map[domain.FindingID]bool, fs ...domain.Finding) (*domain.PolicyResult, []Verdict) {
	t.Helper()
	e, err := New(s, now, exempt)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.Evaluate(t.Context(), &domain.ScanResult{Findings: fs})
	if err != nil {
		t.Fatal(err)
	}
	m := Verdicts(r)
	out := make([]Verdict, len(fs))
	for i := range fs {
		v, ok := m[fs[i].ID]
		if !ok {
			t.Fatalf("finding %d has no verdict", i)
		}
		out[i] = v
	}
	return r, out
}

func TestBuiltInRules(t *testing.T) {
	kev := &domain.KEV{RansomwareUse: domain.RansomwareUnknown}
	ransomware := &domain.KEV{RansomwareUse: domain.RansomwareKnown}
	rated := func(in risk.Input) domain.Risk { in.KEVKnown = true; return risk.Evaluate(in, now) }
	vuln := domain.FindingVulnerability
	tests := []struct {
		name      string
		kind      domain.FindingKind
		subject   string
		risk      domain.Risk
		threshold domain.RiskLevel
		action    domain.PolicyAction
		rules     []string
	}{
		{"critical", vuln, "CVE-2026-0001", rated(risk.Input{Rating: domain.RatingCritical}), domain.RiskHigh, domain.PolicyFail, []string{RuleSeverityThreshold}},
		{"high", vuln, "CVE-2026-0001", rated(risk.Input{Rating: domain.RatingHigh}), domain.RiskHigh, domain.PolicyFail, []string{RuleSeverityThreshold}},
		{"medium", vuln, "CVE-2026-0001", rated(risk.Input{Rating: domain.RatingMedium}), domain.RiskHigh, domain.PolicyWarn, []string{RuleSeverityThreshold}},
		{"low", vuln, "CVE-2026-0001", rated(risk.Input{Rating: domain.RatingLow}), domain.RiskHigh, domain.PolicyWarn, []string{RuleSeverityThreshold}},
		{"none", vuln, "CVE-2026-0001", rated(risk.Input{Rating: domain.RatingNone}), domain.RiskHigh, domain.PolicyWarn, []string{RuleSeverityThreshold}},
		{"no rating is not low", vuln, "CVE-2026-0001", rated(risk.Input{}), domain.RiskCritical, domain.PolicyFail, []string{RuleSeverityUnknown}},
		{"medium in KEV", vuln, "CVE-2026-0001", rated(risk.Input{Rating: domain.RatingMedium, KEV: kev}), domain.RiskCritical, domain.PolicyFail, []string{RuleKEV}},
		{"ransomware", vuln, "CVE-2026-0001", rated(risk.Input{Rating: domain.RatingLow, KEV: ransomware}), domain.RiskCritical, domain.PolicyFail, []string{RuleKEV, RuleKEVRansomware, RuleSeverityThreshold}},
		{"malware", domain.FindingMalicious, "MAL-2026-1", rated(risk.Input{Malicious: true}), domain.RiskHigh, domain.PolicyFail, []string{RuleMalware, RuleSeverityThreshold}},
		{"malware without risk", domain.FindingMalicious, "MAL-2026-1", domain.Risk{}, domain.RiskCritical, domain.PolicyFail, []string{RuleMalware, RuleSeverityUnknown}},
		{"high above a critical threshold", vuln, "CVE-2026-0001", rated(risk.Input{Rating: domain.RatingHigh}), domain.RiskCritical, domain.PolicyWarn, []string{RuleSeverityThreshold}},
		{"low threshold", vuln, "CVE-2026-0001", rated(risk.Input{Rating: domain.RatingLow}), domain.RiskLow, domain.PolicyFail, []string{RuleSeverityThreshold}},
		{"medium rule finding", domain.FindingRule, "AG-LOCK-002", domain.Risk{Level: domain.RiskMedium, Model: "m"}, domain.RiskHigh, domain.PolicyWarn, []string{RuleSeverityThreshold}},
		{"high rule finding", domain.FindingRule, "AG-LOCK-001", domain.Risk{Level: domain.RiskHigh, Model: "m"}, domain.RiskHigh, domain.PolicyFail, []string{RuleSeverityThreshold}},
		{"unrated rule finding", domain.FindingRule, "AG-NEW-001", domain.Risk{}, domain.RiskHigh, domain.PolicyFail, []string{RuleSeverityUnknown}},
		{"cooldown", domain.FindingRule, cooldown.RuleID, domain.Risk{}, domain.RiskHigh, domain.PolicyFail, []string{RuleReleaseCooldown}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, vs := evaluate(t, config.Policy{FailSeverity: tt.threshold}, nil, finding(t, tt.kind, tt.subject, tt.risk))
			if vs[0].Action != tt.action || !slices.Equal(vs[0].Rules, tt.rules) {
				t.Errorf("verdict %+v, want %s %v", vs[0], tt.action, tt.rules)
			}
			want := domain.ExitOK
			if tt.action == domain.PolicyFail {
				want = domain.ExitPolicyFail
			}
			if got := domain.ResolveExitCode(r.ExitReasons()); got != want {
				t.Errorf("exit %d, want %d", got, want)
			}
		})
	}
}

func TestCooldownExceptions(t *testing.T) {
	tooNew := finding(t, domain.FindingRule, cooldown.RuleID, domain.Risk{})
	exception := func(purl string, in time.Duration) config.Policy {
		return config.Policy{FailSeverity: domain.RiskHigh, Exceptions: []config.PolicyException{
			{Rule: RuleReleaseCooldown, Package: purl, Reason: "reviewed", Expires: now.Add(in)},
		}}
	}
	tests := []struct {
		name   string
		policy config.Policy
		exempt bool
		action domain.PolicyAction
		status ExceptionStatus
	}{
		{"applied", exception("pkg:pypi/demo@1.0", time.Hour), false, domain.PolicyIgnore, ExceptionApplied},
		{"expired", exception("pkg:pypi/demo@1.0", -time.Hour), false, domain.PolicyFail, ExceptionExpired},
		{"expires now", exception("pkg:pypi/demo@1.0", 0), false, domain.PolicyFail, ExceptionExpired},
		{"other version", exception("pkg:pypi/demo@1.1", time.Hour), false, domain.PolicyFail, ExceptionUnused},
		{"other package", exception("pkg:pypi/other@1.0", time.Hour), false, domain.PolicyFail, ExceptionUnused},
		{"emergency exemption wins", exception("pkg:pypi/demo@1.0", time.Hour), true, domain.PolicyWarn, ExceptionUnused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exempt := map[domain.FindingID]bool{tooNew.ID: tt.exempt}
			_, vs := evaluate(t, tt.policy, exempt, tooNew)
			if vs[0].Action != tt.action || (tt.action == domain.PolicyIgnore) != (vs[0].Reason == "reviewed") {
				t.Errorf("verdict %+v, want %s", vs[0], tt.action)
			}
			e, _ := New(tt.policy, now, exempt)
			if got := e.Exceptions([]domain.Finding{tooNew}); len(got) != 1 || got[0].Status != tt.status {
				t.Errorf("exceptions %+v, want %s", got, tt.status)
			}
		})
	}

	// An accepted cooldown violation never covers other findings of the
	// same version.
	malware := finding(t, domain.FindingMalicious, "MAL-2026-1", risk.Evaluate(risk.Input{Malicious: true}, now))
	r, vs := evaluate(t, exception("pkg:pypi/demo@1.0", time.Hour), nil, tooNew, malware)
	if vs[0].Action != domain.PolicyIgnore || vs[1].Action != domain.PolicyFail || !r.Failed() {
		t.Errorf("verdicts = %+v", vs)
	}
}

func TestConfusionExceptions(t *testing.T) {
	high := domain.Risk{Level: domain.RiskHigh, Model: lockintegrity.ConfusionModel}
	public := finding(t, domain.FindingRule, lockintegrity.RulePublic, high)
	const demo = "pkg:pypi/demo@1.0"
	unresolved := finding(t, domain.FindingRule, lockintegrity.RulePublic, high)
	unresolved.Package.Unresolved = true
	noPackage := finding(t, domain.FindingRule, lockintegrity.RulePublic, high)
	noPackage.Package = nil
	otherFile := finding(t, domain.FindingRule, lockintegrity.RulePublic, high)
	otherFile.Location.Path = "other/requirements.txt"
	for _, f := range []*domain.Finding{&noPackage, &otherFile} {
		if err := f.AssignID(); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name    string
		finding domain.Finding
		rule    string
		pkg     string
		in      time.Duration
		action  domain.PolicyAction
		status  ExceptionStatus
	}{
		{"applied", public, lockintegrity.RulePublic, demo, time.Hour, domain.PolicyIgnore, ExceptionApplied},
		{"every file", otherFile, lockintegrity.RulePublic, demo, time.Hour, domain.PolicyIgnore, ExceptionApplied},
		{"other rule applied", finding(t, domain.FindingRule, lockintegrity.RuleSearched, high), lockintegrity.RuleSearched, demo, time.Hour, domain.PolicyIgnore, ExceptionApplied},
		{"expired", public, lockintegrity.RulePublic, demo, -time.Hour, domain.PolicyFail, ExceptionExpired},
		{"expires now", public, lockintegrity.RulePublic, demo, 0, domain.PolicyFail, ExceptionExpired},
		{"other version", public, lockintegrity.RulePublic, "pkg:pypi/demo@1.0.0", time.Hour, domain.PolicyFail, ExceptionUnused},
		{"other package", public, lockintegrity.RulePublic, "pkg:pypi/demo2@1.0", time.Hour, domain.PolicyFail, ExceptionUnused},
		{"other ecosystem", public, lockintegrity.RulePublic, "pkg:npm/demo@1.0", time.Hour, domain.PolicyFail, ExceptionUnused},
		{"other confusion rule", public, lockintegrity.RuleSearched, demo, time.Hour, domain.PolicyFail, ExceptionUnused},
		{"cooldown exception", public, RuleReleaseCooldown, demo, time.Hour, domain.PolicyFail, ExceptionUnused},
		{"no exact version", unresolved, lockintegrity.RulePublic, demo, time.Hour, domain.PolicyFail, ExceptionUnused},
		{"no package", noPackage, lockintegrity.RulePublic, demo, time.Hour, domain.PolicyFail, ExceptionUnused},
		{"no risk level", finding(t, domain.FindingRule, lockintegrity.RulePublic, domain.Risk{}), lockintegrity.RulePublic, demo, time.Hour, domain.PolicyFail, ExceptionUnused},
		{"cooldown finding", finding(t, domain.FindingRule, cooldown.RuleID, domain.Risk{}), lockintegrity.RulePublic, demo, time.Hour, domain.PolicyFail, ExceptionUnused},
		{"lockfile integrity", finding(t, domain.FindingRule, lockintegrity.RuleRegistry, high), lockintegrity.RulePublic, demo, time.Hour, domain.PolicyFail, ExceptionUnused},
		{"vulnerability", finding(t, domain.FindingVulnerability, "CVE-2026-0001", high), lockintegrity.RulePublic, demo, time.Hour, domain.PolicyFail, ExceptionUnused},
		{"malware", finding(t, domain.FindingMalicious, "MAL-2026-1", high), lockintegrity.RulePublic, demo, time.Hour, domain.PolicyFail, ExceptionUnused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := config.Policy{FailSeverity: domain.RiskHigh, Exceptions: []config.PolicyException{
				{Rule: tt.rule, Package: tt.pkg, Reason: "reviewed", Expires: now.Add(tt.in)},
			}}
			_, vs := evaluate(t, s, nil, tt.finding)
			v := vs[0]
			if v.Action != tt.action {
				t.Errorf("verdict %+v, want %s", v, tt.action)
			}
			if v.Action == domain.PolicyIgnore &&
				(v.Reason != "reviewed" || !v.Expires.Equal(now.Add(tt.in)) || !slices.Equal(v.Rules, []string{RuleSeverityThreshold})) {
				t.Errorf("verdict %+v", v)
			}
			e, _ := New(s, now, nil)
			if got := e.Exceptions([]domain.Finding{tt.finding}); len(got) != 1 || got[0].Status != tt.status {
				t.Errorf("exceptions %+v, want %s", got, tt.status)
			}
		})
	}
}

func TestInvalidPolicy(t *testing.T) {
	broken := errors.New("broken")
	if _, err := New(config.Policy{FailSeverity: domain.RiskHigh, Err: broken}, now, nil); !errors.Is(err, broken) {
		t.Errorf("err = %v", err)
	}
	for _, l := range []domain.RiskLevel{domain.RiskUnknown, domain.RiskInformational, 99, -1} {
		if _, err := New(config.Policy{FailSeverity: l}, now, nil); err == nil {
			t.Errorf("threshold %d accepted", int(l))
		}
	}
	long := config.Policy{FailSeverity: domain.RiskHigh, Exceptions: []config.PolicyException{
		{Package: "pkg:pypi/demo@1.0", Expires: now.Add(config.MaxExceptionTerm + time.Second)},
	}}
	if _, err := New(long, now, nil); err == nil || !strings.Contains(err.Error(), "more than 90 days") {
		t.Errorf("err = %v", err)
	}
	long.Exceptions[0].Expires = now.Add(config.MaxExceptionTerm)
	if _, err := New(long, now, nil); err != nil {
		t.Errorf("exactly 90 days: %v", err)
	}
}
