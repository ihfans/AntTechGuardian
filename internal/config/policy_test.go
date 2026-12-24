// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func loadPolicy(t *testing.T, yaml string, environ ...string) Policy {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, DefaultFile), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(Source{Dir: dir, Environ: environ})
	if err != nil {
		t.Fatalf("an invalid policy must not be a load error: %v", err)
	}
	return cfg.Policy
}

func TestPolicyValid(t *testing.T) {
	for _, yaml := range []string{"lang: en\n", "policy:\n", "policy: {}\n", "policy:\n  exceptions:\n"} {
		if p := loadPolicy(t, yaml); p.Err != nil || p.FailSeverity != domain.RiskHigh || len(p.Exceptions) != 0 {
			t.Errorf("%q: %+v", yaml, p)
		}
	}
	p := loadPolicy(t, `policy:
  fail_severity: medium
  exceptions:
    - rule: release-cooldown
      package: pkg:pypi/Demo_Pkg@1.0
      reason: Urgent fix, reviewed
      expires: 2027-01-05
    - rule: release-cooldown
      package: pkg:npm/%40acme/tool@2.0.0
      reason: Our own package
      expires: "2027-01-05T06:00:00+07:00"
`, "ANTGUARD_POLICY=x", "ANTGUARD_POLICY_FAIL_SEVERITY=low")
	if p.Err != nil || p.FailSeverity != domain.RiskMedium || len(p.Exceptions) != 2 {
		t.Fatalf("policy = %+v", p)
	}
	want := PolicyException{
		Rule: "release-cooldown", Package: "pkg:pypi/demo-pkg@1.0", Reason: "Urgent fix, reviewed",
		Expires: time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC),
	}
	if p.Exceptions[0] != want {
		t.Errorf("exception = %+v, want %+v", p.Exceptions[0], want)
	}
	if x := p.Exceptions[1]; x.Package != "pkg:npm/%40acme/tool@2.0.0" || !x.Expires.Equal(time.Date(2027, 1, 4, 23, 0, 0, 0, time.UTC)) {
		t.Errorf("exception = %+v", x)
	}
}

func TestPolicyInvalid(t *testing.T) {
	entry := func(rule, pkg, reason, expires string) string {
		return "policy:\n  exceptions:\n    - rule: " + rule + "\n      package: " + pkg + "\n      reason: " + reason + "\n      expires: " + expires + "\n"
	}
	ok := entry("release-cooldown", "pkg:pypi/demo@1.0", "ok", "2027-01-05")
	if p := loadPolicy(t, ok); p.Err != nil {
		t.Fatal(p.Err)
	}
	for name, tt := range map[string][2]string{
		"scalar section":     {"policy: strict\n", "must be a section"},
		"unknown key":        {"policy:\n  fail_severty: low\n", `unknown key "policy.fail_severty"`},
		"future syntax":      {"policies:\n  - id: x\n", `"policies" is not supported`},
		"bad severity":       {"policy:\n  fail_severity: severe\n", "not one of critical, high, medium, low"},
		"severity number":    {"policy:\n  fail_severity: 7\n", "not one of"},
		"severity unknown":   {"policy:\n  fail_severity: unknown\n", "not one of"},
		"severity info":      {"policy:\n  fail_severity: informational\n", "not one of"},
		"severity null":      {"policy:\n  fail_severity:\n", "not one of"},
		"exceptions map":     {"policy:\n  exceptions:\n    a: b\n", "must be a list"},
		"exception scalar":   {"policy:\n  exceptions:\n    - demo\n", "must have the keys"},
		"exception key":      {ok + "      expiry: 2027-01-01\n", `unknown key "expiry"`},
		"malware exception":  {entry("block-malware", "pkg:pypi/demo@1.0", "ok", "2027-01-05"), "does not accept exceptions"},
		"no version":         {entry("release-cooldown", "pkg:pypi/demo", "ok", "2027-01-05"), "one exact version"},
		"any version":        {entry("release-cooldown", `"pkg:pypi/demo@*"`, "ok", "2027-01-05"), "one exact version"},
		"range":              {entry("release-cooldown", `"pkg:pypi/demo@>=1.0"`, "ok", "2027-01-05"), "one exact version"},
		"plain name":         {entry("release-cooldown", "demo@1.0", "ok", "2027-01-05"), "is not a Package URL"},
		"unknown type":       {entry("release-cooldown", "pkg:nosuchtype/demo@1.0", "ok", "2027-01-05"), "unknown Package URL type"},
		"qualifiers":         {entry("release-cooldown", `"pkg:pypi/demo@1.0?repository_url=x"`, "ok", "2027-01-05"), "must not have qualifiers"},
		"no reason":          {entry("release-cooldown", "pkg:pypi/demo@1.0", `" "`, "2027-01-05"), "reason is required"},
		"control characters": {entry("release-cooldown", "pkg:pypi/demo@1.0", `"a\eb"`, "2027-01-05"), "control characters"},
		"no expiry":          {entry("release-cooldown", "pkg:pypi/demo@1.0", "ok", ""), "expires is required"},
		"bad expiry":         {entry("release-cooldown", "pkg:pypi/demo@1.0", "ok", "never"), "not a date"},
		"duplicate": {ok + "    - rule: release-cooldown\n      package: pkg:pypi/Demo@1.0\n      reason: again\n      expires: 2027-01-05\n",
			"already has an exception"},
	} {
		if p := loadPolicy(t, tt[0]); p.Err == nil || !strings.Contains(p.Err.Error(), tt[1]) {
			t.Errorf("%s: err = %v, want %q", name, p.Err, tt[1])
		}
	}
}
