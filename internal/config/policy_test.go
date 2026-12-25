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

// TestExceptionPackage: the package of an exception is brought into the form
// a scan reports, or is an error.
func TestExceptionPackage(t *testing.T) {
	load := func(rule, pkg string) Policy {
		return loadPolicy(t, "policy:\n  exceptions:\n    - rule: "+rule+"\n      package: \""+pkg+"\"\n      reason: ok\n      expires: 2027-01-05\n")
	}
	for in, want := range map[string]string{
		"pkg:npm/acme-tool@1.0.0":          "pkg:npm/acme-tool@1.0.0",
		"pkg:npm/%40acme/tool@1.0.0":       "pkg:npm/%40acme/tool@1.0.0",
		"pkg:npm/@acme/tool@1.0.0":         "pkg:npm/%40acme/tool@1.0.0",
		"pkg:npm/%40acme%2Ftool@1.0.0":     "pkg:npm/%40acme/tool@1.0.0",
		"pkg:npm/%40Acme/Tool@1.0.0":       "pkg:npm/%40Acme/Tool@1.0.0", // npm names are case sensitive
		"pkg:pypi/Acme_.Utils@1.0-RC1":     "pkg:pypi/acme-utils@1.0rc1",
		"pkg:pypi/acme-utils@1.0":          "pkg:pypi/acme-utils@1.0", // not 1.0.0
		"pkg:cargo/acme_core@1.0.0-beta.1": "pkg:cargo/acme_core@1.0.0-beta.1",
		"PKG:CARGO/acme_core@1.0.0+build":  "pkg:cargo/acme_core@1.0.0%2Bbuild",
	} {
		for _, rule := range ExceptionRules() {
			p := load(rule, in)
			if p.Err != nil || len(p.Exceptions) != 1 || p.Exceptions[0].Package != want || p.Exceptions[0].Rule != rule {
				t.Errorf("%s %s: %+v, want %s", rule, in, p, want)
			}
		}
	}
	for in, want := range map[string]string{
		"pkg:npm/%40acme@1.0.0":                       "not a scope or prefix",
		"pkg:npm/%40acme/%2A@1.0.0":                   "not a scope or prefix",
		"pkg:npm/acme-*@1.0.0":                        "not a scope or prefix",
		"pkg:npm/*@1.0.0":                             "matches every package",
		"pkg:npm/%2540acme/tool@1.0.0":                "is not an npm name",
		"pkg:npm/acme/tool@1.0.0":                     "is not an npm name",
		"pkg:pypi/acme/tool@1.0.0":                    "is not a Python project name",
		"pkg:github/actions/checkout@v4.1.0":          "npm, pypi",
		"pkg:docker/alpine@3.20":                      "npm, pypi",
		"pkg:npm/acme-tool":                           "one exact version",
		"pkg:npm/acme-tool@*":                         "one exact version",
		"pkg:npm/acme-tool@1.x":                       "one exact version",
		"pkg:npm/acme-tool@^1.0.0":                    "one exact version",
		"pkg:npm/acme-tool@~1.0.0":                    "one exact version",
		"pkg:npm/acme-tool@latest":                    "one exact version",
		"pkg:npm/acme-tool@v1.0.0":                    "one exact version",
		"pkg:npm/acme-tool@1.0.0%20":                  "one exact version",
		"pkg:pypi/acme-tool@==1.0":                    "one exact version",
		"pkg:pypi/acme-tool@1.0?repository_url=x":     "must not have qualifiers",
		"pkg:pypi/acme-tool@1.0#sub":                  "must not have qualifiers",
		"acme-tool@1.0.0":                             "is not a Package URL",
		"pkg:npm/acme-tool@1.0.0,pkg:npm/other@1.0.0": "",
	} {
		for _, rule := range ExceptionRules() {
			if p := load(rule, in); p.Err == nil || len(p.Exceptions) != 0 || !strings.Contains(p.Err.Error(), want) {
				t.Errorf("%s %s: %+v, want %q", rule, in, p, want)
			}
		}
	}

	// Only the release cooldown covers Go modules.
	const module = "pkg:golang/github.com/BurntSushi/toml@v1.6.0"
	if p := load(PolicyReleaseCooldown, module); p.Err != nil || p.Exceptions[0].Package != "pkg:golang/github.com/burntsushi/toml@v1.6.0" {
		t.Errorf("%+v", p)
	}
	if p := load(PolicyConfusionPublic, module); p.Err == nil || !strings.Contains(p.Err.Error(), "only cover npm, pypi and cargo") {
		t.Errorf("%+v", p)
	}
	for in, want := range map[string]string{
		"pkg:golang/example.com/acme/v2@v2.1.0":                          "",
		"pkg:golang/example.com/acme@v2.1.0%2Bincompatible":              "",
		"pkg:golang/example.com/acme@v0.0.0-20260102030405-abcdefabcdef": "",
		"pkg:golang/example.com/acme-*@v1.0.0":                           "one Go module",
		"pkg:golang/example.com/%2A@v1.0.0":                              "one Go module",
		"pkg:golang/stdlib@v1.26.0":                                      "one Go module",
		"pkg:golang/example.com/acme@1.0.0":                              "one exact version",
		"pkg:golang/example.com/acme@v1.0":                               "one exact version",
		"pkg:golang/example.com/acme@latest":                             "one exact version",
		"pkg:golang/example.com/acme@go1.26.0":                           "one exact version",
		"pkg:golang/example.com/acme@v2.1.0":                             "major version does not fit",
	} {
		p := load(PolicyReleaseCooldown, in)
		if want == "" && (p.Err != nil || p.Exceptions[0].Package != in) || want != "" && (p.Err == nil || !strings.Contains(p.Err.Error(), want)) {
			t.Errorf("%s: %+v, want %q", in, p, want)
		}
	}
	for _, rule := range []string{"AG-DEPCONF-*", "AG-DEPCONF", "ag-depconf-001", "AG-DEPCONF-003", "AG-LOCK-005", "severity-threshold", "severity-unknown", "kev-block", "\"*\"", ""} {
		if p := load(rule, "pkg:npm/acme-tool@1.0.0"); p.Err == nil || !strings.Contains(p.Err.Error(), "does not accept exceptions") {
			t.Errorf("rule %q: %+v", rule, p)
		}
	}

	// One package can have one exception per rule. Different spellings of
	// the same package are the same exception.
	entry := func(rule, pkg string) string {
		return "    - rule: " + rule + "\n      package: " + pkg + "\n      reason: ok\n      expires: 2027-01-05\n"
	}
	head := "policy:\n  exceptions:\n"
	all := head
	for _, rule := range ExceptionRules() {
		all += entry(rule, "pkg:pypi/acme-tool@1.0")
	}
	if p := loadPolicy(t, all); p.Err != nil || len(p.Exceptions) != 3 {
		t.Errorf("%+v", p)
	}
	dup := head + entry(PolicyConfusionPublic, "pkg:pypi/acme-tool@1.0") + entry(PolicyConfusionPublic, "pkg:pypi/Acme.Tool@1.0")
	if p := loadPolicy(t, dup); p.Err == nil || !strings.Contains(p.Err.Error(), "already has an exception") {
		t.Errorf("%+v", p)
	}
}

// FuzzExceptionPackage: an accepted package is in canonical form and names
// one package and one version.
func FuzzExceptionPackage(f *testing.F) {
	for _, s := range []string{
		"pkg:npm/%40acme%2Ftool@1.0.0", "pkg:npm/@acme/tool@1.0.0", "pkg:pypi/Acme_.Utils@1.0-RC1", "pkg:cargo/acme_core@1.0.0+b",
		"pkg:npm/acme-*@1.0.0", "pkg:npm/%2540a/b@1.0.0", "pkg:pypi/a@1!2.0", "pkg:npm/a@latest",
		"pkg:golang/github.com/BurntSushi/toml@v1.6.0", "pkg:golang/example.com/a/v2@v2.0.0", "pkg:golang/a.b/*@v1.0.0",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		purl, err := exceptionPackage(s)
		if err != nil {
			return
		}
		for _, rule := range ExceptionRules() {
			p, err := reportedPackage(rule, purl)
			if err != nil {
				continue
			}
			again, err := exceptionPackage(p)
			if err != nil {
				t.Fatalf("%q gives %q: %v", s, p, err)
			}
			if again, err = reportedPackage(rule, again); err != nil || again != p {
				t.Fatalf("%q gives %q, then %q, %v", s, p, again, err)
			}
			if strings.ContainsAny(p, "*<>|^, ") || strings.Contains(p, "%2A") || strings.Contains(p, "%2F") {
				t.Fatalf("%q gives %q", s, p)
			}
		}
	})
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
