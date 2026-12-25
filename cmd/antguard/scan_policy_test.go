// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

var policyNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// cooldownException is an .antguard.yaml that accepts semver 7.5.2.
func cooldownException(expires string) string {
	return "policy:\n  exceptions:\n    - rule: release-cooldown\n      package: pkg:npm/semver@7.5.2\n" +
		"      reason: Urgent fix, reviewed by hand\n      expires: " + expires + "\n"
}

// TestScanPolicyException: an exception accepts one violation until it
// expires, and the violation stays in the report.
func TestScanPolicyException(t *testing.T) {
	setClock(t, policyNow)
	db := newTestDB(t, policyNow.Add(-time.Hour), testEcosystems)
	addTestReleases(t, db, domain.EcosystemNPM, policyNow, policyNow.Add(-time.Hour),
		storage.Release{Name: "semver", Version: "7.5.2", Published: policyNow.Add(-24 * time.Hour)})
	scan := func(config string, args ...string) result {
		files := npmLock("7.5.2")
		files[".antguard.yaml"] = config
		return scanIn(t, temprepo.New(t, files, temprepo.Options{}), append([]string{"scan", "--db-path", db}, args...)...)
	}

	r := scan(cooldownException("2027-01-05"), "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitOK || releaseCounts(rep) != [3]int{0, 0, 1} ||
		rep.Cooldown.Summary.Excepted != 1 || rep.Cooldown.Summary.Violations != 0 {
		t.Fatalf("applied: exit %d cooldown %+v", r.code, rep.Cooldown)
	}
	v := rep.findingsOf(checkCooldown)[0].Policy
	if v.Action != domain.PolicyIgnore || v.Reason != "Urgent fix, reviewed by hand" || v.Expires != "2027-01-05T00:00:00Z" ||
		len(rep.findingsOf(checkCooldown)[0].Evidence) == 0 {
		t.Errorf("verdict = %+v", v)
	}
	if x := rep.Policy.Exceptions; len(x) != 1 || x[0].Status != "applied" {
		t.Errorf("exceptions = %+v", x)
	}
	for _, lang := range []string{"en", "id"} {
		golden.AssertString(t, "scan_policy_exception."+lang+".txt", scan(cooldownException("2027-01-05"), "--lang", lang, "--quiet").stdout)
	}

	r = scan(cooldownException("2026-12-24"), "--output", "json")
	rep = decodeScan(t, r)
	if r.code != domain.ExitPolicyFail || releaseCounts(rep) != [3]int{1, 0, 0} || rep.Policy.Exceptions[0].Status != "expired" {
		t.Errorf("expired: exit %d policy %+v", r.code, rep.Policy)
	}
	if r = scan(cooldownException("2027-06-01")); r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "more than 90 days") {
		t.Errorf("too long: exit %d %s", r.code, r.stderr)
	}
}

// TestScanCooldownExceptionSpelling: an exception applies to every spelling
// of the same PyPI release and Go module.
func TestScanCooldownExceptionSpelling(t *testing.T) {
	setClock(t, policyNow)
	recent := policyNow.Add(-24 * time.Hour)
	for name, tt := range map[string]struct {
		eco     domain.Ecosystem
		release storage.Release
		files   map[string]string
		pkg     string
	}{
		"PyPI": {
			domain.EcosystemPyPI, storage.Release{Name: "acme-utils", Version: "1.0rc1", Published: recent},
			map[string]string{"requirements.txt": "Acme.Utils==1.0-RC1\n"}, "pkg:pypi/acme__UTILS@1.0.RC1",
		},
		"Go": {
			domain.EcosystemGo, storage.Release{Name: "example.com/Acme/utils", Version: "v1.0.0", Published: recent},
			map[string]string{
				"go.mod": "module example.com/app\n\ngo 1.26.0\n\nrequire example.com/Acme/utils v1.0.0\n",
				"go.sum": "example.com/Acme/utils v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\nexample.com/Acme/utils v1.0.0/go.mod h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n",
			}, "pkg:golang/example.com/Acme/utils@v1.0.0",
		},
	} {
		t.Run(name, func(t *testing.T) {
			db := newTestDB(t, policyNow.Add(-time.Hour), testEcosystems)
			addTestReleases(t, db, tt.eco, policyNow, policyNow.Add(-time.Hour), tt.release)
			before := decodeScan(t, scanIn(t, temprepo.New(t, tt.files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json"))
			if releaseCounts(before) != [3]int{1, 0, 0} {
				t.Fatalf("without exception: %+v", before.Cooldown)
			}
			tt.files[".antguard.yaml"] = exceptions("release-cooldown " + tt.pkg + " 2027-01-05")
			rep := decodeScan(t, scanIn(t, temprepo.New(t, tt.files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json"))
			if releaseCounts(rep) != [3]int{0, 0, 1} || rep.Policy.Exceptions[0].Status != "applied" {
				t.Errorf("cooldown %+v exceptions %+v", rep.Cooldown.Summary, rep.Policy.Exceptions)
			}
		})
	}
}

// TestScanInvalidPolicy: an invalid policy stops the scan with exit code
// 3, but does not break commands that evaluate no policy.
func TestScanInvalidPolicy(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for _, config := range []string{"policies: []\n", "policy:\n  fail_severity: severe\n", "policy: off\n",
		exceptions("release-cooldown pkg:npm/acme-*@1.0.0 2027-01-05"), exceptions("release-cooldown pkg:github/actions/checkout@v4.1.0 2027-01-05"),
	} {
		files := npmLock("7.5.1")
		files[".antguard.yaml"] = config
		dir := temprepo.New(t, files, temprepo.Options{})
		if r := scanIn(t, dir, "scan", "--db-path", db); r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "invalid policy:") || r.stdout != "" {
			t.Errorf("%q: exit %d\n%s%s", config, r.code, r.stdout, r.stderr)
		}
		if r := scanIn(t, dir, "--lang", "id", "scan", "--db-path", db); !strings.Contains(r.stderr, "policy tidak valid:") {
			t.Errorf("id: %s", r.stderr)
		}
		if r := scanIn(t, dir, "explain", "CVE-2022-25883", "--db-path", db); r.code != domain.ExitOK {
			t.Errorf("explain: exit %d %s", r.code, r.stderr)
		}
	}
}

// TestScanWarningsDoNotFail: medium lockfile findings are warnings, are
// still listed, and never read as a clean result. fail_severity can make
// them fail.
func TestScanWarningsDoNotFail(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	files := npmLock("7.5.2")
	files["package-lock.json"] = strings.Replace(files["package-lock.json"], `"integrity"`, `"x-integrity"`, 1)
	dir := temprepo.New(t, files, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if got := integritySummary(rep); r.code != domain.ExitOK || !slices.Equal(got, []string{"004 medium semver"}) {
		t.Fatalf("exit %d findings %v", r.code, got)
	}
	if rep.Policy.Status != policyWarn || rep.findingsOf(checkIntegrity)[0].Policy.Action != domain.PolicyWarn {
		t.Errorf("policy = %+v", rep.Policy)
	}
	if r = scanIn(t, dir, "scan", "--db-path", db); !strings.Contains(r.stdout, "Policy: passed with warnings (1)") {
		t.Errorf("text:\n%s", r.stdout)
	}
	files[".antguard.yaml"] = "policy:\n  fail_severity: medium\n"
	r = scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
	if got := reasonCodes(decodeScan(t, r)); r.code != domain.ExitPolicyFail || !slices.Equal(got, []string{"POLICY_FAIL severity-threshold"}) {
		t.Errorf("fail_severity medium: exit %d %v", r.code, got)
	}
	// A changed threshold is visible in the text report.
	if r = scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db); !strings.Contains(r.stdout, "fail_severity is medium (default high)") {
		t.Errorf("text:\n%s", r.stdout)
	}
}

// TestScanPolicyWithIncompleteScan: exit code 3 wins, the policy failure
// stays visible, and an incomplete scan without failure is not a pass.
func TestScanPolicyWithIncompleteScan(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	addTestKEV(t, db, testKEVEntry("CVE-2022-25883", domain.RansomwareKnown))
	files := npmLock("7.5.1")
	files["Gemfile.lock"] = "GEM\n"
	r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	want := []string{
		"COVERAGE_UNSUPPORTED Gemfile.lock", "POLICY_FAIL kev-block", "POLICY_FAIL kev-ransomware", "POLICY_FAIL severity-threshold",
	}
	if got := reasonCodes(rep); r.code != domain.ExitIncomplete || !slices.Equal(got, want) || rep.Policy.Status != policyFail {
		t.Errorf("exit %d reasons %v policy %+v", r.code, got, rep.Policy)
	}

	files["package-lock.json"] = npmLock("7.5.2")["package-lock.json"]
	dir := temprepo.New(t, files, temprepo.Options{})
	r = scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	if rep = decodeScan(t, r); r.code != domain.ExitIncomplete || rep.Policy.Status != policyIncomplete {
		t.Errorf("exit %d policy %+v", r.code, rep.Policy)
	}
	if r = scanIn(t, dir, "scan", "--db-path", db); !strings.Contains(r.stdout, "so this is not a pass") {
		t.Errorf("text:\n%s", r.stdout)
	}
}
