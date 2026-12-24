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
	if r.code != domain.ExitOK || len(rep.Cooldown.Violations) != 0 || len(rep.Cooldown.Excepted) != 1 ||
		rep.Cooldown.Summary.Excepted != 1 || rep.Cooldown.Summary.Violations != 0 {
		t.Fatalf("applied: exit %d cooldown %+v", r.code, rep.Cooldown)
	}
	v := rep.Cooldown.Excepted[0].Policy
	if v.Action != domain.PolicyIgnore || v.Reason != "Urgent fix, reviewed by hand" || v.Expires != "2027-01-05T00:00:00Z" ||
		len(rep.Cooldown.Excepted[0].Evidence) == 0 {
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
	if r.code != domain.ExitPolicyFail || len(rep.Cooldown.Violations) != 1 || rep.Policy.Exceptions[0].Status != "expired" {
		t.Errorf("expired: exit %d policy %+v", r.code, rep.Policy)
	}
	if r = scan(cooldownException("2027-06-01")); r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "more than 90 days") {
		t.Errorf("too long: exit %d %s", r.code, r.stderr)
	}
}

// TestScanInvalidPolicy: an invalid policy stops the scan with exit code
// 3, but does not break commands that evaluate no policy.
func TestScanInvalidPolicy(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for _, config := range []string{"policies: []\n", "policy:\n  fail_severity: severe\n", "policy: off\n"} {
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
	if rep.Policy.Status != policyWarn || rep.Integrity.Findings[0].Policy.Action != domain.PolicyWarn {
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
