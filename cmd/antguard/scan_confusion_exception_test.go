// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// exceptions is a policy section with one exception per "rule package
// expires" entry.
func exceptions(entries ...string) string {
	out := "policy:\n  exceptions:\n"
	for _, e := range entries {
		f := strings.Fields(e)
		out += "    - rule: " + f[0] + "\n      package: \"" + f[1] + "\"\n      reason: Name reserved by us, checked by hand\n      expires: " + f[2] + "\n"
	}
	return out
}

const (
	exceptPublic   = "AG-DEPCONF-001 pkg:npm/antguard-fixture-public@1.0.0 2027-01-05"
	exceptScoped   = "AG-DEPCONF-001 pkg:npm/%40antguard-fixture/public@1.0.0 2027-01-05"
	exceptSearched = "AG-DEPCONF-002 pkg:pypi/Antguard_Fixture.pinned@1.0.0 2027-01-05"
)

// exceptUV accepts every finding of the uv fixture.
var exceptUV = []string{
	"AG-DEPCONF-001 pkg:pypi/antguard-fixture-proxied@1.0.0 2027-01-05", "AG-DEPCONF-001 pkg:pypi/antguard-fixture-public@1.0.0 2027-01-05",
}

// TestScanConfusionException: an exception accepts the findings of one rule
// for one version until it expires. Whatever it does not cover still fails.
func TestScanConfusionException(t *testing.T) {
	setClock(t, policyNow)
	db := newTestDB(t, policyNow.Add(-time.Hour), testEcosystems)
	tests := map[string]struct {
		fixture  string
		entries  []string
		accepted []string // names
		status   []string // of the exceptions
		policy   string
		code     domain.ExitCode
	}{
		"one of two":       {"npm", []string{exceptPublic}, []string{"antguard-fixture-public"}, []string{"applied"}, policyFail, domain.ExitPolicyFail},
		"all of the rule":  {"npm", []string{exceptPublic, exceptScoped}, []string{"@antguard-fixture/public", "antguard-fixture-public"}, []string{"applied", "applied"}, policyFail, domain.ExitPolicyFail},
		"every finding":    {"uv", exceptUV, []string{"antguard-fixture-proxied", "antguard-fixture-public"}, []string{"applied", "applied"}, policyPass, domain.ExitOK},
		"encoded slash":    {"npm", []string{"AG-DEPCONF-001 pkg:npm/%40antguard-fixture%2Fpublic@1.0.0 2027-01-05"}, []string{"@antguard-fixture/public"}, []string{"applied"}, policyFail, domain.ExitPolicyFail},
		"npm letter case":  {"npm", []string{"AG-DEPCONF-001 pkg:npm/Antguard-Fixture-Public@1.0.0 2027-01-05"}, nil, []string{"unused"}, policyFail, domain.ExitPolicyFail},
		"other version":    {"npm", []string{"AG-DEPCONF-001 pkg:npm/antguard-fixture-public@1.0.1 2027-01-05"}, nil, []string{"unused"}, policyFail, domain.ExitPolicyFail},
		"other rule":       {"npm", []string{"AG-DEPCONF-002 pkg:npm/antguard-fixture-public@1.0.0 2027-01-05"}, nil, []string{"unused"}, policyFail, domain.ExitPolicyFail},
		"cooldown rule":    {"npm", []string{"release-cooldown pkg:npm/antguard-fixture-public@1.0.0 2027-01-05"}, nil, []string{"unused"}, policyFail, domain.ExitPolicyFail},
		"expires today":    {"npm", []string{"AG-DEPCONF-001 pkg:npm/antguard-fixture-public@1.0.0 2026-12-24"}, nil, []string{"expired"}, policyFail, domain.ExitPolicyFail},
		"long expired":     {"npm", []string{"AG-DEPCONF-001 pkg:npm/antguard-fixture-public@1.0.0 2020-01-01"}, nil, []string{"expired"}, policyFail, domain.ExitPolicyFail},
		"not checked":      {"npm", []string{"AG-DEPCONF-001 pkg:npm/%40antguard-fixture/unknown@1.0.0 2027-01-05"}, nil, []string{"unused"}, policyFail, domain.ExitPolicyFail},
		"pinned, PEP 503":  {"requirements", []string{exceptSearched}, []string{"antguard-fixture-pinned"}, []string{"applied"}, policyFail, domain.ExitPolicyFail},
		"unpinned":         {"requirements", []string{"AG-DEPCONF-002 pkg:pypi/antguard-fixture-range@1.0 2027-01-05"}, nil, []string{"unused"}, policyFail, domain.ExitPolicyFail},
		"only not checked": {"pnpm", []string{exceptScoped}, nil, []string{"unused"}, policyPass, domain.ExitOK},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			files := confusionFiles(t, tt.fixture)
			before := decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json"))
			files[".antguard.yaml"] += exceptions(tt.entries...)
			dir := temprepo.New(t, files, temprepo.Options{})
			r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
			rep := decodeScan(t, r)
			if r.code != tt.code || rep.Policy.Status != tt.policy {
				t.Errorf("exit %d, policy %s, want %d and %s; %s", r.code, rep.Policy.Status, tt.code, tt.policy, r.stderr)
			}
			// Exceptions change neither the findings nor what was not checked.
			if got, want := confusionSummary(&rep), confusionSummary(&before); !slices.Equal(got, want) {
				t.Errorf("findings and gaps %v, want %v", got, want)
			}
			var accepted, status []string
			for _, f := range rep.findingsOf(checkConfusion) {
				v := f.Policy
				if v.Action != domain.PolicyIgnore {
					if v.Action != domain.PolicyFail || v.Reason != "" || v.Expires != "" {
						t.Errorf("verdict = %+v", v)
					}
					continue
				}
				accepted = append(accepted, f.Package.Name)
				if v.Reason != "Name reserved by us, checked by hand" || v.Expires != "2027-01-05T00:00:00Z" ||
					f.Evidence[0].Facts["host"] == "" || f.Risk.Level != domain.RiskHigh {
					t.Errorf("accepted finding = %+v, verdict %+v", f, v)
				}
			}
			slices.Sort(accepted)
			for _, x := range rep.Policy.Exceptions {
				status = append(status, x.Status)
			}
			if !slices.Equal(accepted, tt.accepted) || !slices.Equal(status, tt.status) {
				t.Errorf("accepted %v, exceptions %v, want %v and %v", accepted, status, tt.accepted, tt.status)
			}
			if rep.Summary.ByAction["ignore"] != len(tt.accepted) || rep.Summary.Findings != before.Summary.Findings {
				t.Errorf("summary = %+v", rep.Summary)
			}
			text := scanIn(t, dir, "scan", "--db-path", db).stdout
			if rep.Summary.Findings > 0 && !strings.Contains(text, "This is not a clean result.") {
				t.Errorf("text:\n%s", text)
			}
			if n := len(rep.Confusion.NotChecked); n > 0 && !strings.Contains(text, "Registry not known (this is not a pass)") {
				t.Errorf("%d entries not checked, but:\n%s", n, text)
			}
		})
	}
}

func TestScanConfusionExceptionTextGolden(t *testing.T) {
	setClock(t, policyNow)
	db := newTestDB(t, policyNow.Add(-time.Hour), testEcosystems)
	for fixture, entries := range map[string][]string{
		// One accepted, one expired, one for another version.
		"npm": {exceptPublic, "AG-DEPCONF-001 pkg:npm/%40antguard-fixture/public@1.0.0 2026-12-24", "AG-DEPCONF-001 pkg:npm/antguard-fixture-public@2.0.0 2027-01-05"},
		"uv":  exceptUV,
	} {
		files := confusionFiles(t, fixture)
		files[".antguard.yaml"] += exceptions(entries...)
		dir := temprepo.New(t, files, temprepo.Options{})
		for _, lang := range []string{"en", "id"} {
			golden.AssertString(t, "scan_confusion_exception_"+fixture+"."+lang+".txt", scanIn(t, dir, "scan", "--db-path", db, "--lang", lang, "--quiet").stdout)
		}
	}
}

// TestScanConfusionExceptionInvalid: a mistake in an exception stops the
// scan instead of being ignored.
func TestScanConfusionExceptionInvalid(t *testing.T) {
	setClock(t, policyNow)
	db := newTestDB(t, policyNow.Add(-time.Hour), testEcosystems)
	for entry, want := range map[string]string{
		"AG-DEPCONF-* pkg:npm/antguard-fixture-public@1.0.0 2027-01-05":   "does not accept exceptions",
		"AG-LOCK-005 pkg:npm/antguard-fixture-public@1.0.0 2027-01-05":    "does not accept exceptions",
		"AG-DEPCONF-001 pkg:npm/%40antguard-fixture@1.0.0 2027-01-05":     "must name one package",
		"AG-DEPCONF-001 pkg:npm/antguard-fixture-public 2027-01-05":       "one exact version",
		"AG-DEPCONF-001 pkg:npm/antguard-fixture-public@1.0.0 2027-06-01": "more than 90 days",
		"AG-DEPCONF-001 pkg:npm/antguard-fixture-public@1.0.0 2027-02-30": "expires",
	} {
		files := confusionFiles(t, "npm")
		files[".antguard.yaml"] += exceptions(entry)
		r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db)
		if r.code != domain.ExitIncomplete || r.stdout != "" || !strings.Contains(r.stderr, want) {
			t.Errorf("%s: exit %d %s", entry, r.code, r.stderr)
		}
	}
}

// TestScanConfusionExceptionCoversNothingElse: the other findings of an
// accepted version fail as before.
func TestScanConfusionExceptionCoversNothingElse(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	addTestKEV(t, db, testKEVEntry("CVE-2022-25883", domain.RansomwareKnown))
	files := npmLock("7.5.1")
	// Only a private registry is configured, so AG-LOCK-005 applies too.
	files[".antguard.yaml"] = "internal_packages:\n  npm: [semver]\nregistries:\n  npm: [https://npm.example.invalid]\n" +
		exceptions("AG-DEPCONF-001 pkg:npm/semver@7.5.1 "+time.Now().Add(48*time.Hour).UTC().Format(time.DateOnly))
	r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	got := map[string]domain.PolicyAction{}
	for _, f := range rep.Findings {
		got[f.AdvisoryID+f.RuleID] = f.Policy.Action
	}
	want := []string{"POLICY_FAIL kev-block", "POLICY_FAIL kev-ransomware", "POLICY_FAIL severity-threshold"}
	if r.code != domain.ExitPolicyFail || !slices.Equal(reasonCodes(rep), want) || len(got) != 3 ||
		got["AG-DEPCONF-001"] != domain.PolicyIgnore || got["AG-LOCK-005"] == domain.PolicyIgnore || got["GHSA-c2qf-rxjj-qqgw"] != domain.PolicyFail {
		t.Errorf("exit %d, reasons %v, verdicts %v", r.code, reasonCodes(rep), got)
	}
}
