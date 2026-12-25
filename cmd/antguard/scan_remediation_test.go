// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/remediation"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestScanRemediation: the same vulnerable project with different knowledge
// about the age of the fixed version. The exit code never depends on it.
func TestScanRemediation(t *testing.T) {
	setClock(t, textNow)
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	scan := func(prepare func(db string), args ...string) (scanRemediation, string) {
		t.Helper()
		db := newTestDB(t, textNow.Add(-9*time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
		if prepare != nil {
			prepare(db)
		}
		args = append([]string{"scan", "--db-path", db}, args...)
		r := scanIn(t, dir, append(args, "--output", "json")...)
		rep := decodeScan(t, r)
		if r.code != domain.ExitPolicyFail || len(rep.Remediations) != 1 {
			t.Fatalf("exit %d, %d remediations; stderr: %s", r.code, len(rep.Remediations), r.stderr)
		}
		m := rep.Remediations[0]
		if len(m.Findings) != 1 || !slices.ContainsFunc(rep.Findings, func(f scanFinding) bool { return f.ID == m.Findings[0] }) {
			t.Errorf("findings %v", m.Findings)
		}
		return m, scanIn(t, dir, args...).stdout
	}
	releases := func(rs ...storage.Release) func(string) {
		return func(db string) {
			addTestReleases(t, db, domain.EcosystemNPM, textNow, textNow.Add(-time.Hour), rs...)
		}
	}

	m, text := scan(releases())
	if m.Status != string(remediation.Recommended) || m.Target != "7.5.2" || m.Command != "npm install semver@7.5.2 --ignore-scripts" ||
		m.Checks == nil || m.Checks.Advisories != checkPassed || m.Checks.ReleaseAge != checkPassed || m.Checks.Provenance != checkNotChecked {
		t.Errorf("old enough: %+v %+v", m, m.Checks)
	}
	if strings.Contains(text, "[release age NOT CHECKED]") || !strings.Contains(text, "semver 7.5.1 -> 7.5.2") {
		t.Errorf("old enough:\n%s", text)
	}

	m, text = scan(nil)
	if m.Status != string(remediation.AgeUnknown) || m.Command == "" || m.Checks.ReleaseAge != checkNotChecked || m.Checks.ReleaseAgeReason != string(cooldown.NoIndex) {
		t.Errorf("no index: %+v %+v", m, m.Checks)
	}
	if !strings.Contains(text, "7.5.2 (npm) package-lock.json:3 [release age NOT CHECKED]") {
		t.Errorf("no index:\n%s", text)
	}

	published := textNow.Add(-24 * time.Hour)
	m, text = scan(releases(storage.Release{Name: "semver", Version: "7.5.2", Published: published}))
	if m.Status != string(remediation.Waiting) || m.Target != "" || m.Command != "" || m.Checks != nil || m.MinimumSafe != "7.5.2" ||
		m.AvailableAfter == nil || !m.AvailableAfter.Equal(published.Add(3*24*time.Hour)) || m.Rejected[0].Reason != string(remediation.RejectCooldown) {
		t.Errorf("too new: %+v", m)
	}
	if !strings.Contains(text, "passes on 2026-12-26 12:00 UTC") || strings.Contains(text, "npm install") {
		t.Errorf("too new:\n%s", text)
	}
}

// TestScanRemediationExcludedManifest: a file that the configuration leaves
// out of the scan is not read for the command either.
func TestScanRemediationExcludedManifest(t *testing.T) {
	setClock(t, textNow)
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	files := npmLock("7.5.1")
	files[".antguard.yaml"] = excludeConfig("package.json", "2027-01-15")
	rep := decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json"))
	if len(rep.Remediations) != 1 || rep.Remediations[0].Command != "" || rep.Remediations[0].NoCommand != string(remediation.ManifestUnreadable) {
		t.Errorf("%+v", rep.Remediations)
	}
}

// TestExplainRemediation: explain gives the advice for its own findings
// only, and an empty list when there are none.
func TestExplainRemediation(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"), osvRecord(t, "PYSEC-2023-74"))
	files := npmLock("7.5.1")
	files["requirements.txt"] = "requests==2.30.0\n"
	dir := temprepo.New(t, files, temprepo.Options{})
	_, rep := explainIn(t, dir, db, "CVE-2022-25883")
	if len(rep.Remediations) != 1 || rep.Remediations[0].Package.Name != "semver" || rep.Remediations[0].Target != "7.5.2" {
		t.Errorf("%+v", rep.Remediations)
	}
	r, _ := explainIn(t, dir, db, "agf1-00000000000000000000000000000000")
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(r.stdout), &raw); err != nil || string(raw["remediations"]) != "[]" {
		t.Errorf("without findings: %s, %v", raw["remediations"], err)
	}
}

// TestRemediationTexts: every status, rejection, reason and note has a
// message in both languages, and text from files or advisories cannot reach
// the terminal as control characters.
func TestRemediationTexts(t *testing.T) {
	const evil = "x\x1b[2J\n"
	after := textNow
	base := func() scanRemediation {
		return scanRemediation{
			Package: scanPackage{Name: evil, Version: evil, Ecosystem: "npm"}, Location: scanLocation{Path: evil, Line: 1},
			MinimumSafe: evil, AvailableAfter: &after, Directory: evil, IntroducedBy: []string{evil}, Advisories: []string{evil},
		}
	}
	var rs []scanRemediation
	for s := range remediationStatusKeys {
		r := base()
		r.Status = string(s)
		rs = append(rs, r)
	}
	for k := range remediationRejectKeys {
		r := base()
		r.Status = string(remediation.NoneUsable)
		r.Rejected = []scanRejected{{Version: evil, Reason: string(k), Advisories: []string{evil}}}
		rs = append(rs, r)
	}
	for k := range remediationNoCommandKeys {
		r := base()
		r.Target, r.NoCommand, r.Change = evil, string(k), string(remediation.ChangeMajor)
		r.Checks = &scanTargetChecks{Advisories: checkPassedStale, ReleaseAge: checkDisabled}
		rs = append(rs, r)
	}
	for k := range remediationNoteKeys {
		r := base()
		r.Target, r.Command, r.Notes = evil, "npm install", []string{string(k)}
		r.Checks = &scanTargetChecks{Advisories: checkPassed, ReleaseAge: checkNotChecked, ReleaseAgeReason: string(cooldown.NotARelease)}
		rs = append(rs, r)
	}
	for _, lang := range []string{"en", "id"} {
		a := testApp(t)
		loc, err := i18n.New(lang)
		if err != nil {
			t.Fatal(err)
		}
		a.loc = loc
		for i := range rs {
			var b strings.Builder
			a.writeRemediationText(&b, rs[i:i+1], "3d")
			if s := b.String(); strings.Contains(s, "remediation_") || strings.Contains(s, "<no value>") || strings.ContainsAny(s, "\x1b") || strings.Contains(s, "x\n") {
				t.Errorf("%s: %q", lang, s)
			}
		}
	}
}
