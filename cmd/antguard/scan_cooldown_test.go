// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// addTestReleases stores a synthetic release index covering the 30 days
// before to; it does not describe real publication times.
func addTestReleases(t *testing.T, db string, eco domain.Ecosystem, to, fetched time.Time, releases ...storage.Release) {
	t.Helper()
	st, err := storage.Open(t.Context(), db, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src := "release-index/" + strings.ToLower(string(eco))
	if err := st.Update(t.Context(), func(tx *storage.Tx) error {
		if err := tx.ApplyReleases(t.Context(), storage.ReleaseCoverage{
			Ecosystem: string(eco), Source: src, From: to.Add(-30 * 24 * time.Hour), To: to, Cursor: "x",
		}, releases); err != nil {
			return err
		}
		return tx.SetSourceFreshness(t.Context(), storage.SourceFreshness{Source: src, FetchedAt: fetched, Origin: "test"})
	}); err != nil {
		t.Fatal(err)
	}
}

// releaseCounts counts the cooldown findings: violations, exempt, excepted.
func releaseCounts(rep scanReport) (n [3]int) {
	for _, f := range rep.findingsOf(checkCooldown) {
		switch f.Release.Status {
		case releaseViolation:
			n[0]++
		case releaseExempt:
			n[1]++
		case releaseExcepted:
			n[2]++
		}
	}
	return n
}

type verifiedProvenance struct{}

func (verifiedProvenance) Provenance(context.Context, domain.Package) (cooldown.Provenance, error) {
	return cooldown.Provenance{Status: cooldown.ProvenanceVerified}, nil
}

// setVerifiedProvenance pretends that every package has verified
// provenance, which no production source can answer yet.
func setVerifiedProvenance(t *testing.T) {
	t.Helper()
	old := provenanceSource
	provenanceSource = verifiedProvenance{}
	t.Cleanup(func() { provenanceSource = old })
}

// TestScanCooldownEmergencyExemption is the central rule: a fresh patch
// for a KEV-listed vulnerability is a warning with verified provenance and
// still fails without it. The advisory is a real record; the KEV entry and
// the publication time are synthetic.
func TestScanCooldownEmergencyExemption(t *testing.T) {
	now := time.Now()
	db := newTestDB(t, now, testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	addTestKEV(t, db, testKEVEntry("CVE-2022-25883", domain.RansomwareUnknown))
	addTestReleases(t, db, domain.EcosystemNPM, now, now, storage.Release{Name: "semver", Version: "7.5.2", Published: now.Add(-24 * time.Hour)})
	dir := temprepo.New(t, npmLock("7.5.2"), temprepo.Options{})

	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitPolicyFail || releaseCounts(rep) != [3]int{1, 0, 0} {
		t.Fatalf("without provenance: exit %d, cooldown %+v", r.code, rep.Cooldown)
	}
	if got := reasonCodes(rep); len(got) != 1 || got[0] != "POLICY_FAIL release-cooldown" {
		t.Errorf("reasons = %v", got)
	}
	f := rep.findingsOf(checkCooldown)[0]
	if f.Kind != "rule" || f.RuleID != "AG-REL-001" || f.Policy.Action != "fail" || f.Release.Label != "" || !strings.HasPrefix(f.ID, "agf1-") ||
		f.Release.Exemption == nil || !f.Release.Exemption.KEV || !slices.Equal(f.Release.Exemption.Blockers, []string{"provenance_unknown"}) {
		t.Errorf("violation = %+v %+v", f, f.Release.Exemption)
	}
	if !strings.Contains(r.stderr, "newer than minimum_release_age") {
		t.Errorf("stderr = %q", r.stderr)
	}
	id := f.ID

	setVerifiedProvenance(t)
	r = scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep = decodeScan(t, r)
	if r.code != domain.ExitOK || len(rep.Exit.Reasons) != 0 || releaseCounts(rep) != [3]int{0, 1, 0} {
		t.Fatalf("with provenance: exit %d, cooldown %+v", r.code, rep.Cooldown)
	}
	f = rep.findingsOf(checkCooldown)[0]
	if f.Policy.Action != "warn" || f.Release.Label != "cooldown-emergency-exempt" || !f.Release.Exemption.Granted || f.ID != id {
		t.Errorf("exempt = %+v %+v", f, f.Release.Exemption)
	}
	for lang, want := range map[string]string{"en": "emergency exemptions (warning only)", "id": "pengecualian darurat (hanya peringatan)"} {
		r = scanIn(t, dir, "--lang", lang, "scan", "--db-path", db)
		if !strings.Contains(r.stdout, want) || !strings.Contains(r.stdout, "cooldown-emergency-exempt") {
			t.Errorf("%s:\n%s", lang, r.stdout)
		}
	}
}

// cooldownProject uses every outcome: too new, older, a private index, an
// ecosystem without index, an unresolved requirement and a path.
func cooldownProject(t *testing.T) string {
	files := npmLock("7.5.2")
	files["requirements.txt"] = "demo-new==1.0\ndemo-old==1.0\ndemo-local==1.0+local\ndemo-range>=1\n./vendored\n"
	return temprepo.New(t, files, temprepo.Options{})
}

func TestScanCooldownText(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	setClock(t, now)
	db := newTestDB(t, now.Add(-2*time.Hour), testEcosystems)
	addTestReleases(t, db, domain.EcosystemPyPI, now.Add(-time.Hour), now.Add(-time.Hour),
		storage.Release{Name: "demo-new", Version: "1.0", Published: now.Add(-26 * time.Hour)})
	dir := cooldownProject(t)
	for _, lang := range []string{"en", "id"} {
		r := scanIn(t, dir, "--lang", lang, "--quiet", "scan", "--db-path", db)
		if r.code != domain.ExitPolicyFail {
			t.Errorf("%s: exit %d, want 1; stderr %s", lang, r.code, r.stderr)
		}
		golden.AssertString(t, "scan_cooldown_"+lang+".txt", r.stdout)
	}
	rep := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
	if want := (scanCooldownSummary{Violations: 1, Older: 1, NotChecked: 3, NotApplicable: 1}); rep.Cooldown.Summary != want {
		t.Errorf("summary = %+v, want %+v", rep.Cooldown.Summary, want)
	}
	if len(rep.Cooldown.NotChecked) != 3 || len(rep.Cooldown.NotCheckedCounts) != 3 {
		t.Errorf("not checked = %+v %+v", rep.Cooldown.NotChecked, rep.Cooldown.NotCheckedCounts)
	}
}

func TestScanCooldownStaleIndex(t *testing.T) {
	now := time.Now()
	db := newTestDB(t, now, testEcosystems)
	addTestReleases(t, db, domain.EcosystemPyPI, now.Add(-48*time.Hour), now.Add(-48*time.Hour))
	python := temprepo.New(t, map[string]string{"requirements.txt": "demo==1.0\n"}, temprepo.Options{})

	r := scanIn(t, python, "scan", "--db-path", db)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "stale release index: release-index/pypi (warning") ||
		!strings.Contains(r.stdout, "PyPI: 1, the release index is too old") {
		t.Errorf("interactive: exit %d\n%s", r.code, r.stdout)
	}
	r = execIn(t, t.Context(), python, []string{"CI=true"}, "scan", "--db-path", db, "--output", "json")
	if got := reasonCodes(decodeScan(t, r)); r.code != domain.ExitIncomplete || len(got) != 1 || got[0] != "DB_STALE release-index/pypi" {
		t.Errorf("CI: exit %d reasons %v", r.code, got)
	}
	// Relaxing the limit stops the failure but does not make up knowledge.
	r = execIn(t, t.Context(), python, []string{"CI=true", "ANTGUARD_DB_MAX_AGE=7d"}, "scan", "--db-path", db, "--output", "json")
	if rep := decodeScan(t, r); r.code != domain.ExitOK || rep.Cooldown.Summary.NotChecked != 1 || rep.Cooldown.Summary.Older != 0 {
		t.Errorf("relaxed: exit %d summary %+v", r.code, rep.Cooldown.Summary)
	}
	// A project that does not use the ecosystem, or no cooldown at all,
	// does not depend on the index.
	npm := temprepo.New(t, npmLock("7.5.2"), temprepo.Options{})
	if r = execIn(t, t.Context(), npm, []string{"CI=true"}, "scan", "--db-path", db); r.code != domain.ExitOK {
		t.Errorf("other ecosystem: exit %d\n%s", r.code, r.stdout)
	}
	if r = execIn(t, t.Context(), python, []string{"CI=true", "ANTGUARD_MINIMUM_RELEASE_AGE=0"}, "scan", "--db-path", db); r.code != domain.ExitOK {
		t.Errorf("turned off: exit %d\n%s", r.code, r.stdout)
	}
}

// TestExplainIgnoresCooldown: neither a stale release index nor a version
// that is too new makes an answer about an advisory incomplete.
func TestExplainIgnoresCooldown(t *testing.T) {
	now := time.Now()
	db := newTestDB(t, now, testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	addTestReleases(t, db, domain.EcosystemNPM, now.Add(-48*time.Hour), now.Add(-48*time.Hour),
		storage.Release{Name: "semver", Version: "7.5.2", Published: now.Add(-49 * time.Hour)})
	dir := temprepo.New(t, npmLock("7.5.2"), temprepo.Options{})
	if r := execIn(t, t.Context(), dir, []string{"CI=true"}, "scan", "--db-path", db); r.code != domain.ExitIncomplete {
		t.Fatalf("scan: exit %d, want 3\n%s", r.code, r.stdout)
	}
	r := execIn(t, t.Context(), dir, []string{"CI=true"}, "explain", "CVE-2022-25883", "--db-path", db)
	if r.code != domain.ExitOK {
		t.Errorf("explain: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
}

func TestScanCooldownSetting(t *testing.T) {
	now := time.Now()
	db := newTestDB(t, now, testEcosystems)
	addTestReleases(t, db, domain.EcosystemPyPI, now, now, storage.Release{Name: "demo", Version: "1.0", Published: now.Add(-5 * 24 * time.Hour)})
	scan := func(setting string) result {
		dir := temprepo.New(t, map[string]string{"requirements.txt": "demo==1.0\n", ".antguard.yaml": setting}, temprepo.Options{})
		return scanIn(t, dir, "scan", "--db-path", db)
	}
	if r := scan("lang: en\n"); r.code != domain.ExitOK || !strings.Contains(r.stdout, "minimum age 3d: 0 too new, 0 exempt, 1 older per the index") {
		t.Errorf("default: exit %d\n%s", r.code, r.stdout)
	}
	if r := scan("minimum_release_age: 7d\n"); r.code != domain.ExitPolicyFail || !strings.Contains(r.stdout, "[TOO NEW] AG-REL-001  demo 1.0 (PyPI)") {
		t.Errorf("7d: exit %d\n%s", r.code, r.stdout)
	}
	if r := scan("minimum_release_age: 0\n"); r.code != domain.ExitOK || !strings.Contains(r.stdout, "OFF: minimum_release_age is 0") {
		t.Errorf("off: exit %d\n%s", r.code, r.stdout)
	}
	if r := scan("minimum_release_age: 3\n"); r.code != domain.ExitUsage || !strings.Contains(r.stderr, "write 3d") {
		t.Errorf("no unit: exit %d\n%s", r.code, r.stderr)
	}
}

// TestScanCooldownWithoutDatabase: a missing database leaves everything
// unchecked, visibly.
func TestScanCooldownWithoutDatabase(t *testing.T) {
	dir := temprepo.New(t, npmLock("7.5.2"), temprepo.Options{})
	r := execIn(t, t.Context(), dir, nil, "scan", "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitIncomplete || !rep.Cooldown.Enabled || rep.Cooldown.Summary.NotChecked != 1 {
		t.Errorf("exit %d cooldown %+v", r.code, rep.Cooldown)
	}
}

func TestCooldownLimitMatchesIndexWindow(t *testing.T) {
	if config.MaxMinimumReleaseAge != maxReleaseWindow {
		t.Errorf("config accepts %v, the index covers at most %v", config.MaxMinimumReleaseAge, maxReleaseWindow)
	}
}

// TestCooldownReasonTexts: every reason has a message.
func TestCooldownReasonTexts(t *testing.T) {
	for _, r := range []cooldown.Reason{
		cooldown.NoIndex, cooldown.OutOfScope, cooldown.WindowTooShort, cooldown.NotListed,
		cooldown.IndexOutdated, cooldown.UnresolvedVersion, cooldown.OtherRegistry,
		cooldown.InternalPackage, cooldown.RegistryNotRecorded, cooldown.NotInRegistry, cooldown.LookupFailed, cooldown.LookupLimit,
	} {
		if cooldownReasonKeys[r] == "" {
			t.Errorf("reason %q has no message", r)
		}
	}
}
