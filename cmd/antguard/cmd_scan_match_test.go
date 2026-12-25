// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// osvRecord loads an unmodified OSV record from the test data of the range
// evaluator (sources and licenses are listed in its README).
func osvRecord(t *testing.T, id string) *domain.Advisory {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "version", "osvrange", "testdata", "osv", id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	n, err := osv.Normalize(data, osv.Provenance{
		URL:       "https://osv-vulnerabilities.storage.googleapis.com/" + id + ".json",
		FetchedAt: time.Now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	n.Advisory.Provenance.Source = "osv-direct/test"
	return n.Advisory
}

// testIntegrity is a well-formed but invented hash; no test downloads
// anything.
var testIntegrity = "sha512-" + strings.Repeat("A", 86) + "=="

func npmLock(version string) map[string]string {
	return map[string]string{
		"package.json": `{"name":"app","dependencies":{"semver":"^7.0.0"}}`,
		"package-lock.json": `{"name":"app","lockfileVersion":3,"packages":{
			"":{"name":"app","dependencies":{"semver":"^7.0.0"}},
			"node_modules/semver":{"version":"` + version + `",
				"resolved":"https://registry.npmjs.org/semver/-/semver-` + version + `.tgz","integrity":"` + testIntegrity + `"}}}`,
	}
}

func reasonCodes(rep scanReport) []string {
	var out []string
	for _, r := range rep.Exit.Reasons {
		out = append(out, string(r.Code)+" "+r.Message)
	}
	return out
}

func TestScanMatchesVulnerablePackage(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})

	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	if r.code != domain.ExitPolicyFail {
		t.Fatalf("exit %d, want 1; stderr: %s\n%s", r.code, r.stderr, r.stdout)
	}
	rep := decodeScan(t, r)
	if rep.Summary.Findings != 1 || rep.Summary.Compared != 1 || rep.Summary.Advisories != 1 || rep.Database.Status != dbFresh {
		t.Fatalf("summary %+v database %+v", rep.Summary, rep.Database)
	}
	f := rep.Findings[0]
	if f.AdvisoryID != "GHSA-c2qf-rxjj-qqgw" || f.Package.Name != "semver" || f.Package.Version != "7.5.1" ||
		f.Location.Path != "package-lock.json" || !strings.HasPrefix(f.ID, "agf1-") || f.Confidence.AffectedVersion != domain.ConfidenceHigh {
		t.Errorf("finding = %+v", f)
	}
	if got := reasonCodes(rep); len(got) != 1 || got[0] != "POLICY_FAIL severity-threshold" {
		t.Errorf("reasons = %v", got)
	}
	if !strings.Contains(r.stderr, "policy failed (exit code 1): severity-threshold") {
		t.Errorf("stderr = %q", r.stderr)
	}

	r = scanIn(t, dir, "scan", "--db-path", db)
	for _, s := range []string{
		"Findings (1):", "GHSA-c2qf-rxjj-qqgw  semver 7.5.1 (npm)", "aliases: CVE-2022-25883",
		"fixed in: 7.5.2, 6.3.1, 5.7.2", "1 packages compared with 1 advisories: 1 findings",
		"policy: FAILS the scan (severity-threshold)", "Policy: FAILED (severity-threshold)",
	} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("text lacks %q:\n%s", s, r.stdout)
		}
	}

	r = scanIn(t, dir, "--lang", "id", "scan", "--db-path", db)
	if r.code != domain.ExitPolicyFail || !strings.Contains(r.stdout, "Temuan (1):") || !strings.Contains(r.stdout, "diperbaiki di:") {
		t.Errorf("id: exit %d\n%s", r.code, r.stdout)
	}

	// The fixed version passes, and the summary does not claim safety.
	dir = temprepo.New(t, npmLock("7.5.2"), temprepo.Options{})
	r = scanIn(t, dir, "scan", "--db-path", db)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "This does not prove that they are safe.") {
		t.Errorf("fixed: exit %d\n%s", r.code, r.stdout)
	}
}

func TestScanDatabaseMissingFailsClosed(t *testing.T) {
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	missing := filepath.Join(t.TempDir(), "none.sqlite")

	r := scanIn(t, dir, "scan", "--db-path", missing, "--output", "json")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d, want 3; stderr: %s", r.code, r.stderr)
	}
	rep := decodeScan(t, r)
	if rep.Database.Status != dbMissing || rep.Summary.Packages != 1 || len(rep.Findings) != 0 {
		t.Errorf("database %+v summary %+v", rep.Database, rep.Summary)
	}
	if got := reasonCodes(rep); len(got) != 1 || !strings.HasPrefix(got[0], "DB_MISSING ") {
		t.Errorf("reasons = %v", got)
	}
	r = scanIn(t, dir, "scan", "--db-path", missing)
	if !strings.Contains(r.stdout, "Vulnerability matching did not run") || !strings.Contains(r.stdout, "antguard db update") {
		t.Errorf("text:\n%s", r.stdout)
	}

	// The default location is used without --db-path; in tests it is an
	// empty temporary cache directory.
	r = execIn(t, t.Context(), dir, nil, "scan", "--output", "json")
	if r.code != domain.ExitIncomplete || decodeScan(t, r).Database.Status != dbMissing {
		t.Errorf("default path: exit %d\n%s", r.code, r.stdout)
	}
}

func TestScanEcosystemWithoutDataFailsClosed(t *testing.T) {
	db := newTestDB(t, time.Now(), []domain.Ecosystem{domain.EcosystemGo}, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d, want 3", r.code)
	}
	rep := decodeScan(t, r)
	if rep.Database.Status != dbIncomplete || len(rep.Database.MissingEcosystems) != 1 || rep.Database.MissingEcosystems[0] != "npm" {
		t.Errorf("database = %+v", rep.Database)
	}
	got := reasonCodes(rep)
	if len(got) != 2 || got[0] != "DB_MISSING npm" || !strings.HasPrefix(got[1], "POLICY_FAIL ") {
		t.Errorf("reasons = %v (the finding from the advisory that is present is still reported)", got)
	}
	// Only the source of the used ecosystem is judged: the Go source is
	// not listed.
	if len(rep.Database.Sources) != 0 {
		t.Errorf("sources = %+v", rep.Database.Sources)
	}
}

func TestScanStaleDatabase(t *testing.T) {
	db := newTestDB(t, time.Now().Add(-48*time.Hour), testEcosystems)
	dir := temprepo.New(t, npmLock("7.5.2"), temprepo.Options{})

	r := scanIn(t, dir, "scan", "--db-path", db)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "stale: osv-direct/npm (warning") {
		t.Errorf("interactive: exit %d\n%s", r.code, r.stdout)
	}
	r = execIn(t, t.Context(), dir, []string{"CI=true"}, "scan", "--db-path", db, "--output", "json")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("CI: exit %d, want 3", r.code)
	}
	rep := decodeScan(t, r)
	if got := reasonCodes(rep); len(got) != 1 || got[0] != "DB_STALE osv-direct/npm" || rep.Database.Status != dbStale || !rep.Database.Enforced {
		t.Errorf("CI: reasons %v database %+v", got, rep.Database)
	}
	r = execIn(t, t.Context(), dir, []string{"CI=true", "ANTGUARD_DB_MAX_AGE=3d"}, "scan", "--db-path", db)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "db.max_age 3d") {
		t.Errorf("relaxed: exit %d\n%s", r.code, r.stdout)
	}
}

// gitOnlyRecord is the real record PYSEC-2023-74 without its range of releases.
func gitOnlyRecord(t *testing.T) *domain.Advisory {
	t.Helper()
	adv := osvRecord(t, "PYSEC-2023-74")
	adv.Affected[0].Ranges = slices.DeleteFunc(adv.Affected[0].Ranges, func(r domain.Range) bool { return r.Type != domain.RangeGit })
	return adv
}

// TestScanGitRangeSetAside uses the real records of CVE-2023-32681 in
// requests: PYSEC-2023-74 has a git range next to its range of releases, which
// decides. The report says so once, however many advisories there are.
func TestScanGitRangeSetAside(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "PYSEC-2023-74"), osvRecord(t, "GHSA-j8r2-6x86-q33q"))
	dir := temprepo.New(t, map[string]string{"requirements.txt": "requests==2.31.0\n"}, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitOK || len(rep.Undetermined) != 0 || len(rep.Exit.Reasons) != 0 {
		t.Fatalf("exit %d\n%s", r.code, r.stdout)
	}
	if rep.Summary.SetAside != 1 || len(rep.SetAside) != 1 || rep.SetAside[0].Package.PURL != "pkg:pypi/requests@2.31.0" ||
		!slices.Equal(rep.SetAside[0].Advisories, []string{"PYSEC-2023-74"}) {
		t.Errorf("set aside %+v, count %d", rep.SetAside, rep.Summary.SetAside)
	}
	for lang, want := range map[string]string{
		"en": "1 advisories for 1 packages also have a range of git commits, which was not evaluated",
		"id": "1 advisory untuk 1 paket juga punya range commit git, yang tidak dievaluasi",
	} {
		r := scanIn(t, dir, "--lang", lang, "scan", "--db-path", db)
		if strings.Count(r.stdout, want) != 1 || strings.Contains(r.stdout, "PYSEC-2023-74") {
			t.Errorf("%s:\n%s", lang, r.stdout)
		}
		if r := scanIn(t, dir, "--lang", lang, "--verbose", "scan", "--db-path", db); !strings.Contains(r.stdout, "\n  requests 2.31.0 (PyPI): PYSEC-2023-74\n") {
			t.Errorf("%s, verbose:\n%s", lang, r.stdout)
		}
	}
}

// TestScanUndeterminedAdvisoryFailsClosed: a git range alone cannot be
// decided, and an alias that says "not affected" does not settle it.
func TestScanUndeterminedAdvisoryFailsClosed(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, gitOnlyRecord(t), osvRecord(t, "GHSA-j8r2-6x86-q33q"))

	dir := temprepo.New(t, map[string]string{"requirements.txt": "requests==2.31.0\n"}, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d, want 3\n%s", r.code, r.stdout)
	}
	rep := decodeScan(t, r)
	if got := reasonCodes(rep); len(got) != 1 || got[0] != "MATCH_INCOMPLETE PYSEC-2023-74 pkg:pypi/requests@2.31.0" {
		t.Errorf("reasons = %v", got)
	}
	if len(rep.SetAside) != 0 || rep.Summary.SetAside != 0 {
		t.Errorf("set aside = %+v", rep.SetAside)
	}
	if len(rep.Undetermined) != 1 || !strings.Contains(rep.Undetermined[0].Issues[0], "git-range-unsupported") {
		t.Errorf("undetermined = %+v", rep.Undetermined)
	}
	r = scanIn(t, dir, "scan", "--db-path", db)
	if !strings.Contains(r.stdout, "could not be evaluated for the installed version") {
		t.Errorf("text:\n%s", r.stdout)
	}

	// An affected version is a finding: the group is decided. Its risk is
	// medium, so the policy only warns.
	dir = temprepo.New(t, map[string]string{"requirements.txt": "Requests==2.30.0\n"}, temprepo.Options{})
	r = scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep = decodeScan(t, r)
	if r.code != domain.ExitOK || rep.Policy.Status != policyWarn || len(rep.Findings) != 1 || rep.Findings[0].AdvisoryID != "GHSA-j8r2-6x86-q33q" {
		t.Errorf("2.30.0: exit %d findings %+v", r.code, rep.Findings)
	}
}

func TestScanUnresolvedDependencyIsNotCompared(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-j8r2-6x86-q33q"))
	dir := temprepo.New(t, map[string]string{"requirements.txt": "requests>=2.0\n"}, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d", r.code)
	}
	rep := decodeScan(t, r)
	if len(rep.Findings) != 0 || len(rep.NotChecked) != 1 || rep.NotChecked[0].Name != "requests" ||
		rep.NotChecked[0].Advisories[0] != "GHSA-j8r2-6x86-q33q" || rep.Database.Status != dbFresh {
		t.Errorf("findings %+v not checked %+v database %+v", rep.Findings, rep.NotChecked, rep.Database)
	}
	r = scanIn(t, dir, "scan", "--db-path", db)
	if !strings.Contains(r.stdout, `requests >=2.0 (requirements.txt:1): 1 advisories (GHSA-j8r2-6x86-q33q)`) {
		t.Errorf("text:\n%s", r.stdout)
	}
}

// addTestKEV stores a KEV catalog in the database at path. The entries are
// synthetic: they put real CVE identifiers into a made-up catalog to test
// the risk rules, and do not describe the real CISA catalog.
func addTestKEV(t *testing.T, path string, entries ...storage.KEVEntry) {
	t.Helper()
	st, err := storage.Open(t.Context(), path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := clock().UTC()
	err = st.Update(t.Context(), func(tx *storage.Tx) error {
		if err := tx.ReplaceKEV(t.Context(), storage.KEVCatalog{
			Version: "test", Released: now, Count: int64(len(entries)), Title: "test", URL: "https://example.invalid/kev.json", FetchedAt: now,
		}, entries); err != nil {
			return err
		}
		return tx.SetSourceFreshness(t.Context(), storage.SourceFreshness{Source: "cisa-kev", FetchedAt: now, Origin: "test"})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func testKEVEntry(cve string, ransomware domain.RansomwareUse) storage.KEVEntry {
	return storage.KEVEntry{
		CVE: domain.AdvisoryID(cve), VendorProject: "test", Product: "test", VulnerabilityName: "test",
		DateAdded: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), ShortDescription: "synthetic", RequiredAction: "test",
		DueDate: time.Date(2026, 1, 23, 0, 0, 0, 0, time.UTC), RansomwareUse: ransomware,
	}
}

func TestScanRiskAndKEV(t *testing.T) {
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})

	// Without a KEV catalog: the CVSS rating decides, and the result says
	// that KEV could not be checked.
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	rep := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
	f := rep.Findings[0]
	if f.Risk.Level != domain.RiskHigh || f.Risk.Rating != domain.RatingHigh || f.Risk.KEV != nil ||
		f.Risk.Model != "risk-model/v0" || !slices.Contains(f.Risk.Rules, "kev-unavailable") || rep.Summary.ByRisk["high"] != 1 {
		t.Errorf("no catalog: risk %+v summary %+v", f.Risk, rep.Summary)
	}

	// In the catalog, with known ransomware use: critical.
	addTestKEV(t, db, testKEVEntry("CVE-2022-25883", domain.RansomwareKnown))
	rep = decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
	f = rep.Findings[0]
	if f.Risk.Level != domain.RiskCritical || f.Risk.KEV == nil || f.Risk.KEV.RansomwareUse != "Known" || f.Risk.KEV.DateAdded != "2026-01-02" ||
		!slices.Contains(f.Risk.Rules, "kev-ransomware") {
		t.Errorf("kev: risk %+v", f.Risk)
	}
	var sources []string
	for _, s := range rep.Database.Sources {
		sources = append(sources, s.Source)
	}
	if !slices.Contains(sources, "cisa-kev") {
		t.Errorf("KEV freshness not judged: %v", sources)
	}

	r := scanIn(t, dir, "scan", "--db-path", db)
	for _, s := range []string{"[✖ CRITICAL] GHSA-c2qf-rxjj-qqgw", "KEV, USED BY RANSOMWARE (since 2026-01-02)", "CVSS rating: high", "✖ critical 1", "1 (used by ransomware: 1)"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("text lacks %q:\n%s", s, r.stdout)
		}
	}
	r = scanIn(t, dir, "--lang", "id", "scan", "--db-path", db)
	if !strings.Contains(r.stdout, "[✖ KRITIS]") || !strings.Contains(r.stdout, "DIPAKAI RANSOMWARE") {
		t.Errorf("id:\n%s", r.stdout)
	}
}

// TestScanImagesOnlyAreNotMatched: container image references have no
// advisory data. They need no database, are listed as not matched, and the
// summary does not claim that nothing was found.
func TestScanImagesOnlyAreNotMatched(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"Dockerfile": "FROM golang:1.22-alpine\n"}, temprepo.Options{})
	r := execIn(t, t.Context(), dir, nil, "scan", "--output", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d, want 0 without any database; stderr: %s", r.code, r.stderr)
	}
	rep := decodeScan(t, r)
	if rep.Database.Status != dbNotNeeded || len(rep.NotMatched) != 1 || rep.NotMatched[0].Ecosystem != "container-image" {
		t.Errorf("database %+v not matched %+v", rep.Database, rep.NotMatched)
	}
	r = execIn(t, t.Context(), dir, nil, "scan")
	if strings.Contains(r.stdout, "No packages were found") || !strings.Contains(r.stdout, "belong to ecosystems that are not compared with advisories yet") {
		t.Errorf("text:\n%s", r.stdout)
	}
}
