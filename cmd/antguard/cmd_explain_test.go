// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

func explainIn(t *testing.T, dir, db string, args ...string) (result, explainReport) {
	t.Helper()
	r := execIn(t, t.Context(), dir, nil, append([]string{"explain", "--output", "json", "--db-path", db}, args...)...)
	var rep explainReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("invalid JSON (%v):\n%s\n%s", err, r.stdout, r.stderr)
	}
	return r, rep
}

func explainText(t *testing.T, dir, db string, args ...string) result {
	t.Helper()
	return execIn(t, t.Context(), dir, nil, append([]string{"explain", "--db-path", db}, args...)...)
}

func exitCodes(rep *explainReport) []string {
	var out []string
	for _, r := range rep.Exit.Reasons {
		out = append(out, string(r.Code))
	}
	return out
}

// TestExplainGolden locks the explanation of a real advisory record on a
// synthetic project, with a synthetic KEV entry (see addTestKEV).
func TestExplainGolden(t *testing.T) {
	fetched := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	setClock(t, fetched.Add(2*time.Hour))
	adv := osvRecord(t, "GHSA-c2qf-rxjj-qqgw")
	adv.Provenance.FetchedAt = fetched
	db := newTestDB(t, fetched, testEcosystems, adv)
	addTestKEV(t, db, testKEVEntry("CVE-2022-25883", domain.RansomwareKnown))
	dir := whyRepo(t)
	// addTestKEV records the time of the test run; use the fixed one.
	st, err := storage.Open(t.Context(), db, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	err = st.Update(t.Context(), func(tx *storage.Tx) error {
		return tx.SetSourceFreshness(t.Context(), storage.SourceFreshness{Source: "cisa-kev", FetchedAt: fetched, Origin: "test"})
	})
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "id"} {
		r := explainText(t, dir, db, "--lang", lang, "CVE-2022-25883")
		if r.code != domain.ExitOK {
			t.Fatalf("%s: exit %d; stderr: %s\n%s", lang, r.code, r.stderr, r.stdout)
		}
		golden.AssertString(t, "explain."+lang+".txt", r.stdout)
	}
}

func TestExplainAffected(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	dir := whyRepo(t)
	// An alias in any letter case finds the record. Affected packages are
	// an answer, not a failure.
	for _, id := range []string{"CVE-2022-25883", "cve-2022-25883", "GHSA-c2qf-rxjj-qqgw", "ghsa-C2QF-rxjj-qqgw"} {
		r, rep := explainIn(t, dir, db, id)
		if r.code != domain.ExitOK || rep.Status != explainAffected || len(rep.Findings) != 3 || len(rep.Advisories) != 1 {
			t.Fatalf("%s: exit %d status %s findings %d; %s", id, r.code, rep.Status, len(rep.Findings), r.stderr)
		}
	}
	_, rep := explainIn(t, dir, db, "CVE-2022-25883")
	for _, f := range rep.Findings {
		want, depth, total := "7.5.2", 1, 1
		if f.Package.Version == "6.3.0" {
			want, depth, total = "6.3.1", 2, 2
		}
		if f.MinimumFixed != want || f.Depth != depth || f.PathsTotal != total || !f.PathsTotalExact {
			t.Errorf("%s: minimum %q depth %d paths %d", f.Package.PURL, f.MinimumFixed, f.Depth, f.PathsTotal)
		}
	}
	if !slices.Contains(rep.NotAvailable, "epss") || rep.KEVAvailable || rep.Attribution.Text == "" {
		t.Errorf("not available %v, KEV %v, attribution %+v", rep.NotAvailable, rep.KEVAvailable, rep.Attribution)
	}
	if r := explainText(t, dir, db, "CVE-2022-25883"); !strings.Contains(r.stdout, "could not be checked (no catalog in the database") {
		t.Errorf("KEV without catalog:\n%s", r.stdout)
	}

	// A finding ID selects one file.
	id := rep.Findings[0].ID
	r, one := explainIn(t, dir, db, strings.ToUpper(id))
	if r.code != domain.ExitOK || one.Status != explainAffected || len(one.Findings) != 1 || one.Findings[0].ID != id || len(one.Advisories) != 1 {
		t.Errorf("finding: exit %d %+v", r.code, one)
	}
	r, none := explainIn(t, dir, db, "agf1-00000000000000000000000000000000")
	if r.code != domain.ExitIncomplete || none.Status != explainUnknown || !slices.Equal(exitCodes(&none), []string{"LOOKUP_NOT_FOUND"}) {
		t.Errorf("unknown finding: exit %d %+v", r.code, none)
	}
	if r := explainText(t, dir, db, "agf1-00000000000000000000000000000000"); !strings.Contains(r.stdout, "No current finding of this project") {
		t.Errorf("unknown finding:\n%s", r.stdout)
	}
}

// TestExplainNotAffected checks every reason for which a known or unknown
// identifier has no finding.
func TestExplainNotAffected(t *testing.T) {
	withdrawn := osvRecord(t, "GO-2021-0113")
	withdrawn.Withdrawn = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // synthetic
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"),
		osvRecord(t, "PYSEC-2023-74"), osvRecord(t, "GHSA-j8r2-6x86-q33q"), withdrawn)
	addTestKEV(t, db, testKEVEntry("CVE-2099-0001", domain.RansomwareUnknown))
	req := func(s string) map[string]string { return map[string]string{"requirements.txt": s} }

	for _, tt := range []struct {
		name, id string
		files    map[string]string
		status   string
		code     domain.ExitCode
		reasons  []string
		text     []string
	}{
		{"outside range", "CVE-2022-25883", npmLock("7.5.2"), explainNotAffected, domain.ExitOK, nil,
			[]string{"semver 7.5.2 (npm) package-lock.json", "does not prove that they are safe"}},
		{"git range next to the versions", "pysec-2023-74", req("requests==2.31.0\n"), explainNotAffected, domain.ExitOK, nil,
			[]string{"A range of git commits next to them was not evaluated: PYSEC-2023-74.", "does not prove that they are safe"}},
		{"version not known", "GHSA-j8r2-6x86-q33q", req("requests>=2.0\n"), explainNotChecked, domain.ExitIncomplete, []string{"MATCH_INCOMPLETE"},
			[]string{"requests >=2.0 (PyPI) requirements.txt:1", "its installed version is not known"}},
		{"absent", "CVE-2022-25883", req("flask==3.0.0\n"), explainAbsent, domain.ExitOK, nil,
			[]string{"semver (npm), fixed in: 7.5.2", "No package named by CVE-2022-25883 was found"}},
		{"absent, unnamed", "PYSEC-2023-74", req("./vendor/thing\n"), explainAbsent, domain.ExitOK, nil,
			[]string{"state no package name"}},
		{"withdrawn", "GO-2021-0113", npmLock("7.5.2"), explainWithdrawn, domain.ExitOK, nil,
			[]string{"was withdrawn by its publisher"}},
		{"unknown", "CVE-2099-9999", npmLock("7.5.2"), explainUnknown, domain.ExitIncomplete, []string{"LOOKUP_NOT_FOUND"},
			[]string{"does not mean that it does not exist"}},
		{"unknown but in KEV", "CVE-2099-0001", npmLock("7.5.2"), explainUnknown, domain.ExitIncomplete, []string{"LOOKUP_NOT_FOUND"},
			[]string{"CISA KEV : CVE-2099-0001, listed since 2026-01-02"}},
		{"gap", "CVE-2022-25883", map[string]string{"Gemfile.lock": "GEM\n"}, explainAbsent, domain.ExitIncomplete, []string{"COVERAGE_UNSUPPORTED"},
			[]string{"Some files were not read"}},
		{"empty", "CVE-2022-25883", map[string]string{"README.md": "x\n"}, explainAbsent, domain.ExitOK, nil,
			[]string{"nothing was scanned"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := temprepo.New(t, tt.files, temprepo.Options{})
			r, rep := explainIn(t, dir, db, tt.id)
			if r.code != tt.code || rep.Status != tt.status || !slices.Equal(exitCodes(&rep), tt.reasons) || len(rep.Findings) != 0 {
				t.Errorf("exit %d status %s reasons %v findings %d; want %d %s %v", r.code, rep.Status, exitCodes(&rep), len(rep.Findings), tt.code, tt.status, tt.reasons)
			}
			r = explainText(t, dir, db, tt.id)
			for _, s := range tt.text {
				if !strings.Contains(r.stdout, s) {
					t.Errorf("text lacks %q:\n%s", s, r.stdout)
				}
			}
			if r := explainText(t, dir, db, "--lang", "id", tt.id); r.code != tt.code || !strings.Contains(r.stdout, "Cakupan") {
				t.Errorf("id: exit %d\n%s", r.code, r.stdout)
			}
		})
	}
}

// TestExplainGitRange: a git range alone is undetermined, also with an alias
// that says "not affected"; next to a range of releases it is named.
func TestExplainGitRange(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"requirements.txt": "requests==2.31.0\n"}, temprepo.Options{})
	db := newTestDB(t, time.Now(), testEcosystems, gitOnlyRecord(t), osvRecord(t, "GHSA-j8r2-6x86-q33q"))
	for _, id := range []string{"PYSEC-2023-74", "GHSA-j8r2-6x86-q33q"} {
		r, rep := explainIn(t, dir, db, id)
		if r.code != domain.ExitIncomplete || rep.Status != explainUndetermined || !slices.Equal(exitCodes(&rep), []string{"MATCH_INCOMPLETE"}) {
			t.Errorf("%s: exit %d status %s reasons %v", id, r.code, rep.Status, exitCodes(&rep))
		}
		r = explainText(t, dir, db, id)
		for _, s := range []string{"UNDETERMINED", "git-range-unsupported", "It may be affected"} {
			if !strings.Contains(r.stdout, s) {
				t.Errorf("%s: text lacks %q:\n%s", id, s, r.stdout)
			}
		}
	}

	db = newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "PYSEC-2023-74"), osvRecord(t, "GHSA-j8r2-6x86-q33q"))
	_, rep := explainIn(t, dir, db, "GHSA-j8r2-6x86-q33q")
	if len(rep.NotAffected) != 1 || !slices.Equal(rep.NotAffected[0].SetAside, []string{"PYSEC-2023-74"}) {
		t.Errorf("not affected = %+v", rep.NotAffected)
	}
}

// TestExplainIgnoresOtherAdvisories: what the scan cannot decide about
// another advisory does not make this answer incomplete.
// An advisory about a release also covers its local builds, and the evidence
// names the release instead of claiming that the advisory names the build.
func TestExplainLocalBuild(t *testing.T) {
	listed := osvRecord(t, "GHSA-f4hp-rmr7-r7v8")
	ranged := osvRecord(t, "GHSA-f4hp-rmr7-r7v8")
	for i := range ranged.Affected {
		ranged.Affected[i].Versions = nil
	}
	for _, tt := range []struct {
		name     string
		adv      *domain.Advisory
		lang     string
		evidence string
	}{
		{"listed", listed, "en", "The release 2.6.0 is listed as affected (GHSA-f4hp-rmr7-r7v8); the installed 2.6.0+cu124 is a build of 2.6.0"},
		{"range", ranged, "en", `The release 2.6.0 is in the affected range ">=0, <=2.6.0" (GHSA-f4hp-rmr7-r7v8); the installed 2.6.0+cu124 is a build of 2.6.0`},
		{"listed", listed, "id", "Rilis 2.6.0 tercantum sebagai terdampak (GHSA-f4hp-rmr7-r7v8); 2.6.0+cu124 yang terpasang adalah build dari 2.6.0"},
	} {
		t.Run(tt.name+"/"+tt.lang, func(t *testing.T) {
			db := newTestDB(t, time.Now(), testEcosystems, tt.adv)
			dir := temprepo.New(t, map[string]string{"requirements.txt": "torch==2.6.0+cu124\n"}, temprepo.Options{})
			r := explainText(t, dir, db, "GHSA-f4hp-rmr7-r7v8", "--lang", tt.lang)
			if r.code != 0 || !strings.Contains(r.stdout, tt.evidence) {
				t.Errorf("exit %d, want 0 and %q in:\n%s", r.code, tt.evidence, r.stdout)
			}
		})
	}
}

func TestExplainIgnoresOtherAdvisories(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"), gitOnlyRecord(t))
	files := npmLock("7.5.1")
	files["requirements.txt"] = "requests==2.31.0\n"
	r, rep := explainIn(t, temprepo.New(t, files, temprepo.Options{}), db, "CVE-2022-25883")
	if r.code != domain.ExitOK || rep.Status != explainAffected || len(rep.Undetermined) != 0 {
		t.Errorf("exit %d %v undetermined %v", r.code, exitCodes(&rep), rep.Undetermined)
	}
}

func TestExplainDatabaseProblems(t *testing.T) {
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	missing := filepath.Join(t.TempDir(), "none.sqlite")
	empty := t.TempDir()
	for _, d := range []string{dir, empty} { // also when the scan needs no database
		r, rep := explainIn(t, d, missing, "CVE-2022-25883")
		if r.code != domain.ExitIncomplete || rep.Status != explainNoDatabase || !slices.Equal(exitCodes(&rep), []string{"DB_MISSING"}) {
			t.Errorf("missing: exit %d status %s reasons %v", r.code, rep.Status, exitCodes(&rep))
		}
	}
	if r := explainText(t, dir, missing, "CVE-2022-25883"); !strings.Contains(r.stdout, "could not be looked up") {
		t.Errorf("missing:\n%s", r.stdout)
	}

	// No data for an ecosystem in use.
	db := newTestDB(t, time.Now(), []domain.Ecosystem{domain.EcosystemGo}, osvRecord(t, "GO-2021-0113"))
	r, rep := explainIn(t, dir, db, "GO-2021-0113")
	if r.code != domain.ExitIncomplete || rep.Status != explainAbsent || !slices.Equal(exitCodes(&rep), []string{"DB_MISSING"}) {
		t.Errorf("incomplete: exit %d status %s reasons %v", r.code, rep.Status, exitCodes(&rep))
	}
	if r := explainText(t, dir, db, "GO-2021-0113"); !strings.Contains(r.stdout, "database is incomplete or stale") {
		t.Errorf("incomplete:\n%s", r.stdout)
	}

	// Stale: a warning, and a failure in CI.
	db = newTestDB(t, time.Now().Add(-30*24*time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	if r := explainText(t, dir, db, "CVE-2022-25883"); r.code != domain.ExitOK || !strings.Contains(r.stdout, "database is incomplete or stale") {
		t.Errorf("stale: exit %d\n%s", r.code, r.stdout)
	}
	r, rep = explainIn(t, dir, db, "--ci", "CVE-2022-25883")
	if r.code != domain.ExitIncomplete || rep.Status != explainAffected || !slices.Contains(exitCodes(&rep), "DB_STALE") {
		t.Errorf("stale in CI: exit %d reasons %v", r.code, exitCodes(&rep))
	}
}

func TestExplainNeutralizesAdvisoryText(t *testing.T) {
	adv := osvRecord(t, "GHSA-c2qf-rxjj-qqgw")
	adv.Summary = hostile
	adv.Affected[0].Name = "semver"
	// A second, synthetic record with a hostile package name.
	other := *adv
	other.ID, other.Aliases = "TEST-2026-0001", nil
	other.Affected = []domain.Affected{{Ecosystem: domain.EcosystemNPM, Name: hostile, Versions: []string{hostile}}}
	db := newTestDB(t, time.Now(), testEcosystems, adv, &other)
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	for _, id := range []string{"CVE-2022-25883", "TEST-2026-0001"} {
		for _, out := range []string{"text", "json"} {
			r := explainText(t, dir, db, id, "--output", out)
			if r.code != domain.ExitOK || !strings.Contains(r.stdout, `\u202egnp`) {
				t.Errorf("%s %s: exit %d\n%s", id, out, r.code, r.stdout)
			}
			assertPrintable(t, id+" "+out, r.stdout)
		}
	}
}

func TestMinimumFixed(t *testing.T) {
	p, err := domain.NewPackage("pkg:npm/x@1.5.0", "x", domain.ScopeProd, domain.RelationshipDirect)
	if err != nil {
		t.Fatal(err)
	}
	rec := func(intro, fixed string) *domain.Advisory {
		return &domain.Advisory{Affected: []domain.Affected{{Ecosystem: domain.EcosystemNPM, Name: "x", Ranges: []domain.Range{
			{Type: domain.RangeSemver, Events: []domain.RangeEvent{{Introduced: intro}, {Fixed: fixed}}}}}}}
	}
	records := []*domain.Advisory{rec("1.0.0", "1.6.0"), rec("0", "1.8.0")}
	for _, tt := range []struct {
		fixed []string
		want  string
	}{
		{[]string{"2.0.0", "1.4.9", "1.8.0", "1.6.0"}, "1.8.0"}, // 1.6.0 is still affected by the other record
		{[]string{"1.4.9"}, ""},
		{[]string{"not a version"}, ""},
		{nil, ""},
	} {
		if got := minimumFixed(p, tt.fixed, records); got != tt.want {
			t.Errorf("%v: %q, want %q", tt.fixed, got, tt.want)
		}
	}
}

func TestRangeText(t *testing.T) {
	for in, want := range map[string]string{
		"introduced 1.0.0, fixed 1.2.8":                        ">=1.0.0, <1.2.8",
		"introduced 0, last_affected 2.1":                      ">=0, <=2.1",
		"introduced 1.0, fixed 1.1, introduced 2.0, fixed 2.1": ">=1.0, <1.1 || >=2.0, <2.1",
		"introduced 0, limit 3":                                "introduced 0, limit 3",
		"":                                                     "",
	} {
		if got := rangeText(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}
