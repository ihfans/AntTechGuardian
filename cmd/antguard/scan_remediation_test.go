// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/remediation"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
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

// TestScanRemediationPerFile: one version that is direct in one project of a
// repository and transitive in the other, with a list of the registry.
func TestScanRemediationPerFile(t *testing.T) {
	setClock(t, textNow)
	const crates = domain.EcosystemCratesIO
	entry := func(name, deps string) string {
		return "\n[[package]]\nname = \"" + name + "\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"" +
			strings.Repeat("0", 64) + "\"\n" + deps
	}
	manifest := func(dep string) string {
		return "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\n" + dep + " = \"1\"\n"
	}
	lock := func(dep string) string {
		return "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"" + dep + "\"]\n"
	}
	dir := temprepo.New(t, map[string]string{
		"a/Cargo.toml": manifest("syn-leaf"), "a/Cargo.lock": lock("syn-leaf") + entry("syn-leaf", ""),
		"b/Cargo.toml": manifest("syn-top"), "b/Cargo.lock": lock("syn-top") + entry("syn-leaf", "") + entry("syn-top", "dependencies = [\"syn-leaf\"]\n"),
	}, temprepo.Options{})
	advisory := &domain.Advisory{
		ID: "RUSTSEC-0000-0002", Modified: textNow, Provenance: domain.Provenance{Source: "osv-direct/crates.io", FetchedAt: textNow},
		Affected: []domain.Affected{{Ecosystem: crates, Name: "syn-leaf", Ranges: []domain.Range{
			{Type: domain.RangeSemver, Events: []domain.RangeEvent{{Introduced: "0"}, {Fixed: "1.0.1"}, {Introduced: "2.0.0"}, {Fixed: "2.0.1"}}},
		}}},
	}
	snapshot := textNow.Add(-20 * time.Hour)
	var db string // of the last scan
	scan := func(yanked []string, versions ...string) (scanReport, string) {
		t.Helper()
		db = newTestDB(t, textNow.Add(-time.Hour), []domain.Ecosystem{crates}, advisory)
		st, err := storage.Open(t.Context(), db, storage.Options{})
		if err != nil {
			t.Fatal(err)
		}
		src := "release-index/crates.io"
		err = st.Update(t.Context(), func(tx *storage.Tx) error {
			if err := tx.ReplaceReleaseListings(t.Context(), string(crates), func(yield func(storage.ReleaseListing) bool) {
				_ = yield(storage.ReleaseListing{Name: "syn-leaf", Versions: versions, Yanked: yanked}) &&
					yield(storage.ReleaseListing{Name: "syn-top", Versions: []string{"1.0.0"}})
			}); err != nil {
				return err
			}
			if err := tx.ApplyReleases(t.Context(), storage.ReleaseCoverage{
				Ecosystem: string(crates), Source: src, From: textNow.Add(-30 * 24 * time.Hour), To: snapshot, Cursor: "x", Listed: true, YankedListed: yanked != nil,
			}, nil); err != nil {
				return err
			}
			return tx.SetSourceFreshness(t.Context(), storage.SourceFreshness{Source: src, FetchedAt: textNow.Add(-time.Hour), Origin: "test"})
		})
		if err := errors.Join(err, st.Close()); err != nil {
			t.Fatal(err)
		}
		r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
		rep := decodeScan(t, r)
		if r.code != domain.ExitPolicyFail || len(rep.Remediations) != 2 {
			t.Fatalf("exit %d, %d remediations; stderr: %s", r.code, len(rep.Remediations), r.stderr)
		}
		return rep, scanIn(t, dir, "scan", "--db-path", db).stdout
	}

	rep, text := scan([]string{}, "1.0.0", "1.0.1", "2.0.1")
	a, b := rep.Remediations[0], rep.Remediations[1]
	if a.Location.Path != "a/Cargo.lock" || a.Relationship != "direct" || a.Command != "cargo update syn-leaf@1.0.0 --precise 1.0.1" {
		t.Errorf("a: %+v", a)
	}
	if b.Location.Path != "b/Cargo.lock" || b.Relationship != "transitive" || b.Command != "" || b.NoCommand != string(remediation.Transitive) ||
		!slices.Equal(b.IntroducedBy, []string{"syn-top@1.0.0"}) || b.Package.Relationship != "direct" {
		t.Errorf("b: %+v", b)
	}
	for _, m := range rep.Remediations {
		if c := m.Checks; c == nil || c.Exists != checkPassed || c.ExistsAsOf == nil || !c.ExistsAsOf.Equal(snapshot) || c.ExistsReason != "" || c.Yanked != checkPassed || c.YankedReason != "" {
			t.Errorf("checks %+v", c)
		}
	}
	if strings.Contains(text, "NOT CHECKED whether the registry") || !strings.Contains(text, "none was yanked when the release index was made. NOT CHECKED: their provenance") {
		t.Errorf("text:\n%s", text)
	}

	// The relationship in each file, next to the one in the project.
	for _, f := range rep.Findings {
		if want := map[string]string{"a/Cargo.lock": "direct", "b/Cargo.lock": "transitive"}[f.Location.Path]; f.Relationship != want || f.Package.Relationship != "direct" {
			t.Errorf("%s: relationship %q, package %q", f.Location.Path, f.Relationship, f.Package.Relationship)
		}
	}
	for _, want := range []string{"in a/Cargo.lock:8 (direct)\n", "in b/Cargo.lock:8 (transitive)\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	_, explained := explainIn(t, dir, db, "RUSTSEC-0000-0002")
	if len(explained.Findings) != 2 || explained.Findings[0].Relationship != "direct" || explained.Findings[1].Relationship != "transitive" {
		t.Errorf("explain: %+v", explained.Findings)
	}
	text = scanIn(t, dir, "explain", "RUSTSEC-0000-0002", "--db-path", db).stdout
	if !strings.Contains(text, "relationship in this file: direct\n") || !strings.Contains(text, "relationship in this file: transitive\n") {
		t.Errorf("explain:\n%s", text)
	}
	_, why := whyIn(t, dir, "syn-leaf")
	if l := why.Packages[0].Locations; len(l) != 2 || l[0].Relationship != "direct" || l[1].Relationship != "transitive" {
		t.Errorf("why: %+v", l)
	}
	if text = scanIn(t, dir, "why", "syn-leaf").stdout; !strings.Contains(text, "a/Cargo.lock:8 (direct), b/Cargo.lock:8 (transitive)\n") {
		t.Errorf("why:\n%s", text)
	}
	// Files that agree with the project are not annotated.
	if text = scanIn(t, dir, "why", "syn-top").stdout; strings.Contains(text, " (direct)\n") {
		t.Errorf("why:\n%s", text)
	}

	rep, text = scan([]string{"1.0.1"}, "1.0.0", "1.0.1", "2.0.1")
	for _, m := range rep.Remediations {
		if m.Target != "2.0.1" || m.MinimumSafe != "2.0.1" || len(m.Rejected) != 1 || m.Rejected[0].Reason != string(remediation.RejectYanked) || m.Checks.Yanked != checkPassed {
			t.Errorf("yanked: %+v", m)
		}
	}
	if !strings.Contains(text, "not used, yanked (withdrawn by the publisher): 1.0.1") {
		t.Errorf("yanked:\n%s", text)
	}

	// An index from before yanked versions were stored.
	rep, text = scan(nil, "1.0.0", "1.0.1", "2.0.1")
	for _, m := range rep.Remediations {
		if m.Target != "1.0.1" || m.Checks.Exists != checkPassed || m.Checks.Yanked != checkNotChecked || m.Checks.YankedReason != string(releaseindex.NotRecorded) {
			t.Errorf("yanked unknown: %+v", m)
		}
	}
	if !strings.Contains(text, "NOT CHECKED: whether they were yanked") {
		t.Errorf("yanked unknown:\n%s", text)
	}

	rep, _ = scan([]string{}, "1.0.0", "2.0.1")
	for _, m := range rep.Remediations {
		if m.Target != "2.0.1" || len(m.Rejected) != 1 || m.Rejected[0].Reason != string(remediation.RejectNotListed) {
			t.Errorf("not listed: %+v", m)
		}
	}
}

// TestScanRemediationRegistryPerFile: the fixed version is too new on the
// public registry. That says nothing about the file with another registry.
func TestScanRemediationRegistryPerFile(t *testing.T) {
	setClock(t, textNow)
	files := map[string]string{}
	for name, content := range npmLock("7.5.1") {
		files["a/"+name] = content
		files["b/"+name] = strings.ReplaceAll(content, "registry.npmjs.org", "npm.example.com")
	}
	db := newTestDB(t, textNow.Add(-9*time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	addTestReleases(t, db, domain.EcosystemNPM, textNow, textNow.Add(-time.Hour),
		storage.Release{Name: "semver", Version: "7.5.2", Published: textNow.Add(-24 * time.Hour)})
	rep := decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json"))
	if len(rep.Remediations) != 2 {
		t.Fatalf("%+v", rep.Remediations)
	}
	a, b := rep.Remediations[0], rep.Remediations[1]
	if a.Location.Path != "a/package-lock.json" {
		a, b = b, a
	}
	if a.Status != string(remediation.Waiting) || a.Target != "" {
		t.Errorf("public registry: %+v", a)
	}
	other := string(cooldown.OtherRegistry)
	if b.Status != string(remediation.AgeUnknown) || b.Target != "7.5.2" || len(b.Rejected) != 0 ||
		b.Checks.ReleaseAgeReason != other || b.Checks.ExistsReason != other || b.Checks.YankedReason != other {
		t.Errorf("other registry: %+v %+v", b, b.Checks)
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
	// One suggestion that was checked for being yanked, and one that was not.
	mixed := []scanRemediation{base(), base()}
	for i, yanked := range []string{checkPassed, checkNotChecked} {
		mixed[i].Target = evil
		mixed[i].Checks = &scanTargetChecks{Advisories: checkPassed, ReleaseAge: checkPassed, Exists: checkPassed, Yanked: yanked}
	}
	for lang, want := range map[string]string{"en": "whether 1 of them were yanked", "id": "apakah 1 di antaranya sudah ditarik"} {
		a := testApp(t)
		loc, err := i18n.New(lang)
		if err != nil {
			t.Fatal(err)
		}
		a.loc = loc
		var b strings.Builder
		a.writeRemediationText(&b, mixed, "3d")
		if !strings.Contains(b.String(), want) {
			t.Errorf("%s: %q lacks %q", lang, b.String(), want)
		}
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

// TestScanRemediationWithoutLockfile: the exact version of a package.json gets
// a command that changes only that file.
func TestScanRemediationWithoutLockfile(t *testing.T) {
	setClock(t, textNow)
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for _, tt := range []struct{ fields, manager, command, reason, text string }{
		{``, "", `npm pkg set "dependencies.semver=7.5.2"`, "", "then install with the package manager of the project"},
		{`, "packageManager": "yarn@4.1.0"`, "yarn", `npm pkg set "dependencies.semver=7.5.2"`, "", "run in web: npm pkg set"},
		{`, "devEngines": {"packageManager": {"name": "pnpm"}}`, "pnpm", "", "edit_manifest", "no command: change the version in web/package.json"},
		{`, "resolutions": {"semver": "7.5.1"}`, "", "", "overridden", "no command: an override"},
	} {
		dir := temprepo.New(t, map[string]string{"web/package.json": `{"name": "demo", "dependencies": {"semver": "7.5.1"}` + tt.fields + `}`}, temprepo.Options{})
		r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
		rep := decodeScan(t, r)
		if r.code != domain.ExitPolicyFail || len(rep.Remediations) != 1 {
			t.Fatalf("%s: exit %d, %d remediations; stderr: %s", tt.fields, r.code, len(rep.Remediations), r.stderr)
		}
		m := rep.Remediations[0]
		if m.Target != "7.5.2" || m.Manager != tt.manager || m.Command != tt.command || m.NoCommand != tt.reason {
			t.Errorf("%s: %+v", tt.fields, m)
		}
		if text := scanIn(t, dir, "scan", "--db-path", db).stdout; !strings.Contains(text, tt.text) {
			t.Errorf("%s: no %q in\n%s", tt.fields, tt.text, text)
		}
	}
}
