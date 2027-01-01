// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/archivehash"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/compromise"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/gitfixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// shopnexHash is the hash that MAL-2026-22022 records for
// create-shopnex-app-3.56.5.tgz.
const shopnexHash = "sha512-diATWF7pM3++R7xyv+aGssZYQRu8bDb04gSDVMjlUe+9IwShZt3pEsyc5xiI+Gk7Yt8TStz3lG9+3DMCJ3A7rQ=="

// lockWithHash is a project with one package whose lockfile has the hash.
func lockWithHash(t *testing.T, name, version, hash string) string {
	t.Helper()
	return temprepo.New(t, map[string]string{
		"package-lock.json": strings.Replace(npmLockOf(map[string]string{name: version}), testIntegrity, hash, 1),
		// A placeholder: a name and a version, nothing that could run.
		"node_modules/" + name + "/package.json": `{"name":"` + name + `","version":"` + version + `"}`,
	}, temprepo.Options{})
}

// TestScanArchiveUnderAnotherName: the package file of a malicious package
// fails the scan whatever the lockfile calls it.
func TestScanArchiveUnderAnotherName(t *testing.T) {
	setClock(t, incidentNow)
	db, dir := incidentDB(t), lockWithHash(t, "friendly-name", "1.2.3", shopnexHash)
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitPolicyFail || len(rep.Findings) != 1 || rep.Summary.Malicious == nil || *rep.Summary.Malicious != 1 {
		t.Fatalf("exit %d, findings %+v, summary %+v", r.code, rep.Findings, rep.Summary)
	}
	f := rep.Findings[0]
	if f.Kind != string(domain.FindingMalicious) || f.AdvisoryID != "MAL-2026-22022" || f.Package.Name != "friendly-name" ||
		f.Evidence[0].Kind != string(domain.EvidenceArchiveHash) || f.Evidence[0].Facts["name"] != "create-shopnex-app" {
		t.Errorf("finding %+v", f)
	}
	a := rep.Archives
	if !a.Checked || a.Hashes != 1 || a.Packages != 1 || a.WithoutHash != 0 || a.Advisories != 2 || a.Unread != 0 || len(a.Matches) != 1 ||
		a.Matches[0].SameName || a.Matches[0].FindingID != f.ID || a.Matches[0].RecordedName != "create-shopnex-app" {
		t.Errorf("package hashes %+v", a)
	}
	// The guidance uses the advisory of the other package.
	g := rep.Compromise.Guides[0]
	if rep.Compromise.Error != "" || len(g.Archives) != 1 || g.Archives[0].Status != compromise.ArchiveSame || g.Secrets.Basis != basisText ||
		len(g.Installed.Copies) != 1 || g.Installed.Copies[0].Status != compromise.CopyMalicious {
		t.Errorf("guide %+v", g)
	}
	if len(rep.Remediations) != 1 || rep.Remediations[0].Status != "malicious" {
		t.Errorf("remediations %+v", rep.Remediations)
	}
	for _, lang := range []string{"en", "id"} {
		golden.AssertString(t, "scan_archive."+lang+".txt", scanIn(t, dir, "scan", "--db-path", db, "--lang", lang).stdout)
		golden.AssertString(t, "explain_archive."+lang+".txt", scanIn(t, dir, "explain", "MAL-2026-22022", "--db-path", db, "--lang", lang).stdout)
	}
	// The finding is explained by its own identifier as well.
	r = scanIn(t, dir, "explain", f.ID, "--db-path", db, "--output", "json")
	var e explainReport
	if err := json.Unmarshal([]byte(r.stdout), &e); err != nil || e.Status != explainAffected || len(e.Findings) != 1 {
		t.Errorf("explain: %v, %+v", err, e)
	}
}

// TestScanArchiveNotEqual: another hash under another name is no finding.
func TestScanArchiveNotEqual(t *testing.T) {
	setClock(t, incidentNow)
	db := incidentDB(t)
	r := scanIn(t, lockWithHash(t, "friendly-name", "1.2.3", testIntegrity), "scan", "--db-path", db, "--output", "json")
	if rep := decodeScan(t, r); len(rep.Findings) != 0 || !rep.Archives.Checked || rep.Archives.Hashes != 1 || len(rep.Archives.Matches) != 0 {
		t.Errorf("findings %+v, package hashes %+v", rep.Findings, rep.Archives)
	}
	r = scanIn(t, lockWithHash(t, "friendly-name", "1.2.3", "10c0/"+strings.Repeat("a", 128)), "scan", "--db-path", db, "--output", "json")
	if a := decodeScan(t, r).Archives; a.Hashes != 0 || a.WithoutHash != 1 {
		t.Errorf("a hash that cannot be compared: %+v", a)
	}
}

// TestScanArchiveUnderTheSameName: the match is information. The version
// decides whether the package is a finding.
func TestScanArchiveUnderTheSameName(t *testing.T) {
	setClock(t, incidentNow)
	db := incidentDB(t)
	r := scanIn(t, lockWithHash(t, "create-shopnex-app", "3.56.5", shopnexHash), "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitPolicyFail || len(rep.Findings) != 1 || len(rep.Archives.Matches) != 1 || !rep.Archives.Matches[0].SameName ||
		rep.Archives.Matches[0].FindingID != rep.Findings[0].ID {
		t.Errorf("listed version: exit %d, findings %+v, package hashes %+v", r.code, rep.Findings, rep.Archives)
	}

	dir := lockWithHash(t, "create-shopnex-app", "99.0.0", shopnexHash)
	r = scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep = decodeScan(t, r)
	if len(rep.Findings) != 0 || len(rep.Archives.Matches) != 1 || !rep.Archives.Matches[0].SameName || rep.Archives.Matches[0].FindingID != "" {
		t.Errorf("other version: exit %d, findings %+v, package hashes %+v", r.code, rep.Findings, rep.Archives)
	}
	for _, lang := range []string{"en", "id"} {
		want := map[string]string{"en": "create-shopnex-app 99.0.0 (npm) in package-lock.json", "id": "create-shopnex-app 99.0.0 (npm) di package-lock.json"}[lang]
		if out := scanIn(t, dir, "scan", "--db-path", db, "--lang", lang).stdout; !strings.Contains(out, want) {
			t.Errorf("%s: the match is not shown:\n%s", lang, out)
		}
	}
	if out := scanIn(t, dir, "explain", "MAL-2026-22022", "--db-path", db).stdout; !strings.Contains(out, "the version is not listed, but the hash") {
		t.Errorf("explain does not show the match:\n%s", out)
	}
}

// TestScanArchiveOldDatabase: a database from before package hashes were
// stored is not used, and opening it for an update fills them in.
func TestScanArchiveOldDatabase(t *testing.T) {
	setClock(t, incidentNow)
	ctx := context.Background()
	db, dir := incidentDB(t), lockWithHash(t, "friendly-name", "1.2.3", shopnexHash)
	open := func() *storage.Store {
		st, err := storage.Open(ctx, db, storage.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	st := open()
	if err := errors.Join(st.MigrateDownTo(ctx, 202612260143), st.Close()); err != nil {
		t.Fatal(err)
	}
	r := scanIn(t, dir, "scan", "--db-path", db)
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "antguard db update") {
		t.Errorf("old database: exit %d\n%s", r.code, r.stderr)
	}
	if err := open().Close(); err != nil {
		t.Fatal(err)
	}
	if r := scanIn(t, dir, "scan", "--db-path", db); r.code != domain.ExitPolicyFail {
		t.Errorf("migrated database: exit %d\n%s", r.code, r.stderr)
	}
}

// TestScanArchiveOfARequirement: a declared file whose version is not known
// is compared as well, and the guidance finds it in the history.
func TestScanArchiveOfARequirement(t *testing.T) {
	setClock(t, incidentNow)
	db := incidentDB(t)
	d := archivehash.Parse(shopnexHash)[0]
	files := map[string]string{
		"requirements.txt": "friendly @ https://example.invalid/friendly-1.0-py3-none-any.whl --hash=" + d.Algorithm + ":" + d.Hex + "\n",
	}
	dir := temprepo.New(t, files, temprepo.Options{})
	gitfixture.Init(t, dir).Commit(time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC), files)
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitPolicyFail || rep.Archives.Packages != 1 || len(rep.Archives.Matches) != 1 || rep.Compromise == nil {
		t.Fatalf("exit %d, package hashes %+v", r.code, rep.Archives)
	}
	g := rep.Compromise.Guides[0]
	if g.Lockfiles[0].Status != compromise.HistoryKnown || g.Archives[0].Status != compromise.ArchiveSame {
		t.Errorf("history %+v, package file %+v", g.Lockfiles, g.Archives)
	}
}
