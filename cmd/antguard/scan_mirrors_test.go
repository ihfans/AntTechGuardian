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

const mirrorConfig = "public_mirrors: {npm: ['https://npm.example.invalid/public/']}\n"

// mirrorProject is an npm project that takes semver from npm.example.invalid.
func mirrorProject(version, config string) map[string]string {
	files := npmLock(version)
	files["package-lock.json"] = strings.ReplaceAll(files["package-lock.json"], "https://registry.npmjs.org/", "https://u:s3cret@npm.example.invalid/public/")
	files[".antguard.yaml"] = config
	return files
}

// TestScanPublicMirror: with the declaration a package from the mirror is
// matched, dated and explained like a public one; without it, and with a
// declaration for another path, it is not.
func TestScanPublicMirror(t *testing.T) {
	setClock(t, textNow)
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	npmrc := "registry=https://npm.example.invalid/public/\n"
	for _, tt := range []struct {
		name, version, config string
		packages              int // from the mirror; -1: no mirror declared
		findings, open        int
		explain               string
	}{
		{"undeclared, fixed", "7.6.0", "", -1, 0, 1, explainNotChecked},
		{"undeclared, affected", "7.5.1", "", -1, 1, 0, explainAffected},
		{"declared, fixed", "7.6.0", mirrorConfig, 1, 0, 0, explainNotAffected},
		{"declared, affected", "7.5.1", mirrorConfig, 1, 1, 0, explainAffected},
		{"other path", "7.6.0", strings.Replace(mirrorConfig, "public/'", "pub/'", 1), 0, 0, 1, explainNotChecked},
		{"allowed registry only", "7.6.0", "registries: {npm: ['https://npm.example.invalid/']}\n", -1, 0, 1, explainNotChecked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			files := mirrorProject(tt.version, tt.config)
			files[".npmrc"] = npmrc // a file of the project that grants nothing
			dir := temprepo.New(t, files, temprepo.Options{})
			r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
			rep := decodeScan(t, r)
			found := rep.findingsOf(checkAdvisory)
			if len(found) != tt.findings || len(rep.NotChecked) != tt.open {
				t.Fatalf("exit %d, findings %d, not checked %+v; %s", r.code, len(found), rep.NotChecked, r.stderr)
			}
			switch {
			case tt.packages < 0 && len(rep.Mirrors) != 0,
				tt.packages >= 0 && (len(rep.Mirrors) != 1 || rep.Mirrors[0].Packages != tt.packages || rep.Mirrors[0].Ecosystem != "npm"):
				t.Errorf("mirrors %+v", rep.Mirrors)
			}
			other := slices.ContainsFunc(rep.Cooldown.NotChecked, func(g scanCooldownItem) bool { return g.Reason == "other_registry" })
			if other != (tt.packages != 1) {
				t.Errorf("cooldown %+v", rep.Cooldown)
			}
			if tt.findings > 0 {
				want := domain.ConfidenceMedium
				if tt.packages == 1 {
					want = domain.ConfidenceHigh
				}
				if found[0].Confidence.PackageIdentification != want {
					t.Errorf("confidence %+v", found[0].Confidence)
				}
			}
			// The declaration does not allow the registry.
			if allowed := strings.HasPrefix(tt.config, "registries"); (len(rep.findingsOf(checkIntegrity)) == 0) != allowed {
				t.Errorf("lockfile findings %+v", rep.findingsOf(checkIntegrity))
			}
			e, exp := explainIn(t, dir, db, "GHSA-c2qf-rxjj-qqgw")
			if exp.Status != tt.explain {
				t.Errorf("explain: exit %d, status %s", e.code, exp.Status)
			}
			if strings.Contains(r.stdout+e.stdout, "s3cret") {
				t.Error("credentials in the report")
			}
		})
	}
}

func TestScanPublicMirrorTextGolden(t *testing.T) {
	setClock(t, textNow)
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	config := "public_mirrors: {npm: ['https://npm.example.invalid/public/'], pypi: ['https://pypi.example.invalid/']}\ninternal_packages: {npm: [semver]}\n"
	dir := temprepo.New(t, mirrorProject("7.6.0", config), temprepo.Options{})
	for _, lang := range []string{"en", "id"} {
		golden.AssertString(t, "scan_mirror."+lang+".txt", scanIn(t, dir, "--lang", lang, "scan", "--db-path", db).stdout)
	}
}

// TestScanPublicMirrorInvalid: a declaration that cannot be used stops the
// scan instead of being ignored.
func TestScanPublicMirrorInvalid(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for _, bad := range []string{
		"public_mirrors: {}", "public_mirrors: {npm: []}", "public_mirror: {npm: ['https://npm.example.invalid/']}",
		"public_mirrors: {npm: ['http://npm.example.invalid/']}", "public_mirrors: {npm: ['https://u:s3cret@npm.example.invalid/']}",
	} {
		r := scanIn(t, temprepo.New(t, mirrorProject("7.6.0", bad+"\n"), temprepo.Options{}), "scan", "--db-path", db)
		if r.code != domain.ExitUsage || !strings.Contains(r.stderr, "public_mirror") || strings.Contains(r.stderr, "s3cret") {
			t.Errorf("%s: exit %d, stderr %s", bad, r.code, r.stderr)
		}
	}
}

// TestScanFileIndex: the index that a requirements file names for all of its
// packages reaches the matcher, also through an included file.
func TestScanFileIndex(t *testing.T) {
	db := newTestDB(t, time.Now(), []domain.Ecosystem{domain.EcosystemPyPI}, osvRecord(t, "GHSA-j8r2-6x86-q33q"))
	const mirrors = "public_mirrors: {pypi: ['https://pypi.example.invalid/public/']}\n"
	for _, tt := range []struct {
		name, index, config string
		open                int
	}{
		{"default", "", "", 0},
		{"private", "--index-url https://pypi.example.invalid/public/simple\n", "", 1},
		{"mirror", "--index-url https://pypi.example.invalid/public/simple\n", mirrors, 0},
		{"lookalike", "--index-url https://pypi.example.invalid/public-2/simple\n", mirrors, 1},
		{"extra index only", "--extra-index-url https://pypi.example.invalid/private/simple\n", "", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := temprepo.New(t, map[string]string{
				".antguard.yaml": tt.config, "requirements.txt": tt.index + "-r base.txt\n", "base.txt": "requests==2.31.0\n",
			}, temprepo.Options{})
			rep := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
			if rep.Summary.Packages != 1 || len(rep.NotChecked) != tt.open || len(rep.findingsOf(checkAdvisory)) != 0 {
				t.Errorf("packages %d, not checked %+v", rep.Summary.Packages, rep.NotChecked)
			}
		})
	}
}
