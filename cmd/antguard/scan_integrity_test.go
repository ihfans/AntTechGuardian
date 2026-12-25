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
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// injectionFiles reads one of the synthetic fixtures described in
// testdata/injection/README.md.
func injectionFiles(t *testing.T, name string) map[string]string {
	t.Helper()
	dir := filepath.Join("testdata", "injection", name)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(data)
	}
	return files
}

// integritySummary returns "rule level subject" for every finding, sorted.
// The subject is the package name without the fixture prefix, or the
// reported source.
func integritySummary(rep scanReport) []string {
	var out []string
	for _, f := range rep.findingsOf(checkIntegrity) {
		subject := f.Evidence[0].Facts["source"]
		if f.Package != nil {
			subject = strings.TrimPrefix(strings.TrimPrefix(f.Package.Name, "@antguard-fixture/"), "antguard-fixture-")
		}
		out = append(out, strings.TrimPrefix(f.RuleID, "AG-LOCK-")+" "+f.Risk.Level.String()+" "+subject)
	}
	slices.Sort(out)
	return out
}

func TestScanDetectsLockfileInjection(t *testing.T) {
	db := newTestDB(t, time.Now(), append(slices.Clone(testEcosystems), domain.EcosystemCratesIO), osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	tests := map[string][]string{
		"npm": {
			"001 high host", "001 high lookalike", "001 high userinfo", "002 high branch", "002 medium git",
			"003 high http", "004 medium badhash", "004 medium nohash", "006 critical oldversion", "006 critical other",
		},
		"yarn1":      {"001 high host", "002 medium git", "003 high http", "004 medium nohash", "006 critical other"},
		"yarn-berry": {"001 high archive", "001 high tarball", "002 medium git", "003 high tarball", "004 medium nohash"},
		"pnpm":       {"001 high redirect", "001 high tarball", "002 medium git", "003 high tarball", "004 medium nohash"},
		"bun":        {"001 high host", "002 medium git", "003 high http", "004 medium nohash", "006 critical other"},
		"uv": {
			"001 high host", "002 medium git", "003 high http", "004 medium nohash", "005 medium index", "006 critical other",
		},
		"poetry": {
			"001 high host", "002 medium git", "003 high host", "004 medium nohash", "004 medium weak",
			"005 medium index", "006 critical other",
		},
		"pdm": {"001 high host", "002 medium git", "004 medium nohash", "006 critical other"},
		"pipenv": {
			"002 high https://github.com/antguard-fixture/git.git", "003 high http://pypi.example.invalid/simple",
			"003 high pypi.example.invalid", "004 medium nohash", "005 medium http://pypi.example.invalid/simple",
		},
		"requirements": {
			"001 high https://example.invalid/antguard_fixture_host-1.0.0-py3-none-any.whl",
			"002 high https://github.com/antguard-fixture/git.git", "003 high http://pypi.example.invalid/simple",
			"003 high pypi.example.invalid", "004 medium nohash", "005 medium http://pypi.example.invalid/simple",
		},
		"cargo": {"002 medium git", "003 high http", "004 medium nohash", "005 medium index"},
	}
	dirs, err := os.ReadDir(filepath.Join("testdata", "injection"))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if _, ok := tests[d.Name()]; d.IsDir() && !ok {
			t.Errorf("fixture %s has no expectation", d.Name())
		}
	}
	for name, want := range tests {
		t.Run(name, func(t *testing.T) {
			dir := temprepo.New(t, injectionFiles(t, name), temprepo.Options{})
			r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
			if r.code != domain.ExitPolicyFail {
				t.Errorf("exit %d, want 1; stderr: %s", r.code, r.stderr)
			}
			rep := decodeScan(t, r)
			if got := integritySummary(rep); !slices.Equal(got, want) {
				t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			for _, f := range rep.findingsOf(checkIntegrity) {
				if f.Kind != "rule" || !strings.HasPrefix(f.ID, "agf1-") || f.Risk.Model != "lockfile-integrity/v1" || f.Location.Path == "" {
					t.Errorf("incomplete finding %+v", f)
				}
			}
		})
	}
}

// integrityText runs a text scan and returns the integrity section.
func integrityText(t *testing.T, dir, db, lang string) string {
	t.Helper()
	r := scanIn(t, dir, "scan", "--db-path", db, "--lang", lang)
	if r.code != domain.ExitPolicyFail {
		t.Fatalf("exit %d; stderr: %s", r.code, r.stderr)
	}
	for _, para := range strings.Split(r.stdout, "\n\n") {
		if strings.Contains(para, "AG-LOCK-") {
			return para + "\n---\n" + r.stderr
		}
	}
	t.Fatalf("no integrity section:\n%s", r.stdout)
	return ""
}

func TestScanIntegrityTextGolden(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	dir := temprepo.New(t, injectionFiles(t, "bun"), temprepo.Options{})
	for _, lang := range []string{"en", "id"} {
		t.Run(lang, func(t *testing.T) {
			got := integrityText(t, dir, db, lang)
			golden.AssertString(t, "scan_integrity."+lang+".txt", got)
		})
	}
}

// TestScanYarnAlias checks an entry that an alias shares with the package it
// stands for, and that no key or name added to the entry of another package
// hides a tarball that is not its own.
func TestScanYarnAlias(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	const (
		app  = `{"dependencies": {"semver": "^7.0.0", "x": "npm:semver@^7.0.0"}}`
		only = `{"dependencies": {"other": "^7.0.0"}}`
	)
	for name, tc := range map[string]struct {
		keys, nameField, manifest string
		vulnerable                bool
		integrity                 []string
	}{
		"alias and package":        {`semver@^7.0.0, "x@npm:semver@^7.0.0"`, "x", app, true, nil},
		"other package":            {`other@^7.0.0`, "", only, false, []string{"006 critical other"}},
		"name field":               {`other@^7.0.0`, "semver", only, false, []string{"006 critical other"}},
		"alias key":                {`other@^7.0.0, "x@npm:semver@^7.0.0"`, "x", only, true, []string{"006 critical other"}},
		"alias key, same name":     {`other@^7.0.0, "other@npm:semver@^7.0.0"`, "", only, true, []string{"006 critical other"}},
		"key of the package":       {`other@^7.0.0, semver@^7.0.0`, "semver", only, true, []string{"006 critical other"}},
		"URL key":                  {`"x@https://registry.yarnpkg.com/semver/-/semver-7.5.1.tgz", other@^7.0.0`, "x", only, false, []string{"006 critical other"}},
		"alias of another package": {`"x@npm:other@^7.0.0", other@^7.0.0`, "x", only, false, []string{"006 critical other"}},
	} {
		t.Run(name, func(t *testing.T) {
			lock := "# yarn lockfile v1\n\n" + tc.keys + ":\n"
			if tc.nameField != "" {
				lock += "  name " + tc.nameField + "\n"
			}
			lock += "  version \"7.5.1\"\n  resolved \"https://registry.yarnpkg.com/semver/-/semver-7.5.1.tgz#c90c4d631cf74720e46b21c1d37ea07edfab91ec\"\n" +
				"  integrity sha512-Wvss5ivl8TMRZXXESstBA4uR5iXgEN/VC5/sOcuXdVLzcdkz4HWetIoRfG5gb5X+ij/G9rw9YoGn3QoQ8OCSpw==\n"
			dir := temprepo.New(t, map[string]string{"yarn.lock": lock, "package.json": tc.manifest}, temprepo.Options{})
			r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
			rep := decodeScan(t, r)
			if got := integritySummary(rep); !slices.Equal(got, tc.integrity) {
				t.Errorf("integrity findings %v, want %v", got, tc.integrity)
			}
			if got := strings.Contains(r.stdout, "GHSA-c2qf-rxjj-qqgw"); got != tc.vulnerable {
				t.Errorf("semver advisory reported: %v, want %v", got, tc.vulnerable)
			}
			if r.code != domain.ExitPolicyFail {
				t.Errorf("exit %d, want 1; stderr: %s", r.code, r.stderr)
			}
		})
	}
}

func TestScanConfiguredRegistries(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	files := npmLock("7.6.0")
	files["package-lock.json"] = strings.ReplaceAll(files["package-lock.json"], "https://registry.npmjs.org/", "https://npm.example.invalid/repo/")
	scan := func(config string) (result, []string) {
		files[".antguard.yaml"] = config
		r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
		if r.stdout == "" {
			return r, nil
		}
		return r, integritySummary(decodeScan(t, r))
	}
	if r, got := scan("lang: en\n"); r.code != 1 || !slices.Equal(got, []string{"001 high semver"}) {
		t.Errorf("default registries: exit %d, %v", r.code, got)
	}
	if r, got := scan("registries:\n  npm:\n    - https://npm.example.invalid/repo\n"); r.code != 0 || len(got) != 0 {
		t.Errorf("configured registry: exit %d, %v\n%s", r.code, got, r.stderr)
	}
	if r, got := scan("registries:\n  npm:\n    - https://npm.example.invalid/rep\n"); r.code != 1 || len(got) != 1 {
		t.Errorf("path prefix must end at a segment: exit %d, %v", r.code, got)
	}
	for _, bad := range []string{"http://npm.example.invalid", "https://user:hunter2@npm.example.invalid", "npm.example.invalid"} {
		r, _ := scan("registries:\n  npm:\n    - " + bad + "\n")
		if r.code != domain.ExitUsage || strings.Contains(r.stderr, "hunter2") {
			t.Errorf("%s: exit %d, stderr %s", bad, r.code, r.stderr)
		}
	}
}

// A repository cannot make its own registry trusted through .npmrc.
func TestScanNpmrcDoesNotWidenTrust(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	files := npmLock("7.6.0")
	files["package-lock.json"] = strings.ReplaceAll(files["package-lock.json"], "registry.npmjs.org", "npm.example.invalid")
	files[".npmrc"] = "registry=https://npm.example.invalid/\n//npm.example.invalid/:_authToken=hunter2\n"
	r := scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json")
	want := []string{"001 high semver", "005 medium https://npm.example.invalid"}
	if got := integritySummary(decodeScan(t, r)); r.code != 1 || !slices.Equal(got, want) {
		t.Errorf("exit %d, %v", r.code, got)
	}
	if strings.Contains(r.stdout+r.stderr, "hunter2") {
		t.Error("credentials in the output")
	}
}

// The indexes in the tables of Python tools are reported, never trusted.
func TestScanReportsIndexesOfPythonTools(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	const index = "https://bot:hunter2@pypi.example.invalid/hunter2/simple?token=hunter2"
	for name, tt := range map[string]struct {
		file, code string
		want       []string
		exit       domain.ExitCode
	}{
		"uv":       {"pyproject.toml", "[[tool.uv.index]]\nurl = \"" + index + "\"\n", []string{"005 medium https://pypi.example.invalid"}, 0},
		"uv.toml":  {"uv.toml", "extra-index-url = [\"" + index + "\"]\n", []string{"005 medium https://pypi.example.invalid"}, 0},
		"poetry":   {"pyproject.toml", "[[tool.poetry.source]]\nname = \"x\"\nurl = \"" + index + "\"\n", []string{"005 medium https://pypi.example.invalid"}, 0},
		"pixi":     {"pixi.toml", "[pypi-options]\nindex-url = \"" + index + "\"\n", []string{"005 medium https://pypi.example.invalid"}, 0},
		"hatch":    {"hatch.toml", "[envs.x.env-vars]\nPIP_INDEX_URL = \"" + index + "\"\n", []string{"005 medium https://pypi.example.invalid"}, 0},
		"rye":      {"pyproject.toml", "[[tool.rye.sources]]\nname = \"x\"\nurl = \"" + index + "\"\n", []string{"005 medium https://pypi.example.invalid"}, 0},
		"PyPI":     {"uv.toml", "index-url = \"https://pypi.org/simple\"\n", nil, 0},
		"http":     {"uv.toml", "index-url = \"http://bot:hunter2@pypi.org/simple\"\n", []string{"003 high http://pypi.org"}, 1},
		"insecure": {"uv.toml", "allow-insecure-host = [\"bot:hunter2@pypi.example.invalid\"]\n", []string{"003 high pypi.example.invalid"}, 1},
	} {
		dir := temprepo.New(t, map[string]string{tt.file: tt.code}, temprepo.Options{})
		r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
		got := integritySummary(decodeScan(t, r))
		if r.code != tt.exit || !slices.Equal(got, tt.want) {
			t.Errorf("%s: exit %d, %q, want %d, %q; stderr %s", name, r.code, got, tt.exit, tt.want, r.stderr)
		}
		if text := scanIn(t, dir, "scan", "--db-path", db); strings.Contains(r.stdout+r.stderr+text.stdout+text.stderr, "hunter2") {
			t.Errorf("%s: credentials in the output", name)
		}
	}
}

func TestScanIntegrityHidesCredentials(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for _, base := range []string{
		"https://bot:hunter2@example.invalid/", "https://bot:hunter2#x@example.invalid/", "https://bot:a#hunter2@example.invalid/",
		`https://bot:hunter2\@example.invalid/`, "git+https://hunter2@example.invalid/",
	} {
		files := npmLock("7.6.0")
		files["package-lock.json"] = strings.ReplaceAll(files["package-lock.json"], "https://registry.npmjs.org/", strings.ReplaceAll(base, `\`, `\\`))
		dir := temprepo.New(t, files, temprepo.Options{})
		for _, format := range []string{"json", "text"} {
			r := scanIn(t, dir, "scan", "--db-path", db, "--output", format)
			if r.code != domain.ExitPolicyFail || !strings.Contains(r.stdout, "AG-LOCK-00") {
				t.Errorf("%s: exit %d without finding", base, r.code)
			}
			if strings.Contains(r.stdout+r.stderr, "hunter2") {
				t.Errorf("%s (%s): credentials in the output:\n%s", base, format, r.stdout)
			}
		}
	}
}

// Lockfiles written by real package managers with only registry packages
// must stay free of findings.
func TestScanRealLockfilesHaveNoIntegrityFindings(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	for _, name := range []string{
		"npm/lockfile-v1-real", "npm/lockfile-v2-real", "npm/lockfile-v3-real", "npm/workspaces-v2-real",
		"yarn/v1-workspaces-real", "yarn/berry-v10-real", "pnpm/workspace-v5.4-real", "pnpm/workspace-v6-real",
		"pnpm/workspace-v9-real", "bun/project-v1-real", "bun/workspace-v2-real", "cargo/lock-v1-ripgrep-11.0.0",
		"cargo/lock-v4-ripgrep-workspace", "pypi/uv-lock-v1-nixpacks", "pypi/poetry-lock-1.1-nixpacks",
		"pypi/poetry-lock-2.1-cleanco", "pypi/pdm-lock-4.2-nixpacks", "pypi/pdm-lock-4.5-setup-pdm",
		"pypi/pipfile-lock-nixpacks", "pypi/requirements-pip-compile-flask",
	} {
		t.Run(name, func(t *testing.T) {
			r := scanIn(t, filepath.Join("..", "..", "testdata", "fixtures", filepath.FromSlash(name)), "scan", "--db-path", db, "--output", "json")
			rep := decodeScan(t, r)
			if got := integritySummary(rep); len(got) != 0 || rep.Integrity.Records == 0 {
				t.Errorf("%d records, findings %v", rep.Integrity.Records, got)
			}
		})
	}
}
