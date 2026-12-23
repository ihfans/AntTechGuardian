// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// whyRepo is a synthetic project: semver twice in an npm lockfile (direct
// 7.5.1, nested 6.3.0 reached through two packages) and once in a second
// lockfile, and "semver" as a Python requirement of the same name.
func whyRepo(t *testing.T) string {
	t.Helper()
	return temprepo.New(t, map[string]string{
		"package.json": `{"name":"app","dependencies":{"semver":"^7.0.0","make-dir":"^3.0.0"},"devDependencies":{"tool":"1.0.0"}}`,
		"package-lock.json": `{"name":"app","lockfileVersion":3,"packages":{
			"":{"name":"app","dependencies":{"semver":"^7.0.0","make-dir":"^3.0.0"},"devDependencies":{"tool":"1.0.0"}},
			"node_modules/make-dir":{"version":"3.1.0","dependencies":{"semver":"^6.0.0"}},
			"node_modules/make-dir/node_modules/semver":{"version":"6.3.0"},
			"node_modules/tool":{"version":"1.0.0","dev":true,"dependencies":{"make-dir":"^3.0.0"}},
			"node_modules/semver":{"version":"7.5.1"}}}`,
		"web/package.json": `{"name":"web","dependencies":{"semver":"^7.0.0"}}`,
		"web/package-lock.json": `{"name":"web","lockfileVersion":3,"packages":{
			"":{"name":"web","dependencies":{"semver":"^7.0.0"}},
			"node_modules/semver":{"version":"7.5.1"}}}`,
		"py/requirements.txt": "semver==3.0.2\nZope.Interface==6.0\nrequests>=2.0\n",
	}, temprepo.Options{})
}

func whyIn(t *testing.T, dir string, args ...string) (result, whyReport) {
	t.Helper()
	r := execIn(t, t.Context(), dir, nil, append([]string{"why", "--output", "json"}, args...)...)
	var rep whyReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("invalid JSON (%v):\n%s\n%s", err, r.stdout, r.stderr)
	}
	return r, rep
}

func purls(ps []whyPackage) []string {
	var out []string
	for _, p := range ps {
		out = append(out, p.PURL)
	}
	return out
}

func TestWhyGolden(t *testing.T) {
	dir := whyRepo(t)
	for _, lang := range []string{"en", "id"} {
		r := execIn(t, t.Context(), dir, nil, "--lang", lang, "why", "semver")
		if r.code != domain.ExitOK {
			t.Fatalf("%s: exit %d; stderr: %s", lang, r.code, r.stderr)
		}
		golden.AssertString(t, "why."+lang+".txt", r.stdout)
	}
	r := execIn(t, t.Context(), dir, nil, "why", "semver@6.3.0", "--output", "json")
	golden.AssertString(t, "why.json",
		strings.Replace(r.stdout, `"version": "`+buildinfo.Get().Version+`"`, `"version": "VERSION"`, 1))
}

func TestWhyQueries(t *testing.T) {
	dir := whyRepo(t)
	for _, tt := range []struct {
		query, status string
		want          []string
		other         int
	}{
		{"semver", whyFound, []string{"pkg:npm/semver@6.3.0", "pkg:npm/semver@7.5.1", "pkg:pypi/semver@3.0.2"}, 0},
		{"semver@7.5.1", whyFound, []string{"pkg:npm/semver@7.5.1"}, 2},
		{"pkg:npm/semver", whyFound, []string{"pkg:npm/semver@6.3.0", "pkg:npm/semver@7.5.1"}, 0},
		{"pkg:pypi/semver@3.0.2", whyFound, []string{"pkg:pypi/semver@3.0.2"}, 0},
		{"semver@9.9.9", whyOtherVersions, nil, 3},
		{"zope_interface", whyFound, []string{"pkg:pypi/zope-interface@6.0"}, 0},
		{"pkg:pypi/Zope-Interface", whyFound, []string{"pkg:pypi/zope-interface@6.0"}, 0},
		{"Requests", whyDeclaredOnly, nil, 0},
		// npm names are compared exactly.
		{"Make-Dir", whyNotFound, nil, 0},
		{"pkg:cargo/semver", whyNotFound, nil, 0},
		{"left-pad", whyNotFound, nil, 0},
	} {
		r, rep := whyIn(t, dir, tt.query)
		if r.code != domain.ExitOK || rep.Status != tt.status || !slices.Equal(purls(rep.Packages), tt.want) || len(rep.OtherVersions) != tt.other {
			t.Errorf("%s: exit %d status %s packages %v other %v", tt.query, r.code, rep.Status, purls(rep.Packages), rep.OtherVersions)
		}
	}
	_, rep := whyIn(t, dir, "semver@7.5.1")
	if p := rep.Packages[0]; len(p.Locations) != 2 || p.Relationship != "direct" || p.Depth != 1 {
		t.Errorf("two files: %+v", p)
	}
	_, rep = whyIn(t, dir, "requests")
	if len(rep.Declared) != 1 || rep.Declared[0].Specifier != ">=2.0" {
		t.Errorf("declared = %+v", rep.Declared)
	}
	// Nothing is suggested when nothing matches.
	r := execIn(t, t.Context(), dir, nil, "why", "semvr")
	if r.code != domain.ExitOK || strings.Contains(r.stdout, "semver") || !strings.Contains(r.stdout, "semvr was not found in the scanned files.") {
		t.Errorf("no match: exit %d\n%s", r.code, r.stdout)
	}
}

func TestWhyIncompleteCoverage(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"Gemfile.lock": "GEM\n", "go.mod": "module example.com/app\n\ngo 1.22\n\nrequire (\n\tgithub.com/a/b v1.0.0\n\tgithub.com/c/d v1.2.0 // indirect\n)\n"}, temprepo.Options{})
	r, rep := whyIn(t, dir, "rails")
	if r.code != domain.ExitIncomplete || rep.Status != whyNotFound || rep.Coverage.Complete || len(rep.Coverage.Gaps) != 1 || rep.Exit.Code != domain.ExitIncomplete {
		t.Errorf("exit %d report %+v", r.code, rep)
	}
	if !strings.Contains(r.stderr, "COVERAGE_UNSUPPORTED") {
		t.Errorf("stderr = %q", r.stderr)
	}
	r = execIn(t, t.Context(), dir, nil, "why", "rails")
	for _, s := range []string{"Gemfile.lock", "Some files were not read"} {
		if !strings.Contains(r.stdout, s) {
			t.Errorf("text lacks %q:\n%s", s, r.stdout)
		}
	}
	// go.mod records no edges: the missing path is stated.
	r = execIn(t, t.Context(), dir, nil, "why", "github.com/c/d@v1.2.0")
	if !strings.Contains(r.stdout, "do not record which dependency brings this package in") {
		t.Errorf("go:\n%s", r.stdout)
	}
	r = execIn(t, t.Context(), t.TempDir(), nil, "why", "rails")
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "nothing was scanned") {
		t.Errorf("empty: exit %d\n%s", r.code, r.stdout)
	}
}

func TestWhyUnnamedDependency(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"requirements.txt": "./vendor/thing\n"}, temprepo.Options{})
	r, rep := whyIn(t, dir, "thing")
	if r.code != domain.ExitOK || rep.Status != whyNotFound || rep.Unnamed != 1 {
		t.Errorf("exit %d %+v", r.code, rep)
	}
	r = execIn(t, t.Context(), dir, nil, "why", "thing")
	if !strings.Contains(r.stdout, "state no package name") {
		t.Errorf("text:\n%s", r.stdout)
	}
}

func TestLookupUsageErrors(t *testing.T) {
	dir := whyRepo(t)
	for _, args := range [][]string{
		{"why"}, {"why", ""}, {"why", "a", "b", "c"}, {"why", "semver@"}, {"why", "@"}, {"why", "pkg:nope/x"}, {"why", "pkg:npm"},
		{"why", strings.Repeat("a", maxPackageQuery+1)},
		{"why", "semver", "missing"}, {"why", "semver", "package.json"}, {"why", "semver", "--output", "xml"},
		{"explain"}, {"explain", "CVE-1"}, {"explain", "nonsense"}, {"explain", "agf1-123"}, {"explain", "CVE-2022-25883", "a", "b"},
		{"explain", "CVE-2022-25883", "missing"}, {"explain", "CVE-2022-25883", "--output", "xml"},
		{"explain", hostile},
	} {
		r := execIn(t, t.Context(), dir, nil, args...)
		if r.code != domain.ExitUsage || r.stdout != "" || !strings.Contains(r.stderr, "antguard "+args[0]) {
			t.Errorf("%.60q: exit %d stdout %q stderr %q", args, r.code, r.stdout, r.stderr)
		}
		assertPrintable(t, args[0], r.stderr)
	}
	// Hostile input that is a valid name is neutralized in the output.
	r := execIn(t, t.Context(), dir, nil, "why", hostile)
	assertPrintable(t, "why", r.stdout)
}
