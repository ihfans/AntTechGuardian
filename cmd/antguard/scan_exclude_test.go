// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/compromise"
	"github.com/ihfans/AntTechGuardian/internal/testutil/gitfixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// excludeConfig returns an .antguard.yaml with pairs of path and expiry.
func excludeConfig(entries ...string) string {
	var b strings.Builder
	b.WriteString("scope:\n  exclude:\n")
	for i := 0; i+1 < len(entries); i += 2 {
		fmt.Fprintf(&b, "    - path: %q\n      reason: Broken on purpose\n      expires: %s\n", entries[i], entries[i+1])
	}
	return b.String()
}

// with returns files plus more.
func with(files map[string]string, more map[string]string) map[string]string {
	out := maps.Clone(files)
	maps.Copy(out, more)
	return out
}

func exclusionStatuses(list []scanExclusion) map[string]string {
	out := map[string]string{}
	for _, e := range list {
		out[e.Path] = e.Status
	}
	return out
}

// TestScanExcludeGolden fixes the text of every outcome of an exclusion.
func TestScanExcludeGolden(t *testing.T) {
	setClock(t, textNow)
	db := newTestDB(t, textNow.Add(-9*time.Hour), testEcosystems)
	broken := with(npmLock("7.5.2"), map[string]string{
		"testdata/broken/package-lock.json": "{}",
		"testdata/broken/deep/go.mod":       "not a go.mod",
		"tools/action.yml":                  "broken: [",
		".github/workflows/ci.yml":          "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: ./tools\n",
		"docs/index.md":                     "text",
		"tools2/x.txt":                      "text",
	})
	applied := with(broken, map[string]string{".antguard.yaml": excludeConfig(
		"testdata/broken/", "2027-01-15", "tools/action.yml", "2027-02-01",
		"docs/", "2027-01-15", "Docs/", "2027-01-15", "gone/go.mod", "2027-01-15", "tools2", "2027-01-15",
	)})
	gaps := with(broken, map[string]string{".antguard.yaml": excludeConfig(
		"testdata/broken/", "2026-12-24", "tools/action.yml", "2027-02-01")})

	for _, tt := range []struct {
		name  string
		files map[string]string
		code  domain.ExitCode
	}{{"applied", applied, domain.ExitOK}, {"expired", gaps, domain.ExitIncomplete}} {
		dir := temprepo.New(t, tt.files, temprepo.Options{})
		for _, lang := range []string{"en", "id"} {
			r := scanIn(t, dir, "scan", "--db-path", db, "--lang", lang)
			if r.code != tt.code {
				t.Errorf("%s: exit %d, want %d; stderr: %s", tt.name, r.code, tt.code, r.stderr)
			}
			golden.AssertString(t, "scan_exclude_"+tt.name+"."+lang+".txt", r.stdout)
		}
	}
}

func TestScanExcludeJSON(t *testing.T) {
	dir := temprepo.New(t, with(npmLock("7.5.2"), map[string]string{
		"bad/package-lock.json": "{ not json", "bad/Gemfile.lock": "GEM\n",
		".antguard.yaml": excludeConfig("bad/", day(90)) +
			"  acknowledge_unsupported:\n    - path: bad/Gemfile.lock\n      reason: Ruby\n      expires: " + day(9) + "\n",
	}), temprepo.Options{})
	r := scanIn(t, dir, "scan", "--output", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d; stderr: %s", r.code, r.stderr)
	}
	rep := decodeScan(t, r)
	want := []scanExclusion{{
		Path: "bad/", Reason: "Broken on purpose", Expires: day(90) + "T00:00:00Z", Status: "applied",
		Files:         []scanExcludedFile{{Path: "bad/Gemfile.lock", Ecosystem: "RubyGems"}, {Path: "bad/package-lock.json", Ecosystem: "npm"}},
		FilesComplete: true, UsedBy: []string{},
	}}
	if diff := cmp.Diff(want, rep.Exclusions); diff != "" {
		t.Errorf("exclusions (-want +got):\n%s", diff)
	}
	if rep.Coverage.Complete || rep.Summary.Excluded != 2 || rep.Summary.Gaps != 0 || rep.Summary.Files != len(rep.Coverage.Files) ||
		rep.Acknowledgements[0].Status != ackExcluded {
		t.Errorf("coverage %+v, summary %+v, acknowledgements %+v", rep.Coverage, rep.Summary, rep.Acknowledgements)
	}

	// Without exclusions nothing about them is written.
	r = scanIn(t, temprepo.New(t, npmLock("7.5.2"), temprepo.Options{}), "scan", "--output", "json")
	if strings.Contains(r.stdout, "exclu") || !decodeScan(t, r).Coverage.Complete {
		t.Errorf("a report without exclusions:\n%s", r.stdout)
	}
}

// TestScanExcludeCannotHideDependencies: excluding the real lockfile never
// gives a clean, complete result.
func TestScanExcludeCannotHideDependencies(t *testing.T) {
	files := npmLock("7.5.1")
	lockOnly := maps.Clone(files)
	delete(lockOnly, "package.json")
	for name, tt := range map[string]struct {
		files   map[string]string
		exclude []string
		args    []string
		code    domain.ExitCode
		reason  domain.ReasonCode
	}{
		"only the lockfile":     {files, []string{"package-lock.json"}, nil, domain.ExitOK, ""},
		"every file":            {files, []string{"package-lock.json", "package.json"}, nil, domain.ExitIncomplete, domain.ReasonScopeEmpty},
		"every file, partial":   {lockOnly, []string{"package-lock.json"}, []string{"--allow-partial"}, domain.ExitIncomplete, domain.ReasonScopeEmpty},
		"another file":          {with(files, map[string]string{"x/package-lock.json": "{"}), []string{"y/"}, nil, domain.ExitIncomplete, domain.ReasonParseError},
		"a file as a directory": {with(files, map[string]string{"x/package-lock.json": "{"}), []string{"x"}, nil, domain.ExitIncomplete, domain.ReasonParseError},
		"other letter case":     {with(files, map[string]string{"x/package-lock.json": "{"}), []string{"X/"}, nil, domain.ExitIncomplete, domain.ReasonParseError},
	} {
		t.Run(name, func(t *testing.T) {
			var entries []string
			for _, p := range tt.exclude {
				entries = append(entries, p, day(30))
			}
			dir := temprepo.New(t, with(tt.files, map[string]string{".antguard.yaml": excludeConfig(entries...)}), temprepo.Options{})
			r := scanIn(t, dir, append([]string{"scan", "--output", "json"}, tt.args...)...)
			rep := decodeScan(t, r)
			if r.code != tt.code || tt.reason != "" && !slices.ContainsFunc(reasonCodes(rep), func(s string) bool { return strings.HasPrefix(s, string(tt.reason)) }) {
				t.Errorf("exit %d, reasons %v; stderr: %s", r.code, reasonCodes(rep), r.stderr)
			}
			if rep.Coverage.Complete {
				t.Error("the coverage is called complete")
			}
			if tt.code == domain.ExitOK && (len(rep.Packages) != 1 || !rep.Packages[0].Unresolved || rep.Exclusions[0].UsedBy[0] != "package.json") {
				t.Errorf("package.json does not stand in for the lockfile: %+v, %+v", rep.Packages, rep.Exclusions)
			}
			text := scanIn(t, dir, append([]string{"scan"}, tt.args...)...).stdout
			if strings.Contains(text, "every file found was parsed") || strings.Contains(text, ": complete\n") {
				t.Errorf("the text calls the scan complete:\n%s", text)
			}
		})
	}
}

func TestScanExcludeConfigErrors(t *testing.T) {
	for name, tt := range map[string]struct{ config, want string }{
		"longer than 90 days": {excludeConfig("a/", day(92)), "more than 90 days from now"},
		"whole project":       {excludeConfig("./", day(30)), "too broad"},
		"everything":          {excludeConfig("**", day(30)), "too broad"},
	} {
		dir := temprepo.New(t, with(npmLock("7.5.2"), map[string]string{".antguard.yaml": tt.config}), temprepo.Options{})
		for _, cmd := range [][]string{{"scan"}, {"why", "semver"}} {
			r := scanIn(t, dir, append(cmd, "--output", "json")...)
			if r.code != domain.ExitUsage || !strings.Contains(r.stderr, tt.want) || r.stdout != "" {
				t.Errorf("%s, %v: exit %d; stderr: %s", name, cmd, r.code, r.stderr)
			}
		}
	}
}

// TestScanExcludeReferences: files of real formats that refer to an
// excluded path neither read it nor pretend that it was scanned.
func TestScanExcludeReferences(t *testing.T) {
	workflow := "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: ./.github/actions/foo\n      - uses: actions/checkout@v4\n"
	const checksum = "checksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\n"
	const crates = "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	for name, tt := range map[string]struct {
		files      map[string]string
		exclude    string
		usedBy     []string
		packages   []string
		unresolved int
		parseError string
	}{
		"local action": {
			files:   map[string]string{".github/workflows/ci.yml": workflow, ".github/actions/foo/action.yml": "runs: {using: composite, steps: [{uses: evil/evil@v1}]}\n"},
			exclude: ".github/actions/foo/", usedBy: []string{".github/workflows/ci.yml"},
			packages: []string{"actions/checkout v4"}, unresolved: 1,
		},
		"requirements include": {
			files:   map[string]string{"requirements.txt": "-r base/requirements.txt\n", "base/requirements.txt": "flask==3.0.0\n"},
			exclude: "base/", usedBy: []string{"requirements.txt"}, parseError: "scope.exclude hides base",
		},
		"cargo workspace member": {
			files: map[string]string{
				"Cargo.toml":           "[workspace]\nmembers = [\"crates/*\"]\n",
				"crates/ok/Cargo.toml": "[package]\nname = \"ok\"\nversion = \"0.1.0\"\n",
				"crates/ex/Cargo.toml": "not toml [",
				"Cargo.lock": "version = 3\n\n[[package]]\nname = \"ex\"\nversion = \"0.1.0\"\ndependencies = [\n \"ryu\",\n]\n\n" +
					"[[package]]\nname = \"ok\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"ryu\"\nversion = \"1.0.0\"\n" + crates + checksum,
			},
			exclude: "crates/ex/", usedBy: []string{"Cargo.lock"}, packages: []string{"ryu 1.0.0"}, unresolved: 1,
		},
		"npm workspace member": {
			files: map[string]string{
				"package.json":            `{"name":"a","workspaces":["packages/*"]}`,
				"packages/b/package.json": "{ not json",
				"package-lock.json": `{"name":"a","lockfileVersion":3,"packages":{"":{"name":"a","workspaces":["packages/*"]},` +
					`"packages/b":{"version":"1.0.0","dependencies":{"ms":"2.1.3"}},"node_modules/b":{"resolved":"packages/b","link":true},` +
					`"node_modules/ms":{"version":"2.1.3","resolved":"https://registry.npmjs.org/ms/-/ms-2.1.3.tgz","integrity":"` + testIntegrity + `"}}}`,
			},
			exclude: "packages/b/", usedBy: []string{"package-lock.json"}, packages: []string{"ms 2.1.3"},
		},
		"pnpm workspace member": {
			files: map[string]string{
				"package.json":            `{"name":"a"}`,
				"packages/b/package.json": "{ not json",
				"pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .: {}\n  packages/b:\n    dependencies:\n      ms:\n        specifier: 2.1.3\n        version: 2.1.3\n" +
					"packages:\n  ms@2.1.3:\n    resolution: {integrity: " + testIntegrity + "}\nsnapshots:\n  ms@2.1.3: {}\n",
			},
			exclude: "packages/b/", usedBy: []string{"pnpm-lock.yaml"}, packages: []string{"ms 2.1.3"},
		},
		"pnpm lockfile": {
			files: map[string]string{
				"package.json":            `{"name":"a"}`,
				"packages/b/package.json": `{"name":"b","dependencies":{"ms":"^2.0.0"}}`,
				"pnpm-lock.yaml":          "broken: [",
			},
			exclude: "pnpm-lock.yaml", usedBy: []string{"package.json", "packages/b/package.json"}, packages: []string{"ms ^2.0.0"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := temprepo.New(t, with(tt.files, map[string]string{".antguard.yaml": excludeConfig(tt.exclude, day(30))}), temprepo.Options{})
			r := scanIn(t, dir, "scan", "--output", "json")
			rep := decodeScan(t, r)
			var packages []string
			for _, p := range rep.Packages {
				packages = append(packages, p.Name+" "+p.Version)
			}
			e := rep.Exclusions[0]
			if !slices.Equal(e.UsedBy, tt.usedBy) || !slices.Equal(packages, tt.packages) || len(rep.Unresolved) != tt.unresolved || e.Status != "applied" {
				t.Errorf("exclusion %+v, packages %v, unresolved %+v", e, packages, rep.Unresolved)
			}
			var details []string
			for _, f := range rep.Coverage.Files {
				if f.Status != string(domain.FileScanned) {
					details = append(details, f.Detail)
				}
			}
			if (len(details) > 0) != (tt.parseError != "") || !strings.Contains(strings.Join(details, ""), tt.parseError) {
				t.Errorf("parse errors %q, want %q", details, tt.parseError)
			}
		})
	}
}

// TestLookupsShowExclusions: "not found" from explain and why must say that
// a part of the project was not read.
func TestLookupsShowExclusions(t *testing.T) {
	setClock(t, textNow)
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	files := map[string]string{"go.mod": "module example.com/m\n\ngo 1.22\n", ".antguard.yaml": excludeConfig("web/", "2027-01-15")}
	for name, content := range npmLock("7.5.1") {
		files["web/"+name] = content
	}
	dir := temprepo.New(t, files, temprepo.Options{})
	for _, args := range [][]string{{"explain", "GHSA-c2qf-rxjj-qqgw", "--db-path", db}, {"why", "semver"}} {
		r := scanIn(t, dir, args...)
		for _, s := range []string{"limited (manifests and lockfiles excluded: 2)", "web/package-lock.json", "does not cover the whole project"} {
			if r.code != domain.ExitOK || !strings.Contains(r.stdout, s) {
				t.Errorf("%s: exit %d, no %q:\n%s%s", args[0], r.code, s, r.stdout, r.stderr)
			}
		}
		var rep struct{ Coverage lookupCoverage }
		if err := json.Unmarshal([]byte(scanIn(t, dir, append(args, "--output", "json")...).stdout), &rep); err != nil {
			t.Fatal(err)
		}
		if rep.Coverage.Complete || exclusionStatuses(rep.Coverage.Exclusions)["web/"] != "applied" {
			t.Errorf("%s: coverage %+v", args[0], rep.Coverage)
		}
	}
}

// TestScanExcludeMalware: an excluded lockfile gives no malware finding,
// the history of a scanned one is read without the excluded files, and the
// search for traces covers them and says so.
func TestScanExcludeMalware(t *testing.T) {
	setClock(t, incidentNow)
	db := incidentDB(t)
	bad := npmLockOf(map[string]string{"@ctrl/tinycolor": "4.1.1"})
	old := map[string]string{
		// A lockfile of version 1 is read together with its package.json.
		"package-lock.json": `{"name":"app","lockfileVersion":1,"dependencies":{"@ctrl/tinycolor":{"version":"4.1.1","integrity":"` + testIntegrity +
			`","resolved":"https://registry.npmjs.org/@ctrl/tinycolor/-/tinycolor-4.1.1.tgz"}}}`,
		"package.json":            "{ not json",
		"fixtures/Dockerfile":     "FROM scratch\n",
		"fixtures/x/package.json": "{",
	}
	files := with(old, map[string]string{
		"fixtures/package-lock.json":                         bad,
		"fixtures/.github/workflows/shai-hulud-workflow.yml": "# synthetic\n",
		".antguard.yaml":                                     excludeConfig("package.json", "2027-01-15", "fixtures/", "2027-01-15"),
	})
	dir := temprepo.New(t, files, temprepo.Options{})
	gitfixture.Init(t, dir).Commit(time.Date(2025, 9, 15, 20, 0, 0, 0, time.UTC), old)

	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitPolicyFail || rep.Compromise == nil || *rep.Summary.Malicious != 1 {
		t.Fatalf("exit %d, summary %+v; stderr: %s", r.code, rep.Summary, r.stderr)
	}
	g := rep.Compromise.Guides[0]
	if len(g.Lockfiles) != 1 || g.Lockfiles[0].Path != "package-lock.json" || g.Lockfiles[0].Status != compromise.HistoryKnown {
		t.Errorf("lockfiles %+v", g.Lockfiles)
	}
	if len(g.Indicators.Matches) != 1 || !strings.HasPrefix(g.Indicators.Matches[0].Path, "fixtures/") || !rep.Compromise.Search.ExcludedSearched {
		t.Errorf("matches %+v, search %+v", g.Indicators.Matches, rep.Compromise.Search)
	}
	for _, e := range g.Environments {
		if len(e.Files) != 0 {
			t.Errorf("an excluded file is evidence for %+v", e)
		}
	}
	if text := scanIn(t, dir, "scan", "--db-path", db).stdout; !strings.Contains(text, "also covered the paths that scope.exclude leaves out") {
		t.Errorf("the text does not say what was searched:\n%s", text)
	}

	// With the only affected lockfile excluded there is no finding.
	files[".antguard.yaml"] = excludeConfig("package-lock.json", "2027-01-15", "package.json", "2027-01-15", "fixtures/", "2027-01-15")
	files["go.mod"] = "module example.com/m\n\ngo 1.22\n"
	rep = decodeScan(t, scanIn(t, temprepo.New(t, files, temprepo.Options{}), "scan", "--db-path", db, "--output", "json"))
	if len(rep.Findings) != 0 || len(rep.Packages) != 0 || rep.Compromise != nil || rep.Coverage.Complete {
		t.Errorf("findings %+v, packages %+v", rep.Findings, rep.Packages)
	}
}

// TestScanExcludeQuotesNames: names below an excluded directory come from
// the project and cannot control the terminal.
func TestScanExcludeQuotesNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("control characters are not allowed in Windows file names")
	}
	const name = "bad/\x1b[2J/go.mod"
	dir := temprepo.New(t, with(npmLock("7.5.2"), map[string]string{name: "x", ".antguard.yaml": excludeConfig("bad/", day(30))}), temprepo.Options{})
	r := scanIn(t, dir, "scan")
	if strings.Contains(r.stdout, "\x1b") || !strings.Contains(r.stdout, `"bad/\x1b[2J/go.mod"`) {
		t.Errorf("exit %d:\n%q", r.code, r.stdout)
	}
}
