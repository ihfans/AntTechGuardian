// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// The trees in these tests are placeholders: files with a name and a version
// and nothing that could run.

func manifest(name, version string) string {
	return fmt.Sprintf(`{"name": %q, "version": %q, "scripts": {}}`, name, version)
}

func metadata(name, version string) string {
	return "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n\nVersion: 0 of the description\n"
}

// advisoryFor is a malicious package record for the versions.
func advisoryFor(eco domain.Ecosystem, name string, versions ...string) Record {
	return Record{Raw: []byte("{}"), Advisory: &domain.Advisory{
		ID: "MAL-0000-0001", Affected: []domain.Affected{{Ecosystem: eco, Name: name, Versions: versions}},
	}}
}

func npmSubject() Subject {
	return Subject{Records: []Record{advisoryFor(domain.EcosystemNPM, "@bad/pkg", "1.2.3", "1.2.4")}}
}

func pypiSubject() Subject {
	return Subject{Records: []Record{advisoryFor(domain.EcosystemPyPI, "Bad.Pkg", "1.2.3", "2.0rc1")}}
}

func search1(t *testing.T, dir string, s Subject) (*Installed, []string) {
	t.Helper()
	guides := make([]Guide, 1)
	res, err := installed(t.Context(), dir, []Subject{s}, guides)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range guides[0].Copies {
		x := strings.TrimSpace(c.Path + " " + c.Version + " " + c.Status + " " + c.OtherName)
		if (c.Advisory != "") != (c.Status == CopyMalicious) {
			t.Errorf("%s: advisory %q", x, c.Advisory)
		}
		got = append(got, x)
	}
	slices.Sort(got)
	return res, got
}

func unreadOf(s *Installed) []string {
	out := []string{}
	for _, u := range s.Unread {
		out = append(out, u.Path+" "+u.Reason)
	}
	slices.Sort(out)
	return out
}

func TestInstalledNPM(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"node_modules/@bad/pkg/package.json":                                     manifest("@bad/pkg", "1.2.3"),
		"node_modules/@bad/other/package.json":                                   manifest("@bad/other", "1.2.3"),
		"node_modules/pkg/package.json":                                          manifest("pkg", "1.2.3"),
		"node_modules/good/package.json":                                         manifest("good", "1.2.3"),
		"node_modules/.bin/pkg":                                                  "",
		"node_modules/not-a-package/x.js":                                        "",
		"node_modules/good/dist/package.json":                                    manifest("@bad/pkg", "1.2.3"), // not installed there
		"node_modules/alias/package.json":                                        manifest("@bad/pkg", "1.2.4"),
		"node_modules/escaped/package.json":                                      `{"NAME": "good", "name": "@bad\/p\u006bg", "version": "1.2.3", "Version": "9.9.9"}`,
		"node_modules/marked/package.json":                                       "\xef\xbb\xbf" + manifest("@bad/pkg", " v1.2.3"),
		"web/node_modules/@bad/pkg/package.json":                                 manifest("@bad/pkg", "1.2.2"),
		"api/node_modules/@bad/pkg/package.json":                                 manifest("harmless", "1.2.3"),
		"lib/node_modules/@bad/pkg/package.json":                                 manifest("harmless", "5.0.0"),
		"a/node_modules/@bad/pkg/package.json":                                   `{"name": "@bad/pkg"}`,
		"b/node_modules/@bad/pkg/index.js":                                       "",
		"c/node_modules/@bad/pkg/package.json":                                   manifest("@bad/pkg", "latest"),
		".git/node_modules/@bad/pkg/package.json":                                manifest("@bad/pkg", "1.2.3"),
		"node_modules/good/node_modules/@bad/pkg/package.json":                   manifest("@bad/pkg", "1.2.4"),
		"p/node_modules/.pnpm/@bad+pkg@1.2.3/node_modules/@bad/pkg/package.json": manifest("@bad/pkg", "1.2.3"),
		"q/node_modules/.bun/@bad+pkg@1.2.3/node_modules/@bad/pkg/package.json":  manifest("@bad/pkg", "1.2.3"),
	}, temprepo.Options{})
	res, got := search1(t, dir, npmSubject())
	want := []string{
		"a/node_modules/@bad/pkg  unknown",
		"api/node_modules/@bad/pkg 1.2.3 unknown harmless",
		"b/node_modules/@bad/pkg  unknown",
		"c/node_modules/@bad/pkg latest unknown",
		"lib/node_modules/@bad/pkg 5.0.0 other_version harmless",
		"node_modules/@bad/pkg 1.2.3 malicious",
		"node_modules/alias 1.2.4 malicious",
		"node_modules/escaped 1.2.3 malicious",
		"node_modules/good/node_modules/@bad/pkg 1.2.4 malicious",
		"node_modules/marked 1.2.3 malicious",
		"p/node_modules/.pnpm/@bad+pkg@1.2.3/node_modules/@bad/pkg 1.2.3 malicious",
		"q/node_modules/.bun/@bad+pkg@1.2.3/node_modules/@bad/pkg 1.2.3 malicious",
		"web/node_modules/@bad/pkg 1.2.2 other_version",
	}
	if !slices.Equal(got, want) {
		t.Errorf("copies:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !res.Complete() || res.NodeModules != 12 || res.Python != 0 {
		t.Errorf("search %+v", res)
	}
	// The scanned directory can be a node_modules directory.
	if _, got := search1(t, filepath.Join(dir, "web", "node_modules"), npmSubject()); !slices.Equal(got, []string{"@bad/pkg 1.2.2 other_version"}) {
		t.Errorf("node_modules as the target: %v", got)
	}
}

func TestInstalledPython(t *testing.T) {
	const venv = ".venv/lib/python3.13/site-packages/"
	dir := temprepo.New(t, map[string]string{
		venv + "bad_pkg-1.2.3.dist-info/METADATA":                     metadata("bad-pkg", "1.2.3"),
		venv + "good-1.2.3.dist-info/METADATA":                        metadata("good", "1.2.3"),
		venv + "bad_pkg/__init__.py":                                  "",
		venv + "vendor/bad_pkg-1.2.3.dist-info/METADATA":              metadata("bad-pkg", "1.2.3"), // not installed there
		"win/Lib/site-packages/Bad.Pkg-1.2.3.0.dist-info/RECORD":      "",
		"usr/lib/python3/dist-packages/bad_pkg-2.0rc1.egg-info":       metadata("bad-pkg", "2.0rc1"),
		"old/site-packages/bad_pkg-1.2.3-py2.7.egg-info/PKG-INFO":     metadata("bad-pkg", "1.2.3"),
		"old/site-packages/Bad_Pkg-1.2.4-py2.7.egg/EGG-INFO/PKG-INFO": metadata("bad-pkg", "1.2.4"),
		"zip/site-packages/bad_pkg-1.2.3-py2.7.egg":                   "not read",
		"layer/python/bad_pkg-1.2.2.dist-info/METADATA":               metadata("bad-pkg", "1.2.2"),
		"lies/site-packages/bad_pkg-1.2.3.dist-info/METADATA":         metadata("bad-pkg", "9.9"),
		"lies2/site-packages/bad_pkg-9.9.dist-info/METADATA":          metadata("bad-pkg", "1.2.3"),
		"__pypackages__/3.13/lib/bad_pkg-1.2.3.dist-info/METADATA":    strings.ReplaceAll(metadata("bad-pkg", "1.2.3"), "\n", "\r\n"),
		"broken/site-packages/bad_pkg-what.dist-info/METADATA":        "",
	}, temprepo.Options{})
	res, got := search1(t, dir, pypiSubject())
	want := []string{
		venv + "bad_pkg-1.2.3.dist-info 1.2.3 malicious",
		"__pypackages__/3.13/lib/bad_pkg-1.2.3.dist-info 1.2.3 malicious",
		"broken/site-packages/bad_pkg-what.dist-info what unknown",
		"layer/python/bad_pkg-1.2.2.dist-info 1.2.2 other_version",
		"lies/site-packages/bad_pkg-1.2.3.dist-info 1.2.3 malicious",
		"lies2/site-packages/bad_pkg-9.9.dist-info 1.2.3 malicious",
		"old/site-packages/Bad_Pkg-1.2.4-py2.7.egg 1.2.4 other_version",
		"old/site-packages/bad_pkg-1.2.3-py2.7.egg-info 1.2.3 malicious",
		"usr/lib/python3/dist-packages/bad_pkg-2.0rc1.egg-info 2.0rc1 malicious",
		"win/Lib/site-packages/Bad.Pkg-1.2.3.0.dist-info 1.2.3.0 malicious",
		"zip/site-packages/bad_pkg-1.2.3-py2.7.egg 1.2.3 malicious",
	}
	if !slices.Equal(got, want) {
		t.Errorf("copies:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !res.Complete() || res.Python != 10 || res.NodeModules != 0 {
		t.Errorf("search %+v", res)
	}
}

// TestInstalledLinks: a link is never followed out of the scan target, and
// one that hides a place is reported.
func TestInstalledLinks(t *testing.T) {
	outside := temprepo.New(t, map[string]string{
		"node_modules/@bad/pkg/package.json": manifest("@bad/pkg", "1.2.3"),
		"pkg/package.json":                   manifest("@bad/pkg", "1.2.3"),
	}, temprepo.Options{})
	const store = "node_modules/.pnpm/@bad+pkg@1.2.3/node_modules/@bad/pkg"
	dir := temprepo.New(t, map[string]string{
		store + "/package.json":            manifest("@bad/pkg", "1.2.3"),
		"node_modules/@bad/x/package.json": manifest("@bad/x", "1.0.0"),
		"packages/own/package.json":        manifest("own", "1.0.0"),
		"packages/bad/package.json":        manifest("@bad/pkg", "1.2.4"),
		"web/package.json":                 "{}",
		"far/package.json":                 "{}",
		"py/x":                             "",
		"loop/node_modules/a/package.json": manifest("a", "1.0.0"),
	}, temprepo.Options{})
	for link, to := range map[string]string{
		"node_modules/@bad/pkg":            "../.pnpm/@bad+pkg@1.2.3/node_modules/@bad/pkg",
		"node_modules/own":                 "../packages/own",
		"node_modules/linked":              "../packages/bad",
		"node_modules/gone":                "../packages/gone",
		"node_modules/absolute":            filepath.Join(dir, "packages", "own"),
		"node_modules/out":                 filepath.Join(outside, "pkg"),
		"node_modules/up":                  "../../../../../../../../../../../etc",
		"web/node_modules":                 "../node_modules",
		"far/node_modules":                 filepath.Join(outside, "node_modules"),
		"far/outside":                      outside,
		"py/.venv":                         filepath.Join(outside, "venv"),
		"loop/node_modules/self":           "..",
		"loop/node_modules/a/node_modules": "../../node_modules",
		"node_modules/through":             "../far/outside/node_modules/@bad",
	} {
		if err := os.Symlink(filepath.FromSlash(to), filepath.Join(dir, filepath.FromSlash(link))); err != nil {
			t.Skipf("symbolic links are not available: %v", err)
		}
	}
	res, got := search1(t, dir, npmSubject())
	if want := []string{"node_modules/linked 1.2.4 malicious", store + " 1.2.3 malicious"}; !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Errorf("copies: %v", got)
	}
	want := []string{
		"far/node_modules symbolic_link", "node_modules/out symbolic_link", "node_modules/through symbolic_link",
		"node_modules/up symbolic_link", "py/.venv symbolic_link",
	}
	if u := unreadOf(res); !slices.Equal(u, want) || res.Complete() || res.UnreadCount != len(want) {
		t.Errorf("not looked at: %v", u)
	}
}

func TestInstalledUnreadable(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"node_modules/broken/package.json":        `{"name": "@bad/pkg", "version": `,
		"node_modules/harmless/package.json":      `not JSON`,
		"node_modules/large/package.json":         manifest("x", strings.Repeat("1", maxPackageFile)),
		"node_modules/odd/package.json/x":         "",
		"node_modules/@bad/pkg/package.json":      `[]`,
		"locked/node_modules/a/package.json":      manifest("a", "1.0.0"),
		strings.Repeat("d/", 70) + "node_modules": "",
	}, temprepo.Options{})
	want := []string{
		strings.Repeat("d/", 64) + "d depth_limit",
		"node_modules/@bad/pkg/package.json invalid", "node_modules/broken/package.json invalid",
		"node_modules/large/package.json unreadable", "node_modules/odd/package.json unreadable",
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		locked := filepath.Join(dir, "locked", "node_modules")
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(locked, 0o700) }) //nolint:gosec // a directory of the test
		want = append(want, "locked/node_modules unreadable")
	}
	slices.Sort(want)
	res, got := search1(t, dir, npmSubject())
	if u := unreadOf(res); !slices.Equal(u, want) || res.Complete() {
		t.Errorf("not looked at: %v, want %v", u, want)
	}
	if !slices.Equal(got, []string{"node_modules/@bad/pkg  unknown"}) {
		t.Errorf("copies: %v", got)
	}
}

func TestInstalledLimits(t *testing.T) {
	files := map[string]string{}
	for i := range 50 {
		files[fmt.Sprintf("node_modules/p%d/package.json", i)] = manifest("p", "1.0.0")
	}
	dir := temprepo.New(t, files, temprepo.Options{})
	entries, limit := maxInstalledEntries, installedTime
	defer func() { maxInstalledEntries, installedTime = entries, limit }()
	maxInstalledEntries = 20
	if res, _ := search1(t, dir, npmSubject()); res.Limit != LimitEntries || res.Complete() {
		t.Errorf("search %+v", res)
	}
	// Not a very short time: a coarse clock, as on Windows, may not see it pass.
	maxInstalledEntries, installedTime = entries, 0
	if res, _ := search1(t, dir, npmSubject()); res.Limit != LimitTime || res.Complete() {
		t.Errorf("search %+v", res)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := installed(ctx, dir, []Subject{npmSubject()}, make([]Guide, 1)); err == nil {
		t.Error("a cancelled search returned a result")
	}
	// A very long list is cut, but not without saying so.
	g := []Guide{{}}
	s := &installedSearch{subjects: []Subject{npmSubject()}, guides: g, wanted: map[wantedKey][]int{keyOf(domain.EcosystemNPM, "@bad/pkg"): {0}}}
	for i := range maxListed + 5 {
		s.found(keyOf(domain.EcosystemNPM, "@bad/pkg"), Copy{Path: fmt.Sprint(i), Version: "1.0.0"})
	}
	s.found(keyOf(domain.EcosystemNPM, "@bad/pkg"), Copy{Version: "1.2.3"})
	if c := g[0].Copies; len(c) != maxListed+1 || c[maxListed].Status != CopyMalicious || g[0].MoreCopies != 5 {
		t.Errorf("%d copies, %d more", len(c), g[0].MoreCopies)
	}
}

// TestInstalledSubjects: what is searched for, and that every guide gets the
// copies of its own package.
func TestInstalledSubjects(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"node_modules/a/package.json":              manifest("a", "1.0.0"),
		"site-packages/a-1.0.0.dist-info/METADATA": metadata("a", "1.0.0"),
		"node_modules/b/package.json":              manifest("b", "2.0.0"),
	}, temprepo.Options{})
	res, err := Build(t.Context(), dir, []Subject{
		{Package: npmPackage(t, "a", "1.0.0")}, // the record could not be read
		{Records: []Record{advisoryFor(domain.EcosystemPyPI, "a", "1.0.0")}},
		{Records: []Record{advisoryFor(domain.EcosystemNPM, "b", "1.0.0")}},
		{Records: []Record{advisoryFor(domain.EcosystemCratesIO, "a", "1.0.0")}},
		{Package: npmPackage(t, "b", "1.0.0")},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"node_modules/a malicious", "site-packages/a-1.0.0.dist-info malicious", "node_modules/b other_version", "", "node_modules/b unknown"} {
		got := ""
		for _, c := range res.Guides[i].Copies {
			got += c.Path + " " + c.Status
		}
		if got != want {
			t.Errorf("guide %d: %q, want %q", i, got, want)
		}
	}
	res, err = Build(t.Context(), dir, []Subject{{Records: []Record{advisoryFor(domain.EcosystemCratesIO, "a", "1.0.0")}}}, nil)
	if err != nil || res.Installed != nil || res.InstalledError != "" {
		t.Errorf("a search for a crate: %+v, %v", res, err)
	}
	if res, err = Build(t.Context(), filepath.Join(dir, "gone"), []Subject{npmSubject()}, nil); err != nil || res.Installed != nil || res.InstalledError == "" {
		t.Errorf("a missing directory: %+v, %v", res, err)
	}
}

func FuzzPythonMetadata(f *testing.F) {
	f.Add("foo-1.0.dist-info", []byte(metadata("foo", "1.0")))
	f.Add("Foo_Bar-1.0-py3.9.egg-info", []byte("name:x\r\nVERSION : 2\r\n\r\nx"))
	f.Add("-.egg", []byte(":"))
	f.Fuzz(func(t *testing.T, entry string, data []byte) {
		if pythonMetadata(entry) != nil {
			if n, v := distribution(entry); len(n)+len(v) > len(entry) {
				t.Errorf("distribution(%q) = %q, %q", entry, n, v)
			}
		}
		n, v, _ := readMetadata(fstest.MapFS{"x": {Data: data}}, "x")
		if strings.ContainsAny(n+v, "\n") {
			t.Errorf("more than a line: %q %q", n, v)
		}
	})
}

// BenchmarkInstalled measures a tree with 20,000 packages in the layout of
// npm.
func BenchmarkInstalled(b *testing.B) {
	dir := b.TempDir()
	body := manifest("p", "1.0.0")
	body = body[:len(body)-1] + `, "description": "` + strings.Repeat("x", 2000) + `"}`
	for i := range 20_000 {
		p := filepath.Join(dir, "node_modules", fmt.Sprintf("p%d", i))
		if i%4 == 0 {
			p = filepath.Join(dir, "node_modules", fmt.Sprintf("p%d", i+1), "node_modules", "p")
		}
		if err := os.MkdirAll(p, 0o700); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "package.json"), []byte(body), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	for b.Loop() {
		if res, err := installed(b.Context(), dir, []Subject{npmSubject()}, make([]Guide, 1)); err != nil || res.Packages != 20_000 {
			b.Fatal(res, err)
		}
	}
}

// TestJudgeRecordedUnderAnotherName: the advisory lists versions of the
// package it is about, not of the one with the same package file.
func TestJudgeRecordedUnderAnotherName(t *testing.T) {
	rec := record(t, "MAL-2026-22022")
	s := Subject{
		Package: npmPackage(t, "friendly-name", "1.2.3"), Records: []Record{rec},
		RecordedAs: []Name{{domain.EcosystemNPM, "create-shopnex-app"}},
	}
	for _, tc := range []struct{ name, version, want string }{
		{"friendly-name", "1.2.3", CopyMalicious},
		{"friendly-name", "1.2.4", CopyUnknown},
		{"create-shopnex-app", "3.56.5", CopyMalicious},
		{"create-shopnex-app", "1.2.3", CopyOther},
	} {
		if got, _ := s.judge(keyOf(domain.EcosystemNPM, tc.name), tc.version); got != tc.want {
			t.Errorf("%s %s: %s, want %s", tc.name, tc.version, got, tc.want)
		}
	}
}
