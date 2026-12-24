// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func excludeEntry(path string) string {
	return "    - path: " + path + "\n      reason: fixture\n      expires: 2027-03-15\n"
}

func TestScopeExclude(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, DefaultFile, `
scope:
  exclude:
    - path: " testdata/broken/ "
      reason: " Broken on purpose "
      expires: 2027-03-15
    - path: tools/action.yml
      reason: Another tool
      expires: 2027-01-10T12:30:00+07:00
    - path: testdata/broken-too/package.json
      reason: A sibling with a common prefix is not inside
      expires: 2027-03-15
`)
	cfg, err := Load(Source{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Scope.Exclude
	if len(got) != 3 || got[0].Path != "testdata/broken/" || got[0].Reason != "Broken on purpose" ||
		!got[0].Expires.Equal(time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)) ||
		got[1].Path != "tools/action.yml" || !got[1].Expires.Equal(time.Date(2027, 1, 10, 5, 30, 0, 0, time.UTC)) {
		t.Errorf("exclusions = %+v", got)
	}
}

func TestScopeExcludeInvalid(t *testing.T) {
	type test struct{ name, entries, want string }
	tests := []test{
		{"pattern", excludeEntry(`"testdata/*.json"`), "is a pattern"},
		{"pattern for a directory", excludeEntry(`"**/testdata/"`), "is a pattern"},
		{"class", excludeEntry(`"[a-z]/"`), "is a pattern"},
		{"parent", excludeEntry("../other/"), "not a clean path"},
		{"parent itself", excludeEntry(`".."`), "not a clean path"},
		{"absolute", excludeEntry("/etc/"), "must be relative"},
		{"drive", excludeEntry(`"C:/work/"`), "must be relative"},
		{"backslash", excludeEntry(`'testdata\broken'`), "forward slashes"},
		{"backslash root", excludeEntry(`'.\'`), "forward slashes"},
		{"unclean", excludeEntry("./testdata/"), "not a clean path"},
		{"two slashes", excludeEntry("testdata//"), "not a clean path"},
		{"control character", excludeEntry(`"a\u001bb"`), "control characters"},
		{"hidden character", excludeEntry(`"a\u200bb"`), "control characters"},
		{"empty", excludeEntry(`""`), "is required"},
		{"duplicate", excludeEntry("a/b") + excludeEntry("a/b"), "already excluded by entry 0"},
		{"duplicate of another type", excludeEntry("a/b") + excludeEntry("a/b/"), "already excluded by entry 0"},
		{"inside", excludeEntry("a/b/c/go.mod") + excludeEntry("a/"), `scope.exclude[0]: path "a/b/c/go.mod" is inside "a/" of entry 1`},
		{"no reason", "    - path: a\n      expires: 2027-03-15\n", "reason is required"},
		{"no expiry", "    - path: a\n      reason: b\n", "expires is required"},
		{"bad expiry", "    - path: a\n      reason: b\n      expires: never\n", "is not a date"},
	}
	for _, p := range []string{".", "./", "/", "//", "*", "**", "**/", "**/*", "*/*", "*.*", "./**", "/**", "a/..", "a/../"} {
		tests = append(tests, test{"too broad " + p, excludeEntry(`"` + p + `"`), "too broad"})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, DefaultFile, "scope:\n  exclude:\n"+tt.entries)
			if _, err := Load(Source{Dir: dir}); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestScopeExcludeOnlyFromFile: an exclusion is written down where it is
// reviewed.
func TestScopeExcludeOnlyFromFile(t *testing.T) {
	for _, env := range []string{"ANTGUARD_SCOPE_EXCLUDE=a/", "ANTGUARD_SCOPE__EXCLUDE=a/", "ANTGUARD_EXCLUDE=a/"} {
		cfg, err := Load(Source{Dir: t.TempDir(), Environ: []string{env}})
		if err == nil && len(cfg.Scope.Exclude) != 0 {
			t.Errorf("%s set %+v", env, cfg.Scope.Exclude)
		}
	}
}

// FuzzExcludePath: an accepted path stays inside the project, is not the
// project itself and has one spelling.
func FuzzExcludePath(f *testing.F) {
	for _, s := range []string{".", "a", "a/", "a/b", "..", "/", "**", "a/../..", `a\b`, "C:", "...", "a//"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if checkExcludePath(p) != nil {
			return
		}
		name := strings.TrimSuffix(p, "/")
		if name == "." || !fs.ValidPath(name) || !filepath.IsLocal(name) || strings.ContainsAny(name, `*?[\`) {
			t.Errorf("accepted %q", p)
		}
	})
}
