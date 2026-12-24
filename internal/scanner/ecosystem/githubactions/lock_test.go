// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"strings"
	"testing"
	"testing/fstest"
)

const lockHead = "version: 'v0.0.3'\n"

func lockEntry(pin string) string {
	return "  '" + pin + "': {ref: 'v1', commit: 'sha1-" + sha + "', owner_id: 1, repo_id: 2}\n"
}

func TestReadLock(t *testing.T) {
	const wf = ".github/workflows/ci.yml"
	data := "# generated\n" + lockHead + "workflows:\n  '" + wf + "':\n    - 'Acme/Tool@v1'\n    - 'acme/other@main'\n  '.github/workflows/none.yml': []\n" +
		"dependencies:\n" + lockEntry("Acme/Tool@v1") + lockEntry("acme/other@main") + lockEntry("acme/unused@v1")
	l, err := ReadLock(t.Context(), fstest.MapFS{"x/actions.lock": {Data: []byte(data)}}, "x/actions.lock")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		workflow, name, ref string
		want                bool
	}{
		{wf, "acme/tool", "v1", true}, {wf, "ACME/tool", "v1", true}, {wf, "acme/other", "main", true},
		{wf, "acme/tool", "V1", false}, {wf, "acme/tool", "v2", false}, {wf, "acme/unused", "v1", false},
		{".github/workflows/none.yml", "acme/tool", "v1", false}, {".github/workflows/x.yml", "acme/tool", "v1", false},
	} {
		if got := l.Covers(tc.workflow, tc.name, tc.ref); got != tc.want {
			t.Errorf("Covers(%q, %q, %q) = %v", tc.workflow, tc.name, tc.ref, got)
		}
	}
	if !l.Lists(wf) || !l.Lists(".github/workflows/none.yml") || l.Lists("x") {
		t.Error("Lists is wrong")
	}
	var none *Lock
	if none.Covers(wf, "acme/tool", "v1") || none.Lists(wf) {
		t.Error("a missing lockfile covers something")
	}
}

// TestReadLockFailClosed: a lockfile that is not exactly as expected does
// not vouch for anything.
func TestReadLockFailClosed(t *testing.T) {
	list := "workflows: {w.yml: ['a/b@v1']}\n"
	for data, want := range map[string]string{
		"":                                       "must be a mapping",
		"- a":                                    "must be a mapping",
		"workflows: {}":                          "version",
		"version: 'v0.0.4'":                      "not supported",
		lockHead + "extra: 1":                    "unknown key",
		lockHead + "version: x":                  "duplicate key",
		lockHead + list:                          "not in dependencies",
		lockHead + "workflows: x":                "must be a mapping",
		lockHead + "workflows: {w.yml: a/b@v1}":  "must be a list",
		lockHead + "workflows: {w.yml: ['a/b']}": "owner/repo",
		lockHead + "workflows: {w.yml: ['./x']}": "owner/repo@ref",
		lockHead + "dependencies: {'a/b@v1': {ref: v1}}":                            "no valid commit",
		lockHead + "dependencies: {'a/b@v1': {commit: 'sha1-abc'}}":                 "no valid commit",
		lockHead + "dependencies: {'a/b@v1': {commit: '" + sha + "'}}":              "no valid commit",
		lockHead + "dependencies: {'a/b@v1': x}":                                    "must be a mapping",
		lockHead + "dependencies: {'a/b@v1': {new: 1, commit: 'sha1-" + sha + "'}}": "unknown key",
		lockHead + "dependencies: {'a/b/c@v1': {commit: 'sha1-" + sha + "'}}":       "owner/repo@ref",
	} {
		if l, err := parseLock([]byte(data)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %+v, %v; want %q", data, l, err, want)
		}
	}
	if _, err := ReadLock(t.Context(), fstest.MapFS{"l": {Data: make([]byte, maxFileSize+1)}}, "l"); err == nil {
		t.Error("a lockfile over the limit is read")
	}
}

func FuzzLock(f *testing.F) {
	f.Add([]byte(lockHead + "workflows: {w.yml: ['a/b@v1']}\ndependencies:\n" + lockEntry("a/b@v1")))
	f.Add([]byte(lockHead))
	f.Fuzz(func(t *testing.T, data []byte) {
		l, err := parseLock(data)
		if err != nil {
			return
		}
		for w, pins := range l.workflows {
			for pin := range pins {
				name, ref, _ := strings.Cut(pin, "@")
				if !l.Covers(w, name, ref) || !strings.Contains(string(data), "sha") {
					t.Fatalf("%q in %q is not covered", pin, w)
				}
			}
		}
	})
}
