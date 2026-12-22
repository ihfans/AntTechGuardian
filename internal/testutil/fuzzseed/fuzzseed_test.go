// SPDX-License-Identifier: AGPL-3.0-or-later

package fuzzseed

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// fakeF records seeds instead of feeding a fuzz engine.
type fakeF struct {
	testutil.Recorder
	seeds [][]byte
}

func (f *fakeF) Add(args ...any) {
	if len(args) != 1 {
		panic(fmt.Sprintf("Add called with %d args", len(args)))
	}
	f.seeds = append(f.seeds, args[0].([]byte))
}

func TestMatch(t *testing.T) {
	root := temprepo.New(t, map[string]string{
		"a/expected.json":                   "1",
		"b/c/expected.json":                 "2",
		"b/c/other.json":                    "3",
		"b/package-lock.json":               "4",
		"testdata/fuzz/FuzzX/expected.json": "skip",
	}, temprepo.Options{})
	got, err := Match(root, "expected.json", "*-lock.json")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(root, "a", "expected.json"),
		filepath.Join(root, "b", "c", "expected.json"),
		filepath.Join(root, "b", "package-lock.json"),
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("Match = %v, want %v", got, want)
	}
}

func TestMatchMissingRootAndBadPattern(t *testing.T) {
	got, err := Match(filepath.Join(t.TempDir(), "missing"), "*")
	if err != nil || len(got) != 0 {
		t.Errorf("missing root: %v, %v", got, err)
	}
	root := temprepo.New(t, map[string]string{"x": "1"}, temprepo.Options{})
	if _, err := Match(root, "["); err == nil {
		t.Error("bad pattern accepted")
	}
}

func TestAddMatching(t *testing.T) {
	root := temprepo.New(t, map[string]string{
		"a/seed.txt": "alpha",
		"b/seed.txt": "beta",
	}, temprepo.Options{})
	big := filepath.Join(root, "c", "seed.txt")
	if err := os.MkdirAll(filepath.Dir(big), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, bytes.Repeat([]byte("x"), MaxSeedSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeF{}
	if n := AddMatching(f, root, "seed.txt"); n != 2 {
		t.Errorf("added %d seeds, want 2 (oversized file skipped)", n)
	}
	if f.Failed || len(f.seeds) != 2 || string(f.seeds[0]) != "alpha" || string(f.seeds[1]) != "beta" {
		t.Errorf("seeds = %q, failed = %v", f.seeds, f.Failed)
	}
}

func TestAddFilesMissingFileFails(t *testing.T) {
	f := &fakeF{}
	AddFiles(f, []string{filepath.Join(t.TempDir(), "nope")})
	if !f.Fatal {
		t.Error("missing seed file did not fail")
	}
}

func TestAddBytes(t *testing.T) {
	f := &fakeF{}
	AddBytes(f, "", "x")
	if len(f.seeds) != 2 || string(f.seeds[1]) != "x" {
		t.Errorf("seeds = %q", f.seeds)
	}
}
