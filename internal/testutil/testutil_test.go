// SPDX-License-Identifier: AGPL-3.0-or-later

package testutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRepoRootAndFixturesDir(t *testing.T) {
	root := RepoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("RepoRoot %s has no go.mod: %v", root, err)
	}
	if info, err := os.Stat(FixturesDir(t)); err != nil || !info.IsDir() {
		t.Fatalf("FixturesDir: %v", err)
	}
}

func TestFindRepoRootFromNestedDir(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := FindRepoRoot(nested)
	if err != nil || got != root {
		t.Errorf("FindRepoRoot = %q, %v; want %q", got, err, root)
	}
}

func TestFindRepoRootMissing(t *testing.T) {
	// The volume root normally has no go.mod; skip if this machine has one.
	vol := filepath.VolumeName(os.TempDir()) + string(filepath.Separator)
	if _, err := os.Stat(filepath.Join(vol, "go.mod")); err == nil {
		t.Skip("filesystem root contains go.mod")
	}
	if _, err := FindRepoRoot(vol); err == nil {
		t.Error("FindRepoRoot found a root where none exists")
	}
}

func TestMustReadFileAndRecorder(t *testing.T) {
	rec := &Recorder{}
	MustReadFile(rec, filepath.Join(t.TempDir(), "missing"))
	if !rec.Fatal || len(rec.Messages) != 1 {
		t.Errorf("recorder = %+v", rec)
	}
	rec.Logf("note %d", 1)
	rec.Errorf("e")
	if rec.Messages[1] != "note 1" {
		t.Errorf("messages = %q", rec.Messages)
	}
}
