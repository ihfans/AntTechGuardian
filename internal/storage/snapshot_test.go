// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
)

func TestSnapshotAndReplace(t *testing.T) {
	ctx := context.Background()
	s, path := openTemp(t)
	if err := s.UpsertAdvisories(ctx, []*domain.Advisory{syntheticAdvisory("TEST-0001")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(ctx, func(tx *Tx) error { return tx.SetMetadata(ctx, "k", "v") }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(t.TempDir(), "copy.sqlite")
	if err := Snapshot(ctx, path, dst); err != nil {
		t.Fatal(err)
	}
	if now, _ := os.ReadFile(path); string(now) != string(original) {
		t.Error("snapshot modified the source")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err == nil {
			t.Errorf("snapshot left %s behind", suffix)
		}
	}
	if err := Snapshot(ctx, path, dst); err == nil {
		t.Error("snapshot overwrote an existing file")
	}

	c, err := Open(ctx, dst, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := c.CountAdvisories(ctx); err != nil || n != 1 {
		t.Errorf("copy has %d advisories, %v", n, err)
	}
	if v, ok, err := c.MetadataValue(ctx, "k"); v != "v" || !ok || err != nil {
		t.Errorf("MetadataValue = %q %v %v", v, ok, err)
	}
	if v, ok, err := c.MetadataValue(ctx, "absent"); v != "" || ok || err != nil {
		t.Errorf("absent MetadataValue = %q %v %v", v, ok, err)
	}
	if err := c.UpsertAdvisories(ctx, []*domain.Advisory{syntheticAdvisory("TEST-0002")}); err != nil {
		t.Fatal(err)
	}

	// A file that is still open (with a -wal file) is not moved.
	if err := Replace(dst, path); err == nil {
		t.Error("replaced with a database that still has a -wal file")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+"-wal", []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Replace(dst, path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + "-wal"); !errors.Is(err, os.ErrNotExist) {
		t.Error("stale -wal of the replaced database kept")
	}
	r, err := Open(ctx, path, Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if n, err := r.CountAdvisories(ctx); err != nil || n != 2 {
		t.Errorf("replaced database has %d advisories, %v", n, err)
	}
}

func TestSnapshotErrors(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	err := Snapshot(ctx, filepath.Join(dir, "missing.sqlite"), filepath.Join(dir, "x"))
	if r, _ := exitcode.ReasonOf(err); !errors.Is(err, ErrMissing) || r != domain.ReasonDBMissing {
		t.Errorf("missing source: %v (%v)", err, r)
	}
	if err := Snapshot(ctx, "a?b", filepath.Join(dir, "x")); err == nil {
		t.Error("path with '?' accepted")
	}
	junk := filepath.Join(dir, "junk.sqlite")
	if err := os.WriteFile(junk, []byte("this is not an SQLite database, just text padding it out"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Snapshot(ctx, junk, filepath.Join(dir, "y")); err == nil {
		t.Error("snapshot of a non-database succeeded")
	}
}

func TestSnapshotURI(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path")
	}
	got := snapshotURI("/tmp/a b#c%d", 1500)
	want := "file:///tmp/a b%23c%25d?mode=rw&_pragma=busy_timeout(1500)"
	if got != want {
		t.Errorf("snapshotURI = %q, want %q", got, want)
	}
}

// TestSnapshotSpecialCharacters copies a database whose path contains
// characters that have a meaning in SQLite URIs.
func TestSnapshotSpecialCharacters(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "a b#c%d&e=f")
	path := filepath.Join(dir, FileName)
	s, err := Open(ctx, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertAdvisories(ctx, []*domain.Advisory{syntheticAdvisory("TEST-0001")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "copy.sqlite")
	if err := Snapshot(ctx, path, dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dst); err != nil {
		t.Fatal(err)
	}
}
