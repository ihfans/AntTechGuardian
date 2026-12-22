// SPDX-License-Identifier: AGPL-3.0-or-later

// Package testutil holds small helpers shared by the test suites of the
// AntTechGuardian module. Its subpackages provide golden files (golden),
// the regression fixture corpus (fixture), fuzz corpus seeding (fuzzseed)
// and temporary repositories (temprepo).
//
// Nothing in this tree may be imported by production code.
package testutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// TB is the subset of testing.TB used by the helpers in this tree. Accepting
// an interface instead of *testing.T lets the helpers report their own
// failures in tests.
type TB interface {
	Helper()
	Errorf(format string, args ...any)
	Fatalf(format string, args ...any)
	Logf(format string, args ...any)
}

// FindRepoRoot walks up from dir until it finds the directory holding go.mod.
func FindRepoRoot(dir string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for {
		info, err := os.Stat(filepath.Join(dir, "go.mod"))
		if err == nil && !info.IsDir() {
			return dir, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("testutil: go.mod not found in any parent directory")
		}
		dir = parent
	}
}

// RepoRoot returns the module root for the current test, failing the test
// if it cannot be found.
func RepoRoot(t TB) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("testutil: getwd: %v", err)
		return ""
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatalf("%v", err)
		return ""
	}
	return root
}

// FixturesDir returns the absolute path of the shared regression fixture
// corpus (testdata/fixtures at the module root).
func FixturesDir(t TB) string {
	t.Helper()
	return filepath.Join(RepoRoot(t), "testdata", "fixtures")
}

// MustReadFile reads a file or fails the test.
func MustReadFile(t TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test helper reading caller-chosen paths
	if err != nil {
		t.Fatalf("testutil: %v", fmt.Errorf("read %s: %w", path, err))
	}
	return data
}

// Recorder is a TB that records failures instead of stopping the test. It is
// meant for testing the helpers themselves: after Fatalf the helper under test
// returns early, and the caller inspects Failed and Messages.
type Recorder struct {
	Failed   bool
	Fatal    bool
	Messages []string
}

// Helper implements TB.
func (*Recorder) Helper() {}

// Errorf implements TB.
func (r *Recorder) Errorf(format string, args ...any) {
	r.Failed = true
	r.Messages = append(r.Messages, fmt.Sprintf(format, args...))
}

// Fatalf implements TB. Unlike testing.T it does not stop the goroutine.
func (r *Recorder) Fatalf(format string, args ...any) {
	r.Failed = true
	r.Fatal = true
	r.Messages = append(r.Messages, fmt.Sprintf(format, args...))
}

// Logf implements TB.
func (r *Recorder) Logf(format string, args ...any) {
	r.Messages = append(r.Messages, fmt.Sprintf(format, args...))
}
