// SPDX-License-Identifier: AGPL-3.0-or-later

// Package fuzzseed seeds native Go fuzz corpora from files on disk, so fuzz
// targets start from realistic inputs such as the regression fixture corpus
// instead of an empty corpus.
//
// Typical use in a fuzz target that takes a single []byte argument:
//
//	func FuzzParseLockfile(f *testing.F) {
//		fuzzseed.AddMatching(f, testutil.FixturesDir(f), "package-lock.json")
//		f.Fuzz(func(t *testing.T, data []byte) { _, _ = Parse(data) })
//	}
package fuzzseed

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// MaxSeedSize is the largest file added as a seed. Larger files slow every
// fuzz iteration and are skipped.
const MaxSeedSize = 1 << 20

// F is the subset of *testing.F used by this package.
type F interface {
	Helper()
	Add(args ...any)
	Fatalf(format string, args ...any)
	Logf(format string, args ...any)
}

// Match walks root and returns the sorted paths of regular files whose base
// name matches any of the filepath.Match patterns. A missing root yields no
// paths. It does not follow symlinks.
func Match(root string, patterns ...string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == root && os.IsNotExist(err) {
				return filepath.SkipDir
			}
			return err
		}
		// Skip the fuzz engine's own corpus directories.
		if d.IsDir() && d.Name() == "fuzz" && filepath.Base(filepath.Dir(path)) == "testdata" {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		for _, p := range patterns {
			ok, err := filepath.Match(p, d.Name())
			if err != nil {
				return err
			}
			if ok {
				out = append(out, path)
				return nil
			}
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// AddMatching adds every file under root whose base name matches one of
// patterns (see Match) and returns the number of seeds added.
func AddMatching(f F, root string, patterns ...string) int {
	f.Helper()
	paths, err := Match(root, patterns...)
	if err != nil {
		f.Fatalf("fuzzseed: %v", err)
		return 0
	}
	return AddFiles(f, paths)
}

// AddFiles adds the content of each file as a []byte seed and returns the
// number of seeds added. Files over MaxSeedSize are skipped with a log line;
// any read error fails the fuzz test.
func AddFiles(f F, paths []string) int {
	f.Helper()
	n := 0
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			f.Fatalf("fuzzseed: %v", err)
			return n
		}
		if info.Size() > MaxSeedSize {
			f.Logf("fuzzseed: skipping %s (%d bytes > %d)", p, info.Size(), MaxSeedSize)
			continue
		}
		data, err := os.ReadFile(p) // #nosec G304 -- seed files are chosen by the test
		if err != nil {
			f.Fatalf("fuzzseed: %v", err)
			return n
		}
		f.Add(data)
		n++
	}
	return n
}

// AddBytes adds each value as a []byte seed, for hand-written edge cases.
func AddBytes(f F, seeds ...string) {
	f.Helper()
	for _, s := range seeds {
		f.Add([]byte(s))
	}
}
