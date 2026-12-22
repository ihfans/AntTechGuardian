// SPDX-License-Identifier: AGPL-3.0-or-later

package fixture

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// ExpectedFile is the name of the expectation file in every case directory.
const ExpectedFile = "expected.json"

// SchemaDir is the directory under the corpus root that holds the JSON
// Schema. It is not an ecosystem.
const SchemaDir = "schema"

var caseNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// Case is one fixture case: a directory of scan inputs plus its expectations.
type Case struct {
	// Ecosystem is the name of the ecosystem directory.
	Ecosystem string
	// Name is the name of the case directory.
	Name string
	// Dir is the absolute path of the case directory.
	Dir string
	// Expected is the validated content of expected.json.
	Expected *Expected
}

// ID returns "<ecosystem>/<case>", suitable as a subtest name.
func (c *Case) ID() string { return c.Ecosystem + "/" + c.Name }

// Path returns the absolute path of a slash-separated path inside the case.
func (c *Case) Path(rel string) string { return filepath.Join(c.Dir, filepath.FromSlash(rel)) }

// LoadCase reads and validates the case in dir. Besides validating
// expected.json it checks that the ecosystem matches the parent directory
// name and that every declared input exists as a regular file inside dir.
func LoadCase(dir string) (*Case, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	c := &Case{
		Ecosystem: filepath.Base(filepath.Dir(dir)),
		Name:      filepath.Base(dir),
		Dir:       dir,
	}
	if !caseNameRe.MatchString(c.Name) {
		return nil, fmt.Errorf("fixture %s: case directory name must match %s", c.ID(), caseNameRe)
	}
	data, err := readLimited(filepath.Join(dir, ExpectedFile), MaxExpectedSize)
	if err != nil {
		return nil, fmt.Errorf("fixture %s: %w", c.ID(), err)
	}
	exp, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("fixture %s: %w", c.ID(), err)
	}
	if exp.Ecosystem != c.Ecosystem {
		return nil, fmt.Errorf("fixture %s: ecosystem %q does not match directory %q", c.ID(), exp.Ecosystem, c.Ecosystem)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("fixture %s: %w", c.ID(), err)
	}
	defer root.Close()
	for _, in := range exp.Inputs {
		if in == ExpectedFile {
			return nil, fmt.Errorf("fixture %s: %s cannot be an input", c.ID(), ExpectedFile)
		}
		// os.Root refuses paths that escape the case directory, including
		// through symlinked parent directories.
		info, err := root.Lstat(filepath.FromSlash(in))
		if err != nil {
			return nil, fmt.Errorf("fixture %s: input %q: %w", c.ID(), in, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("fixture %s: input %q is not a regular file", c.ID(), in)
		}
	}
	c.Expected = exp
	return c, nil
}

// Discover loads every case under root (testdata/fixtures), sorted by ID.
// Layout errors, such as files where an ecosystem or case directory is
// expected or a case without expected.json, are reported rather than skipped,
// so a broken case can never silently drop out of the corpus. Top-level
// regular files (README.md) and the schema directory are ignored.
func Discover(root string) ([]*Case, error) {
	ecos, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var (
		cases []*Case
		errs  []error
	)
	for _, eco := range ecos {
		if eco.Name() == SchemaDir || eco.Type().IsRegular() {
			continue
		}
		if !eco.IsDir() {
			errs = append(errs, fmt.Errorf("fixture: %s is not a directory", eco.Name()))
			continue
		}
		if !ecosystemRe.MatchString(eco.Name()) {
			errs = append(errs, fmt.Errorf("fixture: ecosystem directory %q must match %s", eco.Name(), ecosystemRe))
			continue
		}
		entries, err := os.ReadDir(filepath.Join(root, eco.Name()))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, ent := range entries {
			if !ent.IsDir() {
				errs = append(errs, fmt.Errorf("fixture: %s/%s is not a case directory", eco.Name(), ent.Name()))
				continue
			}
			c, err := LoadCase(filepath.Join(root, eco.Name(), ent.Name()))
			if err != nil {
				errs = append(errs, err)
				continue
			}
			cases = append(cases, c)
		}
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].ID() < cases[j].ID() })
	return cases, errors.Join(errs...)
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- fixture paths come from the test corpus
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s is %d bytes, limit is %d", filepath.Base(path), info.Size(), limit)
	}
	buf := make([]byte, info.Size())
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
