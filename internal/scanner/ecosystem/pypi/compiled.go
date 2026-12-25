// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// isInput reports whether p has the extension that pip-tools and uv use for
// the files that they compile a requirements file from.
func isInput(p string) bool { return strings.EqualFold(path.Ext(p), ".in") }

// compiledFile is what a requirements file near an input says.
type compiledFile struct {
	// from is set when the file was compiled from the input.
	from bool
	// versions holds the pinned versions by normalized name, names also the
	// names without one, and sources what has no name.
	versions map[string]map[string]bool
	names    map[string]bool
	sources  map[string]bool
}

// leaveCompiled removes the entries of the input p, and of the inputs it
// includes, that the requirements files near it account for. Their versions
// are what gets installed, so the input would only repeat them without a
// version. An exact pin is only left out when a file compiled from the input
// names the package or when the same version is listed: a file for something
// else does not say what this input installs. failed is the error of reading
// the input, which does not matter when there is a compiled file.
func (rp *reqParser) leaveCompiled(p string, failed error) error {
	if err := rp.ctx.Err(); err != nil {
		return err
	}
	open := func(e *reqEntry) bool { return !e.constraint && isInput(e.req.Location.Path) }
	if failed == nil && !slices.ContainsFunc(rp.entries, open) {
		return nil
	}
	files, err := rp.nearby(p)
	if err != nil {
		return err
	}
	for _, near := range files {
		f, err := rp.compiled(near)
		if err != nil {
			return err
		}
		switch {
		case f == nil:
			continue
		case failed != nil && near.from:
			rp.entries, rp.regs = nil, nil
			return nil
		}
		rp.entries = slices.DeleteFunc(rp.entries, func(e *reqEntry) bool { return open(e) && f.has(e) })
		if failed == nil && !slices.ContainsFunc(rp.entries, open) {
			return nil // reading the other files would change nothing
		}
	}
	return failed
}

// has reports whether the file accounts for the entry e.
func (f *compiledFile) has(e *reqEntry) bool {
	name := normalizeName(e.req.Name)
	switch {
	case name == "":
		return f.from && f.sources[plainSource(e.req.Source)]
	case f.from && f.names[name], f.versions[name][normalizeVersion(e.version)]:
		return true
	}
	return e.version == "" && e.req.Kind == domain.RequirementRegistry && f.names[name]
}

// plainSource returns a path without the ways in which compilers write it.
func plainSource(s string) string {
	if strings.Contains(s, "://") {
		return s
	}
	return path.Clean(strings.TrimPrefix(s, "file:"))
}

// nearFile is a requirements file that an input may be the source of.
type nearFile struct {
	path string
	from bool // see [compiledFile]
}

// maxNearby is how many files next to an input are read to find those that
// were compiled from it. Every input reads them, so without a limit the work
// grows with the square of the number of files. In a larger directory only
// the files that are called like the input count; the entries that another
// file accounts for are then reported without a version.
const maxNearby = 200

// nearby returns the requirements files in the directory of the input p,
// those compiled from it first. An input below a "requirements" directory
// can also have its result one level up, as in requirements/in/prod.in.
func (rp *reqParser) nearby(p string) ([]nearFile, error) {
	dir, base := path.Split(p)
	dir = path.Clean(dir)
	dirs := []string{dir}
	if slices.ContainsFunc(strings.Split(dir, "/"), func(e string) bool { return strings.EqualFold(e, "requirements") }) {
		dirs = append(dirs, path.Dir(dir))
	}
	stem := strings.TrimSuffix(base, path.Ext(base))
	var from, other []nearFile
	for _, d := range dirs {
		entries, err := fs.ReadDir(rp.fsys, d)
		if err != nil {
			return nil, err
		}
		entries = slices.DeleteFunc(entries, func(e fs.DirEntry) bool {
			ext := strings.ToLower(path.Ext(e.Name()))
			return e.IsDir() || ext != ".txt" && ext != ".lock" && ext != ".toml"
		})
		if len(entries) > maxNearby {
			entries = slices.DeleteFunc(entries, func(e fs.DirEntry) bool {
				return strings.TrimSuffix(e.Name(), path.Ext(e.Name())) != stem
			})
		}
		for _, entry := range entries {
			name, q := entry.Name(), path.Join(d, entry.Name())
			kind, lock := requirementsKindOf(q), domain.IsPylock(name)
			if kind == maybeConstraints || kind == notRequirements && !lock {
				continue
			}
			data, err := readFile(rp.fsys, q)
			if err != nil {
				continue // the scan reports it on its own
			}
			if strings.TrimSuffix(name, path.Ext(name)) == stem || mentions(string(data), base) {
				from = append(from, nearFile{q, true})
			} else {
				other = append(other, nearFile{q, false})
			}
		}
	}
	return append(from, other...), nil
}

// compiled reads one of these files. It returns nil for one that cannot be
// read, which the scan reports on its own, or that is something else.
func (rp *reqParser) compiled(near nearFile) (*compiledFile, error) {
	res, err := (Adapter{}).Parse(rp.ctx, rp.fsys, near.path)
	if err != nil {
		return nil, rp.ctx.Err()
	}
	f := &compiledFile{from: near.from, versions: map[string]map[string]bool{}, names: map[string]bool{}, sources: map[string]bool{}}
	for _, k := range res.Graph.Keys() {
		if pkg, ok := res.Graph.Package(k); ok {
			n := normalizeName(pkg.Name)
			if f.versions[n] == nil {
				f.versions[n] = map[string]bool{}
			}
			f.names[n], f.versions[n][pkg.Version] = true, true
		}
	}
	for _, r := range res.Requirements {
		if r.Name != "" {
			f.names[normalizeName(r.Name)] = true
		} else {
			f.sources[plainSource(r.Source)] = true
		}
	}
	return f, nil
}

// mentions reports whether a comment of a compiled file names the input
// base. The compilers write their command line and "# via -r NAME".
func mentions(data, base string) bool {
	for line := range strings.Lines(data) {
		_, comment, ok := strings.Cut(line, "#")
		for ok {
			i := strings.Index(comment, base)
			if i < 0 {
				break
			}
			if (i == 0 || strings.ContainsRune(" \t/\\'\"=", rune(comment[i-1]))) &&
				(i+len(base) == len(comment) || strings.ContainsRune(" \t\r\n,'\")", rune(comment[i+len(base)]))) {
				return true
			}
			comment = comment[i+len(base):]
		}
	}
	return false
}
