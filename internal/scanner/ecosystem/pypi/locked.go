// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
)

// pyprojectLocks are the lockfiles that record what a pyproject.toml
// declares.
var pyprojectLocks = []string{poetryLock, uvLock, pdmLock}

// lockRecord is what the lockfiles that cover a pyproject.toml say about it.
type lockRecord struct {
	// found is set when there is such a lockfile.
	found bool
	// names holds the normalized names of the locked packages.
	names map[string]bool
	// conditional holds the names that uv recorded as declared with an
	// environment marker. One that is not in names is never installed.
	conditional map[string]bool
	// project is set when a lockfile was resolved with the dependencies of
	// this project, also those that the pyproject.toml calls dynamic.
	project bool
	// defaults is set when only the "dependencies" of the project are known
	// to be resolved: PDM can lock a part of the dependency groups.
	defaults bool
}

// lockedPackage holds the fields of a [[package]] entry that tell which
// directory it is installed from, and what uv says about that project.
type lockedPackage struct {
	Source struct {
		uvSource
		Type string `toml:"type"` // Poetry
	} `toml:"source"`
	Path     string `toml:"path"` // PDM
	Metadata struct {
		RequiresDist []uvDep            `toml:"requires-dist"`
		RequiresDev  map[string][]uvDep `toml:"requires-dev"`
	} `toml:"metadata"`
}

func (p *lockedPackage) dir() string {
	switch {
	case p.Source.Type == "directory":
		return p.Source.URL
	case p.Source.local():
		return p.Source.localPath()
	}
	return p.Path
}

// readLocks reads the lockfiles that cover the pyproject.toml in dir: those
// next to it, and those in a directory above that list dir as a workspace
// member or path dependency. One that cannot be read records nothing here
// and is reported by the scan on its own.
func readLocks(ctx context.Context, fsys fs.FS, dir string) (*lockRecord, error) {
	rec := &lockRecord{names: map[string]bool{}, conditional: map[string]bool{}}
	for at := dir; ; at = path.Dir(at) {
		for _, name := range pyprojectLocks {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			p := path.Join(at, name)
			data, err := readFile(fsys, p)
			if err != nil {
				rec.found = rec.found || at == dir && exists(fsys, p)
				continue
			}
			rec.read(data, at, dir)
		}
		if at == dir {
			rec.readPylock(fsys, path.Join(dir, pylock))
		}
		if at == "." {
			return rec, nil
		}
	}
}

// readPylock adds the pylock.toml of the project. Only the file without a
// name in its name counts: the others are for a part of the project or for
// another purpose. One above the project is not looked at either, which can
// only report more.
func (rec *lockRecord) readPylock(fsys fs.FS, p string) {
	data, err := readFile(fsys, p)
	if err != nil {
		rec.found = rec.found || exists(fsys, p)
		return
	}
	rec.found = true
	f, err := decodePylock(data)
	if err != nil {
		return
	}
	for i := range f.Packages {
		pk := &f.Packages[i]
		rec.names[normalizeName(pk.Name)] = true
		if pk.Directory != nil && path.Clean(pk.Directory.Path) == "." {
			// Installers add nothing to the file, so it holds the
			// dependencies of the project. Extras may be left out.
			rec.defaults = true
		}
	}
}

// read adds the lockfile data in the directory at. Only the entries that
// mention dir are decoded, because every member of a workspace reads the
// same lockfile, which can be large.
func (rec *lockRecord) read(data []byte, at, dir string) {
	const header = "[[package]]"
	blocks := bytes.Split(append([]byte("\n"), data...), []byte("\n"+header))
	own, mention := at == dir, [][]byte{[]byte(`"."`), []byte(`'.'`)}
	if !own {
		mention = [][]byte{[]byte(strings.TrimPrefix(dir, at+"/"))}
	}
	covers := own
	for _, block := range blocks[1:] {
		if !slices.ContainsFunc(mention, func(m []byte) bool { return bytes.Contains(block, m) }) {
			continue
		}
		var f struct {
			Package []lockedPackage `toml:"package"`
		}
		if _, err := toml.Decode(header+string(block), &f); err != nil || len(f.Package) == 0 {
			continue
		}
		p := &f.Package[0]
		if local := p.dir(); local == "" || path.Join(at, local) != dir {
			continue
		}
		covers, rec.project = true, true
		lists := [][]uvDep{p.Metadata.RequiresDist}
		for _, g := range sortedKeys(p.Metadata.RequiresDev) {
			lists = append(lists, p.Metadata.RequiresDev[g])
		}
		for _, d := range slices.Concat(lists...) {
			if d.Marker != "" {
				rec.conditional[normalizeName(d.Name)] = true
			}
		}
	}
	if !covers {
		return
	}
	rec.found = true
	names := lockedNames(data, blocks[1:])
	for _, n := range names {
		rec.names[normalizeName(n)] = true
	}
	if own && len(names) > 0 {
		// PDM has no entry for the project, but says which of its
		// dependency groups were resolved.
		var f pdmFile
		if _, err := toml.Decode(string(blocks[0]), &f); err == nil && slices.Contains(f.Metadata.Groups, "default") {
			rec.defaults = true
		}
	}
}

var lockedNameRe = regexp.MustCompile(`^name\s*=\s*(?:"([^"\\]*)"|'([^']*)')\s*(?:#.*)?$`)

// lockedNames returns the names of the packages of a lockfile, given as the
// texts after each package header. Without multi-line strings, which the
// tools do not write, a line is enough to recognize one. A name written in
// another way is not found, so that its declaration is reported.
func lockedNames(data []byte, blocks [][]byte) []string {
	var out []string
	if bytes.Contains(data, []byte(`"""`)) || bytes.Contains(data, []byte(`'''`)) {
		var f struct {
			Package []struct {
				Name string `toml:"name"`
			} `toml:"package"`
		}
		if _, err := toml.Decode(string(data), &f); err != nil {
			return nil
		}
		for _, p := range f.Package {
			out = append(out, p.Name)
		}
		return out
	}
	for _, block := range blocks {
		for line := range bytes.Lines(block) {
			line = bytes.TrimSpace(line)
			if bytes.HasPrefix(line, []byte("[")) {
				break // a table inside the package
			}
			if m := lockedNameRe.FindSubmatch(line); m != nil {
				out = append(out, string(m[1])+string(m[2]))
				break
			}
		}
	}
	return out
}

// pythonClause is one bound on the Python version. Without full, it applies
// to python_version, which has no patch number.
type pythonClause struct {
	op   string
	v    pep440.Version
	full bool
}

// allows reports whether some patch release of a minor version such as
// "3.11" satisfies the clause.
func (c pythonClause) allows(minor string) bool {
	versions := []string{minor}
	if c.full {
		// All operators used with full are monotonic, so the ends decide.
		versions = []string{minor + ".0", minor + ".999"}
	}
	for _, s := range versions {
		n := pep440.MustParse(s).Compare(c.v)
		switch c.op {
		case "<":
			if n < 0 {
				return true
			}
		case "<=":
			if n <= 0 {
				return true
			}
		case ">":
			if n > 0 {
				return true
			}
		case ">=":
			if n >= 0 {
				return true
			}
		case "==":
			if n == 0 {
				return true
			}
		}
	}
	return false
}

var (
	pythonSpecRe = regexp.MustCompile(`^(<=|<|>=|>|~=|==|\^|~)?\s*([0-9]{1,4}(?:\.[0-9]{1,4})*)(?:\.\*)?$`)
	markerRe     = regexp.MustCompile(`^([a-z_.]+)\s*(<=|<|>=|>|===|==|!=|~=|\bnot\s+in\b|\bin\b)\s*(?:"([^"]*)"|'([^']*)')$`)
	markerAndRe  = regexp.MustCompile(`\s+and\s+`)
	releaseRe    = regexp.MustCompile(`^[0-9]{1,4}(?:\.[0-9]{1,4})*$`)
)

// specClauses reads bounds from a requires-python value or from Poetry's
// "python" constraint. What it does not understand is left out, which
// allows more versions.
func specClauses(spec string) []pythonClause {
	if strings.Contains(spec, "|") {
		return nil
	}
	var out []pythonClause
	for s := range strings.SplitSeq(spec, ",") {
		m := pythonSpecRe.FindStringSubmatch(strings.TrimSpace(s))
		if m == nil {
			continue
		}
		op := m[1]
		switch op {
		case "<", "<=", ">", ">=":
		default:
			op = ">=" // "^3.10", "~=3.10", "3.10.*": only the lower bound
		}
		out = append(out, pythonClause{op: op, v: pep440.MustParse(m[2]), full: true})
	}
	return out
}

// markerClauses reads the Python bounds of an environment marker that is a
// plain conjunction. Any other marker has none.
func markerClauses(marker string) []pythonClause {
	var out []pythonClause
	for _, s := range markerAndRe.Split(strings.TrimSpace(marker), -1) {
		m := markerRe.FindStringSubmatch(s)
		if m == nil {
			return nil
		}
		full, value := m[1] == "python_full_version", m[3]+m[4]
		if !full && m[1] != "python_version" || !releaseRe.MatchString(value) {
			continue
		}
		switch m[2] {
		case "<", "<=", ">", ">=":
		case "==":
			if full {
				continue
			}
		default:
			continue
		}
		out = append(out, pythonClause{op: m[2], v: pep440.MustParse(value), full: full})
	}
	return out
}

// pythonMinors are the Python versions that bounds are compared on.
var pythonMinors = func() []string {
	out := []string{"2.6", "2.7", "4.0", "5.0"}
	for i := range 100 {
		out = append(out, fmt.Sprintf("3.%d", i))
	}
	return out
}()

// supportedPythons returns the versions that a requires-python value allows,
// or nil when it sets no bound.
func supportedPythons(spec string) []string {
	clauses := specClauses(spec)
	if len(clauses) == 0 {
		return nil
	}
	var out []string
	for _, minor := range pythonMinors {
		if !slices.ContainsFunc(clauses, func(c pythonClause) bool { return !c.allows(minor) }) {
			out = append(out, minor)
		}
	}
	return out
}

// neverApplies reports whether each of the supported Python versions is
// ruled out by one of the clauses.
func neverApplies(clauses []pythonClause, supported []string) bool {
	if len(clauses) == 0 || len(supported) == 0 {
		return false
	}
	for _, minor := range supported {
		if !slices.ContainsFunc(clauses, func(c pythonClause) bool { return !c.allows(minor) }) {
			return false
		}
	}
	return true
}
