// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
)

// pyprojectExtra holds the fields of a pyproject.toml that the lockfile
// parsers do not need, next to those of [pyprojectFile].
type pyprojectExtra struct {
	BuildSystem struct {
		Backend  string   `toml:"build-backend"`
		Requires []string `toml:"requires"`
	} `toml:"build-system"`
	Project struct {
		Name           string   `toml:"name"`
		RequiresPython string   `toml:"requires-python"`
		Dynamic        []string `toml:"dynamic"`
	} `toml:"project"`
	Tool struct {
		UV struct {
			Sources map[string]any `toml:"sources"`
		} `toml:"uv"`
		Setuptools struct {
			Dynamic struct {
				Dependencies         setuptoolsFiles            `toml:"dependencies"`
				OptionalDependencies map[string]setuptoolsFiles `toml:"optional-dependencies"`
			} `toml:"dynamic"`
		} `toml:"setuptools"`
	} `toml:"tool"`

	files dynamicFiles
}

// dynamicFiles are the files that the build backend takes dynamic
// dependencies from.
type dynamicFiles struct {
	dependencies, extras []string
	// partial is set when code can add to what the files hold.
	partial bool
}

func (x *pyprojectExtra) setuptoolsFiles() (err error) {
	st := x.Tool.Setuptools.Dynamic
	if x.files.dependencies, err = st.Dependencies.paths(); err != nil {
		return err
	}
	for _, g := range sortedKeys(st.OptionalDependencies) {
		files, err := st.OptionalDependencies[g].paths()
		if err != nil {
			return err
		}
		x.files.extras = append(x.files.extras, files...)
	}
	return nil
}

// setuptoolsFiles is a "{file = ...}" value of [tool.setuptools.dynamic]:
// one path or a list of paths of requirements files.
type setuptoolsFiles struct {
	File any `toml:"file"`
}

func (s setuptoolsFiles) paths() ([]string, error) { return s.pathsOf("tool.setuptools.dynamic: file") }

// pathsOf is like paths; at names the value in errors.
func (s setuptoolsFiles) pathsOf(at string) ([]string, error) {
	switch v := s.File.(type) {
	case nil:
		return nil, nil
	case string:
		return []string{v}, nil
	case []any:
		var out []string
		for _, e := range v {
			f, ok := e.(string)
			if !ok {
				return nil, fmt.Errorf("%s has an entry of type %T", at, e)
			}
			out = append(out, f)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s has type %T", at, s.File)
}

// depSource says that a declared dependency comes from somewhere else than
// an index.
type depSource struct {
	kind     domain.RequirementKind
	source   string
	editable bool
	// conditional is set when the source only applies to some environments;
	// elsewhere the dependency still comes from an index.
	conditional bool
}

// tableSource reads the source of a dependency table of uv or Poetry. ok is
// false when the table names none, or only an index.
func tableSource(t map[string]any) (s depSource, ok bool) {
	str := func(k string) string { v, _ := t[k].(string); return v }
	s.editable = t["editable"] == true || t["develop"] == true
	for _, k := range []string{"marker", "extra", "group"} {
		s.conditional = s.conditional || str(k) != ""
	}
	switch {
	case str("git") != "":
		s.kind, s.source = domain.RequirementVCS, stripCredentials(str("git"))
		for _, k := range []string{"rev", "tag", "branch"} {
			if ref := str(k); ref != "" {
				s.source += "@" + ref
				break
			}
		}
	case str("url") != "":
		s.kind, s.source = sourceKind(str("url")), stripCredentials(str("url"))
	case str("path") != "" || str("file") != "":
		s.kind, s.source = domain.RequirementPath, stripCredentials(str("path")+str("file"))
	case t["workspace"] == true:
		s.kind = domain.RequirementPath
	default:
		return s, false
	}
	return s, true
}

// tables returns v as a list of tables: uv and Poetry accept one table or an
// array of tables with one entry per environment.
func tables(v any) ([]map[string]any, bool) {
	switch v := v.(type) {
	case map[string]any:
		return []map[string]any{v}, true
	case []map[string]any:
		return v, true
	case []any:
		var out []map[string]any
		for _, e := range v {
			t, ok := e.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, t)
		}
		return out, true
	}
	return nil, false
}

// manifestParser collects the declarations of a pyproject.toml.
type manifestParser struct {
	reqParser
	path string
	// self is the normalized name of the project, which extras and groups
	// may refer to ("project[extra]").
	self string
	// sources holds, by normalized name, where uv or Poetry take a
	// dependency from that [project] or a group declares. A nil element
	// stands for an index.
	sources map[string][]*depSource
	// tools has the package indexes that the tables of tools declare, and
	// asks those of the table that is being read.
	tools toolIndexes
	asks  *indexes
	// listed holds the names that other files next to this one resolve or
	// report.
	listed map[string]bool
	// pixiLock is what the pixi.lock next to the file records.
	pixiLock pixiRecord
	// lock is what the lockfiles that cover the project record.
	lock *lockRecord
	// pythons holds the Python versions the project supports, nil when it
	// does not say.
	pythons []string
}

// parsePyproject parses a pyproject.toml. Every declaration is reported as a
// requirement, like those of a requirements file, except for what a lockfile
// that covers the project records: that is the source of truth, and its
// parser reports it.
func parsePyproject(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*domain.ParseResult, error) { return nil, fmt.Errorf("%s: %w", p, err) }
	var raw map[string]any
	if _, err := toml.Decode(string(data), &raw); err != nil {
		return fail(err)
	}
	var f pyprojectFile
	if _, err := toml.Decode(string(data), &f); err != nil {
		return fail(err)
	}
	var x pyprojectExtra
	if _, err := toml.Decode(string(data), &x); err != nil {
		return fail(err)
	}
	m := &manifestParser{
		reqParser: reqParser{ctx: ctx, fsys: fsys, visited: map[string]bool{}},
		path:      p, self: normalizeName(x.Project.Name), sources: map[string][]*depSource{},
	}
	if m.lock, err = readLocks(ctx, fsys, path.Dir(p)); err != nil {
		return nil, err
	}
	python := x.Project.RequiresPython
	if python == "" {
		python, _ = f.Tool.Poetry.Dependencies["python"].(string)
	}
	m.pythons = supportedPythons(python)
	others, err := m.siblings()
	if err != nil {
		return nil, err
	}
	if err := m.uvSources(x.Tool.UV.Sources); err != nil {
		return fail(err)
	}
	tool, _ := raw["tool"].(map[string]any)
	m.readIndexes(data, tool)
	// Before the declarations, which add sources of Poetry. Those do not
	// apply to the build.
	m.asks = onlyIndexes(m.tools.uv, m.tools.pdm)
	if err := m.buildRequires(x.BuildSystem.Requires); err != nil {
		return fail(err)
	}
	if err := m.declarations(&f); err != nil {
		return fail(err)
	}
	m.pixiLock = readPixiRecord(fsys, sibling(p, pixiLock))
	if err := m.toolEnvironments(tool); err != nil {
		return fail(err)
	}
	poetry, isPoetry := tool["poetry"].(map[string]any)
	if b := x.BuildSystem.Backend; b != "" && !strings.Contains(b, "poetry") {
		poetry = nil // the table is not what the build uses
	}
	if strings.Contains(x.BuildSystem.Backend, "hatchling") {
		// Only the table of the backend in use says what is installed.
		if x.files, err = hatchRequirementsFiles(m.withHatchTOML(tool)); err != nil {
			return fail(err)
		}
	} else if err := x.setuptoolsFiles(); err != nil {
		return fail(err)
	}
	if err := m.dynamic(&x, poetry, isPoetry || others || m.lock.found); err != nil {
		return fail(err)
	}
	return m.build()
}

// declarations collects every table that declares dependencies.
func (m *manifestParser) declarations(f *pyprojectFile) error {
	poetry := f.Tool.Poetry
	// Poetry 2 projects declare a dependency in [project] and say in the
	// Poetry table where it comes from.
	inProject := map[string]bool{}
	lists := [][]string{f.Project.Dependencies}
	for _, g := range sortedKeys(f.Project.OptionalDependencies) {
		lists = append(lists, f.Project.OptionalDependencies[g])
	}
	for _, list := range lists {
		for _, s := range list {
			r, err := parsePEP508(s)
			if err != nil {
				return err
			}
			inProject[normalizeName(r.Name)] = true
		}
	}
	for _, name := range sortedKeys(poetry.Dependencies) {
		if n := normalizeName(name); inProject[n] {
			ts, _ := tables(poetry.Dependencies[name])
			m.addSources(n, ts)
		}
	}

	m.asks = m.tools.project
	if err := m.pep508s(f.Project.Dependencies, domain.ScopeProd); err != nil {
		return err
	}
	for _, g := range sortedKeys(f.Project.OptionalDependencies) {
		if err := m.pep508s(f.Project.OptionalDependencies[g], domain.ScopeOptional); err != nil {
			return err
		}
	}
	for _, g := range sortedKeys(f.DependencyGroups) {
		for _, item := range f.DependencyGroups[g] {
			switch v := item.(type) {
			case string:
				if err := m.pep508s([]string{v}, domain.ScopeDev); err != nil {
					return err
				}
			case map[string]any:
				// {include-group = "..."}: that group is read as well.
			default:
				return fmt.Errorf("dependency group %q has an entry of type %T", g, item)
			}
		}
	}
	m.asks = m.tools.poetry
	if err := m.poetry(poetry.Dependencies, domain.ScopeProd, inProject); err != nil {
		return err
	}
	if err := m.poetry(poetry.DevDependencies, domain.ScopeDev, nil); err != nil {
		return err
	}
	for _, g := range sortedKeys(poetry.Group) {
		scope := domain.ScopeDev
		if g == "main" {
			scope = domain.ScopeProd
		}
		if err := m.poetry(poetry.Group[g].Dependencies, scope, nil); err != nil {
			return err
		}
	}
	m.asks = m.tools.pdm
	for _, g := range sortedKeys(f.Tool.PDM.DevDependencies) {
		for _, s := range f.Tool.PDM.DevDependencies[g] {
			if target, ok := strings.CutPrefix(s, "-e "); ok {
				e, err := directEntry(strings.TrimSpace(target), domain.Location{Path: m.path}, true)
				if err != nil {
					return err
				}
				m.add(e, domain.ScopeDev)
			} else if err := m.pep508s([]string{s}, domain.ScopeDev); err != nil {
				return err
			}
		}
	}
	m.asks = m.tools.uv
	return m.pep508s(f.Tool.UV.DevDependencies, domain.ScopeDev)
}

// pep508s adds dependency specifications.
func (m *manifestParser) pep508s(list []string, scope domain.Scope) error {
	for _, s := range list {
		r, err := parsePEP508(s)
		if err != nil {
			return err
		}
		m.add(pep508Entry(r), scope)
	}
	return nil
}

func pep508Entry(r pep508) *reqEntry {
	e := &reqEntry{set: r.Set, req: domain.Requirement{
		Name: r.Name, Specifier: r.Specifier, Extras: r.Extras, Marker: r.Marker, Kind: domain.RequirementRegistry,
	}}
	if r.URL != "" {
		e.req.Kind, e.req.Source = sourceKind(r.URL), stripCredentials(r.URL)
	} else if v, err := pinnedVersion(r.Set); err == nil {
		e.version = v
	}
	return e
}

// poetryConstraint matches the text of a Poetry version constraint. Anything
// else, such as a URL, is an error in Poetry as well.
var poetryConstraint = regexp.MustCompile(`^[0-9A-Za-z._*+!^~<>=|,\s-]*$`)

// poetry adds the entries of a Poetry dependency table. Names in skip are
// declared in [project] already.
func (m *manifestParser) poetry(deps map[string]any, scope domain.Scope, skip map[string]bool) error {
	for _, name := range sortedKeys(deps) {
		if name == "python" || skip[normalizeName(name)] {
			continue
		}
		if !validName(name) {
			return fmt.Errorf("invalid dependency name %q", name)
		}
		v := deps[name]
		if s, ok := v.(string); ok {
			v = map[string]any{"version": s}
		}
		ts, ok := tables(v)
		if !ok {
			return fmt.Errorf("dependency %s has a value of type %T", name, v)
		}
		for _, t := range ts {
			spec, _ := t["version"].(string)
			e, err := poetryEntry(name, spec)
			if err != nil {
				return err
			}
			e.req.Marker, _ = t["markers"].(string)
			e.python, _ = t["python"].(string)
			extras, _ := t["extras"].([]any)
			for _, x := range extras {
				if s, ok := x.(string); ok {
					e.req.Extras = append(e.req.Extras, s)
				}
			}
			if s, ok := tableSource(t); ok {
				e = fromSource(e, &s)
			}
			if name := text(t["source"]); name != "" && m.tools.poetry != nil {
				e.req.Registries = m.tools.poetry.selected(name)
			}
			depScope := scope
			if t["optional"] == true && scope == domain.ScopeProd {
				depScope = domain.ScopeOptional
			}
			m.add(e, depScope)
		}
	}
	return nil
}

// poetryEntry reads a Poetry version constraint. A bare version is exact.
// Constraints that PEP 440 does not have, such as "^1.2", are kept as
// written.
func poetryEntry(name, spec string) (*reqEntry, error) {
	spec = strings.TrimSpace(spec)
	if !poetryConstraint.MatchString(spec) {
		return nil, fmt.Errorf("dependency %s has an invalid version constraint", name)
	}
	if spec == "*" {
		spec = ""
	}
	exact := strings.TrimSpace(strings.TrimPrefix(spec, "="))
	if _, err := pep440.Parse(exact); err == nil {
		spec = "==" + exact
	}
	r, err := parsePEP508(name + " " + spec)
	if err != nil {
		r = pep508{Name: name, Specifier: spec}
	}
	return pep508Entry(r), nil
}

// uvSources reads [tool.uv.sources].
func (m *manifestParser) uvSources(sources map[string]any) error {
	for _, name := range sortedKeys(sources) {
		ts, ok := tables(sources[name])
		if !ok || !validName(name) {
			return fmt.Errorf("tool.uv.sources: invalid entry %q", name)
		}
		m.addSources(normalizeName(name), ts)
	}
	return nil
}

func (m *manifestParser) addSources(name string, ts []map[string]any) {
	for _, t := range ts {
		if s, ok := tableSource(t); ok {
			m.sources[name] = append(m.sources[name], &s)
		} else {
			m.sources[name] = append(m.sources[name], nil)
		}
	}
}

// fromSource returns e as a dependency from s. What it installs is not a
// release of the index, so it has no version.
func fromSource(e *reqEntry, s *depSource) *reqEntry {
	out := *e
	out.version = ""
	out.req.Kind, out.req.Source, out.req.Editable = s.kind, s.source, s.editable
	out.req.Registries = nil
	return &out
}

// add records one declaration.
func (m *manifestParser) add(e *reqEntry, scope domain.Scope) {
	name := normalizeName(e.req.Name)
	if name != "" && name == m.self && e.req.Specifier == "" && e.req.Kind == domain.RequirementRegistry {
		return // the project's own extras, which are read as well
	}
	if m.locked(e) {
		return
	}
	m.place(e, scope)
	if e.req.Kind != domain.RequirementRegistry {
		m.entries = append(m.entries, e)
		return
	}
	if !m.fromSources(e) {
		return
	}
	if e.version == "" && m.listed[name] {
		return // the other file says more about it
	}
	m.entries = append(m.entries, e)
}

// place sets the scope of e, and its location and the indexes that are asked
// for it unless they are known better.
func (m *manifestParser) place(e *reqEntry, scope domain.Scope) {
	e.req.Scope = scope
	if e.req.Location.Path == "" {
		e.req.Location.Path = m.path
	}
	if e.req.Kind == domain.RequirementRegistry && e.req.Registries == nil {
		e.req.Registries = m.asks.of(e.req.Name)
	}
}

// fromSources records e once for each other source it is taken from, and
// reports whether an index is one as well.
func (m *manifestParser) fromSources(e *reqEntry) bool {
	list := m.sources[normalizeName(e.req.Name)]
	index := len(list) == 0
	for _, s := range list {
		if s != nil {
			m.entries = append(m.entries, fromSource(e, s))
		}
		index = index || s == nil || s.conditional
	}
	return index
}

// locked reports whether a lockfile accounts for the declaration e: it
// records the package, or the package is left out because no Python version
// the project supports needs it. A declaration that is missing for another
// reason (a stale lockfile, a group that was not locked) is not accounted
// for.
func (m *manifestParser) locked(e *reqEntry) bool {
	name := normalizeName(e.req.Name)
	if !m.lock.found || name == "" {
		return false
	}
	return m.lock.names[name] || (e.req.Marker != "" && m.lock.conditional[name]) ||
		neverApplies(append(markerClauses(e.req.Marker), specClauses(e.python)...), m.pythons)
}

// siblings reads the names in the requirements, Pipenv and Pixi files next
// to the pyproject.toml or in a "requirements" directory next to it, which
// often are compiled from it, and reports whether there are such files. One
// that cannot be parsed is reported by the scan on its own.
func (m *manifestParser) siblings() (bool, error) {
	files, err := m.siblingFiles()
	if err != nil {
		return false, err
	}
	m.listed = map[string]bool{}
	found := false
	for _, p := range files {
		kind := requirementsKindOf(p)
		if kind == maybeConstraints {
			continue // installs nothing
		}
		res, err := (Adapter{}).Parse(m.ctx, m.fsys, p)
		if errors.Is(err, domain.ErrNotDependencyFile) || err == nil && kind != isRequirements && kind != notRequirements && len(res.Requirements) == 0 {
			continue // not a sign that it lists the dependencies
		}
		found = true
		if err != nil {
			if m.ctx.Err() != nil {
				return false, m.ctx.Err()
			}
			continue
		}
		for _, r := range res.Requirements {
			m.listed[normalizeName(r.Name)] = true
		}
		for _, k := range res.Graph.Keys() {
			if p, ok := res.Graph.Package(k); ok {
				m.listed[normalizeName(p.Name)] = true
			}
		}
	}
	return found, nil
}

// siblingFiles returns the paths of the files that siblings looks at.
func (m *manifestParser) siblingFiles() ([]string, error) {
	var out []string
	list := func(dir string) ([]fs.DirEntry, error) {
		entries, err := fs.ReadDir(m.fsys, dir)
		if err != nil {
			return nil, fmt.Errorf("list the directory %s for %s: %w", dir, m.path, err)
		}
		for _, d := range entries {
			p := path.Join(dir, d.Name())
			if !d.IsDir() && (requirementsKindOf(p) != notRequirements || d.Name() == pipfile || d.Name() == pipfileLock || d.Name() == pixiLock) {
				out = append(out, p)
			}
		}
		return entries, nil
	}
	dir := path.Dir(m.path)
	entries, err := list(dir)
	if err != nil {
		return nil, err
	}
	for _, d := range entries {
		if d.IsDir() && strings.EqualFold(d.Name(), "requirements") {
			if _, err := list(path.Join(dir, d.Name())); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// dynamic handles the dependency fields that [project] leaves to the build
// backend. They are known when a lockfile was resolved with them, when
// Poetry's own table (nil when the build does not use it) lists them, or
// when they are in files named for setuptools or hatch-requirements-txt. What
// code or a plugin computes is unknown, and an empty list would hide that: it
// is an error, or an unresolved entry when elsewhere is set or a setup.cfg
// declares some, because then another file probably lists them.
func (m *manifestParser) dynamic(x *pyprojectExtra, poetry map[string]any, elsewhere bool) error {
	cfg := m.setupCfg()
	for _, field := range []string{"dependencies", "optional-dependencies"} {
		if !slices.Contains(x.Project.Dynamic, field) {
			continue
		}
		files, scope, table, inCfg := x.files.dependencies, domain.ScopeProd, "dependencies", len(cfg.install) > 0
		if field == "optional-dependencies" {
			files, scope, table, inCfg = x.files.extras, domain.ScopeOptional, "extras", len(cfg.extras) > 0
		}
		elsewhere := elsewhere || inCfg
		read, missing := 0, 0
		for _, name := range files {
			ok, err := m.requirementsFile(name, scope, elsewhere)
			if err != nil {
				return err
			}
			if ok {
				read++
			} else {
				missing++
			}
		}
		known := read > 0 && missing == 0 && !x.files.partial
		if _, ok := poetry[table]; ok || known || m.lock.project || (m.lock.defaults && field == "dependencies") {
			continue
		}
		if !elsewhere {
			return fmt.Errorf("project.%s is dynamic: the list comes from code or a build plugin, which is never run; add a lockfile or a requirements file next to it", field)
		}
		m.entries = append(m.entries, &reqEntry{req: domain.Requirement{
			Kind: domain.RequirementPath, Source: "project." + field + " (dynamic)",
			Scope: scope, Location: domain.Location{Path: m.path},
		}})
	}
	return nil
}

// scanned reports whether the scan reports the requirements in p on its own.
func (m *manifestParser) scanned(p string) bool {
	switch requirementsKindOf(p) {
	case isRequirements:
		return true
	case maybeRequirements:
		data, err := readFile(m.fsys, p)
		return err == nil && looksLikeRequirements(data)
	case anyText:
		data, err := readText(m.fsys, p)
		return err == nil && data != nil
	}
	return false
}

// requirementsFile reads a requirements file that setuptools takes the
// dependencies from, unless the scan reads it anyway. It
// returns false for a file that does not exist when optional is set.
func (m *manifestParser) requirementsFile(name string, scope domain.Scope, optional bool) (bool, error) {
	p, err := includePath(m.path, name)
	if err != nil {
		return false, err
	}
	found := exists(m.fsys, p)
	if !found && optional {
		return false, nil
	}
	if found && m.scanned(p) {
		return true, nil
	}
	n := len(m.entries)
	if err := m.file(p, false, 0); err != nil {
		return false, err
	}
	kept := m.entries[:n]
	for _, e := range m.entries[n:] {
		if !e.constraint && m.locked(e) {
			continue
		}
		e.req.Scope = scope
		kept = append(kept, e)
	}
	m.entries = kept
	return true, nil
}
