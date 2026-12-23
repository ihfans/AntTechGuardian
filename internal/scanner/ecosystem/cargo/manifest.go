// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/cargo"
)

// maxManifests bounds how many Cargo.toml files one lockfile or manifest
// may pull in through workspace members and path dependencies.
const maxManifests = 4096

// depKind is the dependency table a declaration comes from.
type depKind int

const (
	depNormal depKind = iota
	depDev
	depBuild
)

// depTables maps the dependency table names of a manifest (including the
// legacy spellings Cargo still accepts) to their kind.
var depTables = []struct {
	name string
	kind depKind
}{
	{"dependencies", depNormal},
	{"build-dependencies", depBuild},
	{"build_dependencies", depBuild},
	{"dev-dependencies", depDev},
	{"dev_dependencies", depDev},
}

// decl is one declared dependency of a manifest.
type decl struct {
	key       string // the table key as written
	name      string // the crate name ("package" when renamed)
	kind      depKind
	optional  bool
	version   string
	path      string
	base      string // directory path is relative to
	git       string
	gitRef    string
	registry  string
	workspace bool // inherited from [workspace.dependencies]
}

// scope returns the scope a declaration gives the crate it names. Build
// dependencies run on the build machine and count as production.
func (d decl) scope() domain.Scope {
	switch {
	case d.kind == depDev:
		return domain.ScopeDev
	case d.optional:
		return domain.ScopeOptional
	}
	return domain.ScopeProd
}

// workspaceSection is the [workspace] table of a manifest.
type workspaceSection struct {
	members, exclude []string
	deps             map[string]decl
}

// manifest is the part of a Cargo.toml the adapter interprets.
type manifest struct {
	file       string // path of the Cargo.toml
	dir        string
	hasPackage bool
	name       string
	version    string // empty when not stated or inherited
	decls      []decl
	workspace  *workspaceSection
	member     bool // a member of the lockfile's workspace
}

// parseManifest parses a Cargo.toml. Fields the adapter does not use are
// not interpreted, but the document must be valid TOML and every field it
// uses must have the type Cargo requires.
func parseManifest(data []byte, file string) (*manifest, error) {
	var doc map[string]any
	if _, err := toml.Decode(string(data), &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	m := &manifest{file: file, dir: path.Dir(file)}
	pkgKey := "package"
	if _, ok := doc[pkgKey]; !ok {
		pkgKey = "project" // the old name of the table
	}
	if v, ok := doc[pkgKey]; ok {
		t, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: [%s] is not a table", file, pkgKey)
		}
		m.hasPackage = true
		name, err := stringField(t, "name")
		if err != nil {
			return nil, fmt.Errorf("%s: %s.%w", file, pkgKey, err)
		}
		if !validName(name) {
			return nil, fmt.Errorf("%s: invalid package name %q", file, name)
		}
		m.name = name
		switch v := t["version"].(type) {
		case nil:
		case string:
			m.version = v
		case map[string]any:
			if w, _ := v["workspace"].(bool); !w {
				return nil, fmt.Errorf("%s: %s.version must be a string or {workspace = true}", file, pkgKey)
			}
		default:
			return nil, fmt.Errorf("%s: %s.version must be a string", file, pkgKey)
		}
	}
	for _, tbl := range depTables {
		ds, err := declTable(doc[tbl.name], tbl.name, tbl.kind)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		m.decls = append(m.decls, ds...)
	}
	if v, ok := doc["target"]; ok {
		targets, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: [target] is not a table", file)
		}
		for _, cfg := range sortedKeys(targets) {
			t, ok := targets[cfg].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s: [target.%q] is not a table", file, cfg)
			}
			for _, tbl := range depTables {
				ds, err := declTable(t[tbl.name], fmt.Sprintf("target.%q.%s", cfg, tbl.name), tbl.kind)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", file, err)
				}
				m.decls = append(m.decls, ds...)
			}
		}
	}
	if v, ok := doc["workspace"]; ok {
		t, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: [workspace] is not a table", file)
		}
		ws := &workspaceSection{deps: map[string]decl{}}
		var err error
		if ws.members, err = stringList(t, "members"); err != nil {
			return nil, fmt.Errorf("%s: workspace.%w", file, err)
		}
		if ws.exclude, err = stringList(t, "exclude"); err != nil {
			return nil, fmt.Errorf("%s: workspace.%w", file, err)
		}
		ds, err := declTable(t["dependencies"], "workspace.dependencies", depNormal)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		for _, d := range ds {
			if d.workspace {
				return nil, fmt.Errorf("%s: workspace.dependencies.%s cannot inherit from the workspace", file, d.key)
			}
			ws.deps[d.key] = d
		}
		if p, ok := t["package"].(map[string]any); ok && m.hasPackage && m.version == "" {
			if v, ok := p["version"].(string); ok {
				m.version = v
			}
		}
		m.workspace = ws
	}
	for i := range m.decls {
		if m.decls[i].path != "" {
			m.decls[i].base = m.dir
		}
	}
	return m, nil
}

// declTable decodes one dependency table. v may be nil (no table).
func declTable(v any, where string, kind depKind) ([]decl, error) {
	if v == nil {
		return nil, nil
	}
	t, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("[%s] is not a table", where)
	}
	out := make([]decl, 0, len(t))
	for _, key := range sortedKeys(t) {
		d, err := decodeDecl(key, t[key], kind)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", where, key, err)
		}
		out = append(out, d)
	}
	return out, nil
}

// decodeDecl decodes one dependency declaration: a version requirement
// string or a table.
func decodeDecl(key string, v any, kind depKind) (decl, error) {
	d := decl{key: key, name: key, kind: kind}
	if !validName(key) {
		return d, fmt.Errorf("invalid dependency name %q", key)
	}
	switch v := v.(type) {
	case string:
		d.version = v
	case map[string]any:
		var err error
		str := func(k string) string {
			if err != nil {
				return ""
			}
			var s string
			s, err = optString(v, k)
			return s
		}
		d.version = str("version")
		d.path = str("path")
		d.git = str("git")
		branch, tag, rev := str("branch"), str("tag"), str("rev")
		d.registry = str("registry")
		if pkg := str("package"); pkg != "" {
			if !validName(pkg) {
				return d, fmt.Errorf("invalid package name %q", pkg)
			}
			d.name = pkg
		}
		if err != nil {
			return d, err
		}
		if d.optional, err = optBool(v, "optional"); err != nil {
			return d, err
		}
		if d.workspace, err = optBool(v, "workspace"); err != nil {
			return d, err
		}
		if _, ok := v["workspace"]; ok && !d.workspace {
			return d, errors.New("workspace = false is not allowed")
		}
		refs := 0
		for _, r := range []struct{ k, v string }{{"branch", branch}, {"tag", tag}, {"rev", rev}} {
			if r.v != "" {
				refs++
				d.gitRef = r.k + "=" + r.v
			}
		}
		if refs > 1 {
			return d, errors.New("only one of branch, tag or rev may be given")
		}
		if refs > 0 && d.git == "" {
			return d, errors.New("branch, tag or rev given without git")
		}
		if d.git != "" && d.path != "" {
			return d, errors.New("both git and path are given")
		}
		if d.workspace && (d.version != "" || d.path != "" || d.git != "" || d.registry != "" || d.name != key) {
			return d, errors.New("an inherited dependency cannot set version, path, git, registry or package")
		}
	default:
		return d, errors.New("must be a version string or a table")
	}
	if d.version != "" {
		if _, err := cargo.ParseReq(d.version); err != nil {
			return d, err
		}
	}
	return d, nil
}

// inherit replaces declarations marked "workspace = true" with the
// declaration of [workspace.dependencies] in root.
func (m *manifest) inherit(root *manifest) error {
	for i, d := range m.decls {
		if !d.workspace {
			continue
		}
		if root == nil || root.workspace == nil {
			return fmt.Errorf("%s: dependency %s is inherited from the workspace, but no workspace root was found in the scanned directory", m.file, d.key)
		}
		w, ok := root.workspace.deps[d.key]
		if !ok {
			return fmt.Errorf("%s: dependency %s is inherited from the workspace, but %s does not declare it", m.file, d.key, root.file)
		}
		w.kind = d.kind
		w.optional = d.optional
		w.workspace = false
		if w.path != "" {
			w.base = root.dir
		}
		m.decls[i] = w
	}
	return nil
}

// isMember reports whether the directory dir is a member of the workspace
// m declares (directly or through a glob), and not excluded.
func (m *manifest) isMember(dir string) (bool, error) {
	if m.workspace == nil {
		return false, nil
	}
	if dir == m.dir {
		return true, nil
	}
	for _, ex := range m.workspace.exclude {
		if exDir := path.Join(m.dir, ex); exDir != m.dir && within(dir, exDir) {
			return false, nil
		}
	}
	for _, pat := range m.workspace.members {
		ok, err := path.Match(path.Join(m.dir, pat), dir)
		if err != nil {
			return false, fmt.Errorf("%s: invalid workspace member pattern %q", m.file, pat)
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// workspace is the set of manifests that belong to one lockfile: the
// manifest next to it, the workspace members and the path dependencies
// they declare, as far as they are inside the scanned directory.
type workspace struct {
	root     *manifest
	all      []*manifest
	byName   map[string][]*manifest
	declared map[string]string // crate name -> path as declared, for local crates that were not read
}

// loadWorkspace reads the manifests of the lockfile in lockDir. It returns
// nil when there is no Cargo.toml next to the lockfile.
func loadWorkspace(ctx context.Context, fsys fs.FS, lockDir string) (*workspace, error) {
	rootFile := path.Join(lockDir, manifestName)
	data, err := readOptional(fsys, rootFile)
	if err != nil || data == nil {
		return nil, err
	}
	root, err := parseManifest(data, rootFile)
	if err != nil {
		return nil, err
	}
	w := &workspace{root: root, byName: map[string][]*manifest{}, declared: map[string]string{}}
	seen := map[string]bool{}
	var queue []*manifest
	add := func(m *manifest, member bool) error {
		if len(w.all) >= maxManifests {
			return fmt.Errorf("more than %d manifests in the workspace of %s", maxManifests, rootFile)
		}
		if err := m.inherit(root); err != nil {
			return err
		}
		m.member = member
		w.all = append(w.all, m)
		if m.hasPackage {
			w.byName[m.name] = append(w.byName[m.name], m)
		}
		queue = append(queue, m)
		return nil
	}
	seen[root.dir] = true
	if err := add(root, true); err != nil {
		return nil, err
	}
	if root.workspace != nil {
		for _, pat := range root.workspace.members {
			full := path.Join(lockDir, pat)
			if !fs.ValidPath(full) {
				continue // outside the scanned directory
			}
			dirs, err := fs.Glob(fsys, full)
			if err != nil {
				return nil, fmt.Errorf("%s: workspace member %q: %w", rootFile, pat, err)
			}
			slices.Sort(dirs)
			for _, dir := range dirs {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if seen[dir] {
					continue
				}
				if ok, err := root.isMember(dir); err != nil {
					return nil, err
				} else if !ok {
					continue
				}
				m, err := readManifestDir(fsys, dir)
				if err != nil {
					return nil, err
				}
				if m == nil {
					continue // a glob match without a manifest
				}
				seen[dir] = true
				if err := add(m, true); err != nil {
					return nil, err
				}
			}
		}
	}
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m := queue[0]
		queue = queue[1:]
		for _, d := range m.decls {
			if d.path == "" {
				continue
			}
			dir := path.Join(d.base, d.path)
			if seen[dir] {
				continue
			}
			seen[dir] = true
			var dm *manifest
			if !strings.HasPrefix(d.path, "/") && !strings.ContainsAny(d.path, "\\:") && fs.ValidPath(dir) {
				if dm, err = readManifestDir(fsys, dir); err != nil {
					return nil, err
				}
			}
			if dm == nil {
				if _, ok := w.declared[d.name]; !ok {
					w.declared[d.name] = d.path
				}
				continue
			}
			if !within(dir, lockDir) {
				w.declared[dm.name] = d.path
			}
			if err := add(dm, within(dir, lockDir)); err != nil {
				return nil, err
			}
		}
	}
	return w, nil
}

// readManifestDir reads and parses dir/Cargo.toml, or returns nil when it
// does not exist.
func readManifestDir(fsys fs.FS, dir string) (*manifest, error) {
	file := path.Join(dir, manifestName)
	data, err := readOptional(fsys, file)
	if err != nil || data == nil {
		return nil, err
	}
	return parseManifest(data, file)
}

// find returns the manifest of the local crate name at version, or nil.
func (w *workspace) find(name, version string) *manifest {
	if w == nil {
		return nil
	}
	ms := w.byName[name]
	for _, m := range ms {
		if m.version == version {
			return m
		}
	}
	if len(ms) == 1 && ms[0].version == "" {
		return ms[0]
	}
	return nil
}

// declScope returns the scope with which m declares a dependency on the
// crate name, or unknown when m does not declare it.
func (m *manifest) declScope(name string) domain.Scope {
	scope, found := domain.ScopeUnknown, false
	for _, d := range m.decls {
		if d.name != name {
			continue
		}
		if !found {
			scope, found = d.scope(), true
			continue
		}
		scope = bestScope(scope, d.scope())
	}
	return scope
}

// parseManifestFile parses a Cargo.toml on its own. It adds nothing when a
// lockfile describes the crate; otherwise its declared dependencies are
// reported as requirements.
func parseManifestFile(ctx context.Context, fsys fs.FS, file string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, file)
	if err != nil {
		return nil, err
	}
	m, err := parseManifest(data, file)
	if err != nil {
		return nil, err
	}
	b := newBuilder(ctx)
	if exists(fsys, path.Join(m.dir, lockName)) || !m.hasPackage {
		// The lockfile next to it reports the packages, or this is a
		// virtual workspace manifest whose members declare the
		// dependencies.
		return b.result()
	}
	root, covered, err := findRoot(ctx, fsys, m)
	if err != nil {
		return nil, err
	}
	if covered {
		return b.result()
	}
	if err := m.inherit(root); err != nil {
		return nil, err
	}
	loc := domain.Location{Path: file}
	for _, d := range m.decls {
		r := domain.Requirement{Name: d.name, Specifier: d.version, Scope: d.scope(), Location: loc, Kind: domain.RequirementRegistry}
		switch {
		case d.path != "":
			r.Kind, r.Source = domain.RequirementPath, d.path
		case d.git != "":
			r.Kind, r.Source = domain.RequirementVCS, "git+"+stripCredentials(d.git, true)
			if d.gitRef != "" {
				r.Source += "#" + d.gitRef
			}
		case d.registry == "":
			if v, ok := exactVersion(d.version); ok {
				key, err := b.add(d.name, v, nil, r.Scope, domain.RelationshipDirect, domain.Location{Path: file}, "", "")
				if err != nil {
					return nil, fmt.Errorf("%s: %w", file, err)
				}
				if err := b.root(key); err != nil {
					return nil, err
				}
				b.setScope(key, r.Scope)
				r.Package = key
			}
		}
		b.requirement(r)
	}
	return b.result()
}

// exactVersion returns the version an "=x.y.z" requirement pins, if req
// is one.
func exactVersion(req string) (string, bool) {
	r, err := cargo.ParseReq(req)
	if err != nil || len(r.Terms) != 1 {
		return "", false
	}
	t := r.Terms[0]
	if t.Op != cargo.OpExact || !t.HasMinor || !t.HasPatch {
		return "", false
	}
	v := fmt.Sprintf("%d.%d.%d", t.Major, t.Minor, t.Patch)
	if len(t.Prerelease) > 0 {
		v += "-" + strings.Join(t.Prerelease, ".")
	}
	if _, err := cargo.ParseVersion(v); err != nil {
		return "", false
	}
	return v, true
}

// findRoot looks for the workspace root of m in m's directory and its
// ancestors inside the scanned directory. covered is set when an ancestor
// lockfile describes m: either m is a member of the workspace of the
// manifest next to that lockfile, or the lockfile lists a local crate
// named like m.
func findRoot(ctx context.Context, fsys fs.FS, m *manifest) (root *manifest, covered bool, err error) {
	if m.workspace != nil {
		root = m
	}
	for dir := m.dir; dir != "."; {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		dir = path.Dir(dir)
		anc, err := readManifestDir(fsys, dir)
		if err != nil {
			// An unreadable ancestor manifest is reported when that file
			// itself is scanned; here it only cannot be used.
			anc = nil
		}
		if exists(fsys, path.Join(dir, lockName)) {
			if anc != nil {
				if ok, err := anc.isMember(m.dir); err == nil && ok {
					return anc, true, nil
				}
			}
			if lockListsLocal(fsys, path.Join(dir, lockName), m.name) {
				return anc, true, nil
			}
		}
		if root == nil && anc != nil && anc.workspace != nil {
			root = anc
		}
	}
	return root, false, nil
}

// lockListsLocal reports whether the lockfile at file lists a local crate
// (one without a source) named name. Unreadable lockfiles list nothing;
// they fail on their own.
func lockListsLocal(fsys fs.FS, file, name string) bool {
	data, err := readFile(fsys, file)
	if err != nil {
		return false
	}
	var f struct {
		Package []struct {
			Name   string `toml:"name"`
			Source string `toml:"source"`
		} `toml:"package"`
		Root *struct {
			Name string `toml:"name"`
		} `toml:"root"`
	}
	if _, err := toml.Decode(string(data), &f); err != nil {
		return false
	}
	if f.Root != nil && f.Root.Name == name {
		return true
	}
	for _, p := range f.Package {
		if p.Source == "" && p.Name == name {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func stringField(t map[string]any, key string) (string, error) {
	s, err := optString(t, key)
	if err == nil && s == "" {
		err = fmt.Errorf("%s is missing", key)
	}
	return s, err
}

func optString(t map[string]any, key string) (string, error) {
	v, ok := t[key]
	if !ok {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	return s, nil
}

func optBool(t map[string]any, key string) (bool, error) {
	v, ok := t[key]
	if !ok {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return b, nil
}

func stringList(t map[string]any, key string) ([]string, error) {
	v, ok := t[key]
	if !ok {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an array of strings", key)
	}
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, ok := e.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be an array of strings", key)
		}
		out = append(out, s)
	}
	return out, nil
}
