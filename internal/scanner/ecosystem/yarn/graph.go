// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// builder turns a parsed lockfile into graph nodes, edges and roots. It
// works on entries first and adds everything to the graph at the end,
// once the scopes are known.
type builder struct {
	file, dir string
	fsys      fs.FS
	lf        *lockfile
	g         *domain.DependencyGraph

	pkgs  map[*entry]*domain.Package
	locs  map[string]domain.Location // location by name@version
	edges []edge
	roots []edge // from is nil
	// firstParty holds the scope of every local directory reached so far;
	// queue holds the ones whose dependencies still have to be added as
	// roots.
	firstParty map[*entry]domain.Scope
	queue      []*entry

	// overrides are the "resolutions" of the project (Yarn 2 format).
	overrides []override
	// manifests are the package.json files of the project and of its
	// workspace members (Yarn 1 format), and members the names of the
	// members, which the lockfile does not describe.
	manifests []manifestFile
	members   map[string]bool
	// catalogs holds the dependency catalogs of the project's
	// .yarnrc.yml, read when a "catalog:" range is first seen.
	catalogs map[string]map[string]string
	aliases  map[*entry][]domain.Alias
}

// manifestFile is a parsed package.json and its path.
type manifestFile struct {
	path string
	m    *npm.Manifest
}

// edge is a dependency between two entries.
type edge struct {
	from, to *entry
	scope    domain.Scope
	line     int
}

func (b *builder) build(ctx context.Context) error {
	b.pkgs = make(map[*entry]*domain.Package)
	b.locs = make(map[string]domain.Location)
	b.firstParty = make(map[*entry]domain.Scope)
	b.members = make(map[string]bool)
	if err := b.loadManifests(ctx); err != nil {
		return err
	}
	b.splitEntries()
	b.checkAliases()
	for i, e := range b.lf.entries {
		if i%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if err := b.addNode(e); err != nil {
			return err
		}
	}
	for i, e := range b.lf.entries {
		if i%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if err := b.addEdges(e); err != nil {
			return err
		}
	}
	var err error
	if b.lf.berry {
		err = b.addWorkspaceRoots(ctx)
	} else {
		err = b.addManifestRoots(ctx)
	}
	if err != nil {
		return err
	}
	if err := b.addLocalRoots(); err != nil {
		return err
	}
	b.reachableScopes()
	return b.commit()
}

// splitEntries divides the Yarn 1 entries whose keys name different
// packages into one entry for each name. Yarn writes such an entry when
// the project's "resolutions" replace a package by another one; the keys
// that the replacement explains then belong to the replacement. Any other
// key keeps the package it names, together with the recorded file, so a
// file that belongs to another package stays visible for every name it is
// recorded for: adding a key to an entry never renames the others.
func (b *builder) splitEntries() {
	if !slices.ContainsFunc(b.lf.entries, func(e *entry) bool { return e.declared != nil }) {
		return
	}
	var out []*entry
	for _, e := range b.lf.entries {
		if e.declared == nil {
			out = append(out, e)
			continue
		}
		parts := make(map[string]*entry)
		for i, d := range e.descriptors {
			name := e.declared[i]
			if real, ok := b.replacement(e, name); ok {
				name = real
			}
			p := parts[name]
			if p == nil {
				c := *e
				p = &c
				p.name, p.descriptors, p.declared = name, nil, nil
				parts[name] = p
				out = append(out, p)
			}
			p.descriptors = append(p.descriptors, d)
			b.lf.byDesc[d] = p
		}
	}
	b.lf.entries = out
}

// replacement returns the package that the "resolutions" of a Yarn 1
// project install in place of name ("name": "npm:real@range"), if the
// entry e has the key Yarn writes for that resolution.
func (b *builder) replacement(e *entry, name string) (string, bool) {
	if len(b.manifests) == 0 {
		return "", false
	}
	for _, r := range b.manifests[0].m.Resolutions {
		// The pattern is a path of package names and "**"; a scoped name
		// takes two of its segments.
		parent, ok := strings.CutSuffix(r.Pattern, name)
		if !ok || parent != "" && (!strings.HasSuffix(parent, "/") || strings.HasPrefix(path.Base(parent), "@")) {
			continue
		}
		real, _, ok, err := npm.ParseAlias(r.Spec)
		if ok && err == nil && slices.Contains(e.descriptors, name+"@"+r.Spec) {
			return real, true
		}
	}
	return "", false
}

// addNode builds the package of one entry. Workspaces and local
// directories are first-party code, not packages.
func (b *builder) addNode(e *entry) error {
	if e.kind != kindPackage {
		return nil
	}
	id := e.name + "@" + e.version
	loc, ok := b.locs[id]
	if !ok {
		loc = domain.Location{Path: b.file, Line: e.line}
		b.locs[id] = loc
	}
	pkg, err := npm.NewPackage(e.name, e.version, domain.ScopeUnknown, loc)
	if err != nil {
		return fmt.Errorf("line %d: %w", e.line, err)
	}
	pkg.Resolved = e.resolved
	pkg.Integrity = e.integrity
	pkg.Origins = []domain.Origin{{
		Location:    domain.Location{Path: b.file, Line: e.line},
		Resolved:    e.resolved,
		Integrity:   e.integrity,
		Conditional: e.conditional,
		Aliases:     b.aliases[e],
	}}
	// A version that is not exact (a git or tarball dependency whose
	// manifest has no proper version) is kept as recorded, never guessed.
	pkg.Unresolved = !npm.ExactVersion(e.version)
	b.pkgs[e] = pkg
	return nil
}

// loadManifests reads the package.json of the project: for its
// resolutions in the Yarn 2 format, and with those of its workspace
// members for the declarations in the Yarn 1 format.
func (b *builder) loadManifests(ctx context.Context) error {
	p := path.Join(b.dir, manifestName)
	root, err := readManifest(b.fsys, p)
	if err != nil || root == nil {
		return err
	}
	if b.lf.berry {
		for _, r := range root.Resolutions {
			o, err := parseOverride(r.Pattern, r.Spec)
			if err != nil {
				return fmt.Errorf("%s:%d: %w", p, r.Line, err)
			}
			b.overrides = append(b.overrides, o)
		}
		return nil
	}
	b.manifests = []manifestFile{{p, root}}
	if root.Name != "" {
		b.members[root.Name] = true
	}
	dirs, err := npm.ExpandWorkspaces(ctx, b.fsys, b.dir, root.Workspaces)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	for _, dir := range dirs {
		mp := path.Join(b.dir, dir, manifestName)
		m, err := readManifest(b.fsys, mp)
		if err != nil {
			return err
		}
		if m == nil {
			continue
		}
		b.manifests = append(b.manifests, manifestFile{mp, m})
		if m.Name != "" {
			b.members[m.Name] = true
		}
	}
	return nil
}

// resolve returns the entry a dependency of the entry from resolves to,
// after applying the project's resolutions. It returns nil for a
// dependency of a Yarn 1 lockfile on a workspace member, which the
// lockfile does not describe.
func (b *builder) resolve(from *entry, d dep) (*entry, error) {
	rng := d.rng
	for _, o := range b.overrides {
		if o.applies(from, d) {
			rng = o.spec
			break
		}
	}
	if strings.HasPrefix(rng, "catalog:") && b.lf.berry {
		c, err := b.catalogRange(d.name, rng)
		if err != nil {
			return nil, fmt.Errorf("line %d: dependency %q: %w", d.line, d.name, err)
		}
		rng = c
	}
	t, ok := b.lf.lookup(from, d.name, rng)
	switch {
	case ok:
		return t, nil
	case !b.lf.berry && b.members[d.name]:
		return nil, nil
	case rng != d.rng:
		return nil, fmt.Errorf("line %d: dependency %q (%s, resolved as %s) is not described by the lockfile", d.line, d.name, d.rng, rng)
	}
	return nil, fmt.Errorf("line %d: dependency %q (%s) is not described by the lockfile", d.line, d.name, d.rng)
}

// addEdges records the dependency edges of one package.
func (b *builder) addEdges(e *entry) error {
	if e.kind != kindPackage {
		return nil // first-party; its dependencies become roots
	}
	for _, d := range e.deps {
		t, err := b.resolve(e, d)
		if err != nil {
			return err
		}
		if t == nil {
			continue
		}
		switch t.kind {
		case kindWorkspace:
			// A package depending on a workspace: the workspace's
			// dependencies are roots anyway.
		case kindLocal:
			b.markFirstParty(t, d.scope)
		default:
			b.edges = append(b.edges, edge{from: e, to: t, scope: d.scope, line: d.line})
		}
	}
	return nil
}

// markFirstParty records that the local directory t is used with scope,
// and schedules its dependencies to be added as roots when the scope is
// more important than before.
func (b *builder) markFirstParty(t *entry, scope domain.Scope) {
	cur, ok := b.firstParty[t]
	if ok && (cur == scope || npm.Weaker(cur, scope) == scope) {
		return
	}
	b.firstParty[t] = scope
	b.queue = append(b.queue, t)
}

// addRoot records a dependency of first-party code with the given scope.
func (b *builder) addRoot(t *entry, scope domain.Scope, line int) {
	switch t.kind {
	case kindWorkspace:
	case kindLocal:
		b.markFirstParty(t, scope)
	default:
		b.roots = append(b.roots, edge{to: t, scope: scope, line: line})
	}
}

// addWorkspaceRoots adds the dependencies of the workspaces of a Yarn 2
// lockfile as roots. The lockfile lists all dependencies of a workspace
// together; the package.json of the workspace says which are dev and
// optional dependencies.
func (b *builder) addWorkspaceRoots(ctx context.Context) error {
	for _, e := range b.lf.entries {
		if e.kind != kindWorkspace {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		m, err := readManifest(b.fsys, path.Join(b.dir, e.wsPath, manifestName))
		if err != nil {
			return err
		}
		declared := map[string]domain.Scope{}
		if m != nil {
			for _, d := range m.Declarations() {
				if d.Scope != domain.ScopePeer {
					declared[d.Name] = strongest(declared[d.Name], d.Scope)
				}
			}
		}
		for _, d := range e.deps {
			t, err := b.resolve(e, d)
			if err != nil {
				return err
			}
			scope := domain.ScopeProd
			if s, ok := declared[d.name]; ok {
				scope = s
			}
			if d.scope == domain.ScopeOptional {
				scope = npm.Weaker(scope, domain.ScopeOptional)
			}
			b.addRoot(t, scope, d.line)
		}
	}
	return nil
}

// strongest returns the more important of two scopes, ignoring unknown.
func strongest(a, b domain.Scope) domain.Scope {
	switch {
	case a == domain.ScopeUnknown:
		return b
	case b == domain.ScopeUnknown:
		return a
	case npm.Weaker(a, b) == a:
		return b
	}
	return a
}

// addManifestRoots adds the declarations of the package.json next to a
// Yarn 1 lockfile and of its workspace members as roots. Yarn 1 does not
// record workspaces in the lockfile: a declaration the lockfile does not
// describe must name a member, a local directory or a peer dependency,
// which Yarn 1 does not install.
func (b *builder) addManifestRoots(ctx context.Context) error {
	for _, mf := range b.manifests {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, d := range mf.m.Declarations() {
			t, ok := b.lf.lookup(nil, d.Name, d.Spec)
			switch {
			case ok:
				b.addRoot(t, d.Scope, 0)
			case b.members[d.Name], npm.LocalSpec(d.Spec), d.Scope == domain.ScopePeer:
				// A member, a linked directory, or a peer dependency
				// Yarn 1 does not install.
			default:
				return fmt.Errorf("%s:%d: dependency %q (%s) is not described by %s", mf.path, d.Line, d.Name, d.Spec, b.file)
			}
		}
	}
	return nil
}

// addLocalRoots adds the dependencies of the local directories reached so
// far as roots, with the scope the directory is used with.
func (b *builder) addLocalRoots() error {
	for len(b.queue) > 0 {
		t := b.queue[0]
		b.queue = b.queue[1:]
		base := b.firstParty[t]
		for _, d := range t.deps {
			target, err := b.resolve(t, d)
			if err != nil {
				return err
			}
			if target == nil {
				continue
			}
			b.addRoot(target, npm.Weaker(base, d.scope), d.line)
		}
	}
	return nil
}

// reachableScopes gives the packages that are reachable from the project
// the least important scope, dev. The scanner computes their real scope
// from the declarations of the project and the edges, so a package is
// only dev if every path to it is; the declared scope of a direct
// dependency is the scope of its declaration. Packages the project does
// not reach keep an unknown scope, which counts as production.
func (b *builder) reachableScopes() {
	next := make(map[*entry][]*entry)
	for _, e := range b.edges {
		next[e.from] = append(next[e.from], e.to)
	}
	seen := make(map[*entry]bool)
	var stack []*entry
	for _, r := range b.roots {
		stack = append(stack, r.to)
	}
	for len(stack) > 0 {
		e := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[e] {
			continue
		}
		seen[e] = true
		b.pkgs[e].Scope = domain.ScopeDev
		stack = append(stack, next[e]...)
	}
	// Another entry of a reachable package (the unpatched original of a
	// patched package) is that package too.
	reached := make(map[string]bool)
	for e := range seen {
		reached[e.name+"@"+e.version] = true
	}
	for e, pkg := range b.pkgs {
		if reached[e.name+"@"+e.version] {
			pkg.Scope = domain.ScopeDev
		}
	}
}

// commit adds the packages, edges and roots to the graph.
func (b *builder) commit() error {
	keys := make(map[*entry]string, len(b.pkgs))
	for _, e := range b.lf.entries {
		pkg, ok := b.pkgs[e]
		if !ok {
			continue
		}
		key, err := b.g.AddPackage(pkg)
		if err != nil {
			return fmt.Errorf("line %d: %w", e.line, err)
		}
		keys[e] = key
	}
	for _, e := range b.edges {
		from, to := keys[e.from], keys[e.to]
		if from == to {
			continue // two entries of the same package (a patch of it)
		}
		if err := b.g.AddScopedEdge(from, to, e.scope); err != nil {
			return fmt.Errorf("line %d: %w", e.line, err)
		}
	}
	for _, r := range b.roots {
		if err := npm.AddRoot(b.g, b.pkgs[r.to], r.scope); err != nil {
			return fmt.Errorf("line %d: %w", r.line, err)
		}
	}
	return nil
}
