// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// builder turns one parsed lockfile document into graph nodes, edges and
// roots. It works on dependency paths first and adds everything to the
// graph at the end, once the scopes are known.
type builder struct {
	file string
	fsys fs.FS
	doc  *document
	g    *domain.DependencyGraph

	paths []string                   // dependency paths in file order
	pkgs  map[string]*domain.Package // package by dependency path
	locs  map[string]domain.Location // location by name@version
	local map[string]bool            // dependency paths of local directories
	// runtimes holds the declared scope of every runtime by dependency path.
	runtimes map[string]domain.Scope
	edges    []edge
	roots    []edge // from is empty
	// firstParty holds the scope of every local directory reached so far;
	// queue holds the ones whose dependencies still have to be added as
	// roots.
	firstParty map[string]domain.Scope
	queue      []string
	aliases    map[*meta][]domain.Alias
}

// edge is a dependency between two dependency paths.
type edge struct {
	from, to string
	scope    domain.Scope
	line     int
}

func (b *builder) build(ctx context.Context) error {
	b.pkgs = make(map[string]*domain.Package, len(b.doc.nodes))
	b.locs = make(map[string]domain.Location)
	b.local = make(map[string]bool)
	b.runtimes = make(map[string]domain.Scope)
	b.firstParty = make(map[string]domain.Scope)
	b.paths = slices.SortedFunc(maps.Keys(b.doc.nodes), func(a, c string) int {
		return cmp.Or(cmp.Compare(b.doc.nodes[a].meta.line, b.doc.nodes[c].meta.line), strings.Compare(a, c))
	})
	b.checkAliases()
	for i, p := range b.paths {
		if i%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if err := b.addNode(b.doc.nodes[p]); err != nil {
			return err
		}
	}
	for i, p := range b.paths {
		if i%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if err := b.addEdges(b.doc.nodes[p]); err != nil {
			return err
		}
	}
	if err := b.addRoots(); err != nil {
		return err
	}
	if b.doc.format == v9 {
		b.reachableScopes()
	}
	return b.commit()
}

// addNode builds the package of one dependency path, or records it as a
// local directory.
func (b *builder) addNode(nd *node) error {
	m := nd.meta
	if m.res == (resolution{}) {
		return fmt.Errorf("line %d: package %q has no resolution", m.line, m.key)
	}
	if m.res.typ == "directory" {
		b.local[nd.depPath] = true
		return nil
	}
	if m.res.variations != nil {
		return b.addRuntime(nd)
	}
	if strings.Contains(m.key, "@runtime:") {
		return fmt.Errorf("line %d: runtime %q has a resolution without archives for each platform", m.line, m.key)
	}
	name, version, unresolved, err := b.identity(m)
	if err != nil {
		return fmt.Errorf("line %d: %w", m.line, err)
	}
	var scope domain.Scope
	if b.doc.format == v9 {
		// Format 9 does not record whether a package is only used in
		// development; see reachableScopes.
		if nd.optional {
			scope = domain.ScopeOptional
		}
	} else {
		scope = npm.FlagScope(nd.dev != nil && *nd.dev, nd.optional, false, false)
	}
	id := name + "@" + version
	loc, ok := b.locs[id]
	if !ok {
		loc = domain.Location{Path: b.file, Line: m.line}
		b.locs[id] = loc
	}
	pkg, err := npm.NewPackage(name, version, scope, loc)
	if err != nil {
		return fmt.Errorf("line %d: %w", m.line, err)
	}
	pkg.Integrity = m.res.integrity
	switch m.res.typ {
	case "git":
		pkg.Resolved = m.res.repo + "#" + m.res.commit
		if m.res.subpath != "" {
			pkg.Resolved += "&path:" + m.res.subpath
		}
	default:
		pkg.Resolved = m.res.tarball
	}
	pkg.Origins = []domain.Origin{{
		Location:  domain.Location{Path: b.file, Line: m.line},
		Resolved:  pkg.Resolved,
		VCS:       m.res.typ == "git",
		Integrity: pkg.Integrity,
		Aliases:   b.aliases[m],
	}}
	pkg.Unresolved = unresolved
	b.pkgs[nd.depPath] = pkg
	return nil
}

// reachableScopes gives the packages of a format 9 lockfile that are
// reachable from a project the least important scope, dev, unless they
// are flagged optional. The scanner computes their real scope from the
// declarations of the projects and the edges, so a package is only dev if
// every path to it is; the declared scope of a direct dependency is the
// scope of its declaration. Packages no project reaches keep an unknown
// scope, which counts as production.
func (b *builder) reachableScopes() {
	next := make(map[string][]string)
	for _, e := range b.edges {
		next[e.from] = append(next[e.from], e.to)
	}
	seen := make(map[string]bool)
	var stack []string
	for _, r := range b.roots {
		stack = append(stack, r.to)
	}
	for len(stack) > 0 {
		p := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[p] {
			continue
		}
		seen[p] = true
		if pkg := b.pkgs[p]; pkg.Scope == domain.ScopeUnknown {
			pkg.Scope = domain.ScopeDev
		}
		stack = append(stack, next[p]...)
	}
}

// commit adds the packages, edges and roots to the graph.
func (b *builder) commit() error {
	keys := make(map[string]string, len(b.pkgs))
	for _, p := range b.paths {
		pkg, ok := b.pkgs[p]
		if !ok {
			continue
		}
		key, err := b.g.AddPackage(pkg)
		if err != nil {
			return fmt.Errorf("line %d: %w", b.doc.nodes[p].meta.line, err)
		}
		keys[p] = key
	}
	for _, e := range b.edges {
		from, to := keys[e.from], keys[e.to]
		if from == to {
			continue // another peer variant of the same package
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

// identity returns the package name and version of a package entry. A
// version that is not exact (a git or tarball reference without a version
// field) is returned as recorded and marked unresolved; it is never
// guessed.
func (b *builder) identity(m *meta) (name, version string, unresolved bool, err error) {
	keyName, keyVersion, ok, err := splitDepPath(b.doc.format, m.key)
	if err != nil {
		return "", "", false, err
	}
	switch {
	case !ok && m.name == "":
		return "", "", false, fmt.Errorf("package %q has no name", m.key)
	case !ok:
		name = m.name
	case m.name != "" && m.name != keyName:
		return "", "", false, fmt.Errorf("package %q has the conflicting name %q", m.key, m.name)
	default:
		name = keyName
	}
	switch {
	case npm.ExactVersion(keyVersion):
		if m.version != "" && m.version != keyVersion {
			return "", "", false, fmt.Errorf("package %q has the conflicting version %q", m.key, m.version)
		}
		version = keyVersion
	case npm.ExactVersion(m.version):
		version = m.version
	default:
		unresolved = true
		version = cmp.Or(keyVersion, m.version, m.key)
	}
	if unresolved && m.res.typ == "" && m.res.tarball == "" {
		return "", "", false, fmt.Errorf("registry package %q has no exact version", m.key)
	}
	return name, version, unresolved, nil
}

// splitDepPath returns the package name and version (without peer
// dependency suffix) of a dependency path. ok is false for formats 5 and 6
// paths that do not name a registry package, whose name and version are
// then given by the entry's fields.
func splitDepPath(f format, key string) (name, version string, ok bool, err error) {
	switch f {
	case v9:
		name, rest, found := splitNameVersion(key)
		if !found {
			return "", "", false, fmt.Errorf("invalid package key %q", key)
		}
		version, _, err := cutPeers(rest)
		if err != nil {
			return "", "", false, err
		}
		return name, version, true, checkKeyParts(key, name, version)
	case v6:
		rest, isRegistry := strings.CutPrefix(key, "/")
		if !isRegistry {
			return "", "", false, nil
		}
		name, rest, found := splitNameVersion(rest)
		if !found {
			return "", "", false, fmt.Errorf("invalid dependency path %q", key)
		}
		version, _, err := cutPeers(rest)
		if err != nil {
			return "", "", false, err
		}
		return name, version, true, checkKeyParts(key, name, version)
	default: // v5
		rest, isRegistry := strings.CutPrefix(key, "/")
		if !isRegistry {
			return "", "", false, nil
		}
		parts := strings.Split(rest, "/")
		want := 2
		if strings.HasPrefix(rest, "@") {
			want = 3
		}
		if len(parts) != want {
			return "", "", false, fmt.Errorf("invalid dependency path %q", key)
		}
		name = strings.Join(parts[:want-1], "/")
		version, _, _ = strings.Cut(parts[want-1], "_")
		return name, version, true, checkKeyParts(key, name, version)
	}
}

func checkKeyParts(key, name, version string) error {
	if err := npm.CheckName(name); err != nil {
		return fmt.Errorf("dependency path %q: %w", key, err)
	}
	if version == "" {
		return fmt.Errorf("dependency path %q has no version", key)
	}
	return nil
}

// splitNameVersion splits "name@version" and "@scope/name@version" at the
// "@" that ends the name.
func splitNameVersion(s string) (name, version string, ok bool) {
	start := 0
	if strings.HasPrefix(s, "@") {
		start = 1
	}
	i := strings.IndexByte(s[start:], '@')
	if i < 0 {
		return "", "", false
	}
	return s[:start+i], s[start+i+1:], true
}

// cutPeers removes the peer dependency suffix of formats 6 and 9 ("1.0.0(react@18.2.0)").
func cutPeers(s string) (base, peers string, err error) {
	i := strings.IndexByte(s, '(')
	if i < 0 {
		return s, "", nil
	}
	if !strings.HasSuffix(s, ")") || i == 0 {
		return "", "", fmt.Errorf("invalid peer dependency suffix in %q", s)
	}
	return s[:i], s[i:], nil
}

// resolveRef returns the dependency path a reference points at. link is
// true for "link:" references, which point at a local directory (a
// workspace member) that the lockfile describes as an importer, if at all.
func (b *builder) resolveRef(d dep) (depPath string, link bool, err error) {
	ref := d.ref
	if strings.HasPrefix(ref, "link:") {
		return "", true, nil
	}
	switch b.doc.format {
	case v9:
		depPath = refToRelativeV9(ref, d.name)
	case v6:
		switch {
		case strings.HasPrefix(ref, "file:"):
			depPath = ref
		case !strings.Contains(versionPart(ref), "/"):
			depPath = "/" + d.name + "@" + ref
		default:
			depPath = ref
		}
	default: // v5
		switch {
		case strings.HasPrefix(ref, "file:"):
			depPath = ref
		case !strings.Contains(ref, "/"):
			depPath = "/" + d.name + "/" + ref
		default:
			depPath = ref
		}
	}
	if _, ok := b.doc.nodes[depPath]; !ok {
		return "", false, fmt.Errorf("line %d: dependency %q (%s) is not described by the lockfile", d.line, d.name, ref)
	}
	return depPath, false, nil
}

// versionPart returns s up to its peer dependency suffix.
func versionPart(s string) string {
	if i := strings.IndexByte(s, '('); i >= 0 {
		return s[:i]
	}
	return s
}

// refToRelativeV9 turns a format 9 reference into a snapshot key: a bare
// version ("1.0.0(peer@2.0.0)", a URL) belongs to the declared name, while
// "real@1.0.0" (an alias) names its package itself.
func refToRelativeV9(ref, name string) string {
	if strings.HasPrefix(ref, "@") {
		return ref
	}
	at := strings.IndexByte(ref, '@')
	if at < 0 {
		return name + "@" + ref
	}
	colon := strings.IndexByte(ref, ':')
	paren := strings.IndexByte(ref, '(')
	if (colon < 0 || at < colon) && (paren < 0 || at < paren) {
		return ref
	}
	return name + "@" + ref
}

// edgeScope returns the scope of a dependency of a package: resolved peer
// dependencies are listed among the dependencies.
func edgeScope(nd *node, d dep) domain.Scope {
	if d.scope == domain.ScopeProd && nd.meta.peers[d.name] {
		return domain.ScopePeer
	}
	return d.scope
}

// addEdges records the dependency edges of one package.
func (b *builder) addEdges(nd *node) error {
	if _, ok := b.pkgs[nd.depPath]; !ok {
		return nil // a local directory, whose dependencies become roots, or a runtime
	}
	for _, d := range nd.deps {
		t, link, err := b.resolveRef(d)
		if err != nil {
			return err
		}
		if link {
			continue
		}
		scope := edgeScope(nd, d)
		if b.local[t] {
			b.markFirstParty(t, scope)
			continue
		}
		if _, ok := b.runtimes[t]; ok {
			continue // listed on its own
		}
		b.edges = append(b.edges, edge{from: nd.depPath, to: t, scope: scope, line: d.line})
	}
	return nil
}

// markFirstParty records that the local directory at depPath is used with
// scope, and schedules its dependencies to be added as roots when the
// scope is more important than before.
func (b *builder) markFirstParty(depPath string, scope domain.Scope) {
	cur, ok := b.firstParty[depPath]
	if ok && (cur == scope || npm.Weaker(cur, scope) == scope) {
		return
	}
	b.firstParty[depPath] = scope
	b.queue = append(b.queue, depPath)
}

// addRoots records the dependencies of the importers and of local
// directories as the direct dependencies of the project.
func (b *builder) addRoots() error {
	for _, imp := range b.doc.importers {
		if err := b.addRootDeps(imp.deps, domain.ScopeProd, nil); err != nil {
			return err
		}
	}
	for len(b.queue) > 0 {
		t := b.queue[0]
		b.queue = b.queue[1:]
		nd := b.doc.nodes[t]
		if err := b.addRootDeps(nd.deps, b.firstParty[t], nd); err != nil {
			return err
		}
	}
	return nil
}

func (b *builder) addRootDeps(deps []dep, base domain.Scope, from *node) error {
	for _, d := range deps {
		t, link, err := b.resolveRef(d)
		if err != nil {
			return err
		}
		if link {
			continue
		}
		scope := d.scope
		if from != nil {
			scope = edgeScope(from, d)
		}
		scope = npm.Weaker(base, scope)
		if b.local[t] {
			b.markFirstParty(t, scope)
			continue
		}
		if _, ok := b.runtimes[t]; ok {
			b.useRuntime(t, scope)
			continue
		}
		b.roots = append(b.roots, edge{to: t, scope: scope, line: d.line})
	}
	return nil
}
