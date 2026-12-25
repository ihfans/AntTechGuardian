// SPDX-License-Identifier: AGPL-3.0-or-later

package bun

import (
	"context"
	"fmt"
	"io/fs"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// target is what a "packages" key stands for: an entry, or a workspace
// member that Bun finds by its name.
type target struct {
	e      *entry
	member *workspace
}

// firstParty reports whether the target is code of the project itself.
func (t target) firstParty() bool { return t.member != nil || t.e.kind.firstParty() }

// builder turns a parsed lockfile into graph nodes, edges and roots.
type builder struct {
	file string
	fsys fs.FS
	doc  *document
	g    *domain.DependencyGraph

	nodes map[string]target          // by "packages" key
	pkgs  map[*entry]*domain.Package // third-party entries
	locs  map[string]domain.Location // first location by name@version
	edges []edge
	roots []edge // from is nil
	// firstParty holds the scope of every local directory reached so
	// far; queue holds the ones whose dependencies still have to be added
	// as roots.
	firstParty map[*entry]domain.Scope
	queue      []*entry
	aliases    map[*entry][]domain.Alias
}

// edge is a dependency between two entries.
type edge struct {
	from, to *entry
	scope    domain.Scope
	line     int
}

func (b *builder) build(ctx context.Context) error {
	b.nodes = make(map[string]target, len(b.doc.entries))
	b.pkgs = make(map[*entry]*domain.Package, len(b.doc.entries))
	b.locs = make(map[string]domain.Location)
	b.firstParty = make(map[*entry]domain.Scope)
	if err := b.index(); err != nil {
		return err
	}
	b.checkAliases()
	for i, e := range b.doc.entries {
		if i%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if err := b.addPackage(e); err != nil {
			return fmt.Errorf("line %d: package %q: %w", e.line, e.key, err)
		}
	}
	for i, e := range b.doc.entries {
		if i%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if err := b.addEdges(e); err != nil {
			return err
		}
	}
	if err := b.addRoots(); err != nil {
		return err
	}
	b.reachableScopes()
	return b.commit()
}

// index maps every "packages" key to what it stands for. From
// lockfileVersion 1, Bun also finds a workspace member by its name, unless
// a dependency of the root with that name takes the key.
func (b *builder) index() error {
	if b.doc.version > 0 {
		for _, w := range b.doc.workspaces {
			if w.path != "" {
				b.nodes[w.name] = target{member: w}
			}
		}
	}
	for _, e := range b.doc.entries {
		if e.kind == resWorkspace {
			b.nodes[e.key] = target{member: b.doc.member(e.res)}
			continue
		}
		if cur, ok := b.nodes[e.key]; ok && (cur.member == nil || e.kind == resFolder) {
			return fmt.Errorf("line %d: package key %q is used twice", e.line, e.key)
		}
		b.nodes[e.key] = target{e: e}
	}
	return nil
}

// addPackage builds the package of a third-party entry.
func (b *builder) addPackage(e *entry) error {
	if e.kind.firstParty() {
		return nil
	}
	version, unresolved := e.res, e.kind != resNPM
	id := e.name + "@" + version
	loc, ok := b.locs[id]
	if !ok {
		loc = domain.Location{Path: b.file, Line: e.line}
		b.locs[id] = loc
	}
	pkg, err := npm.NewPackage(e.name, version, domain.ScopeUnknown, loc)
	if err != nil {
		return err
	}
	pkg.Integrity = e.integrity
	pkg.Unresolved = unresolved
	pkg.Bundled = e.bundled
	switch e.kind {
	case resNPM:
		pkg.Resolved = e.registry
	case resGit:
		pkg.Resolved = cutRef(e.res) + "#" + e.tag
	case resGitHub:
		// The tag is "owner-repo-commit"; the commit follows the last "-".
		commit := e.tag[strings.LastIndexByte(e.tag, '-')+1:]
		pkg.Resolved = cutRef(e.res) + "#" + commit
	default:
		pkg.Resolved = e.res
	}
	pkg.Origins = []domain.Origin{{
		Location:  domain.Location{Path: b.file, Line: e.line},
		Resolved:  pkg.Resolved,
		VCS:       e.kind == resGit || e.kind == resGitHub,
		Integrity: pkg.Integrity,
		Bundled:   pkg.Bundled,
		Aliases:   b.aliases[e],
	}}
	b.pkgs[e] = pkg
	return nil
}

// cutRef removes the "#ref" suffix of a git resolution.
func cutRef(res string) string {
	if i := strings.LastIndexByte(res, '#'); i >= 0 {
		return res[:i]
	}
	return res
}

// find resolves a dependency the way Bun does: from the install path of
// the dependent, the nearest key that holds the name wins, walking up to
// the top level.
func (b *builder) find(from []string, name string) (target, bool) {
	for i := len(from); i >= 0; i-- {
		key := name
		if i > 0 {
			key = strings.Join(from[:i], "/") + "/" + name
		}
		if t, ok := b.nodes[key]; ok {
			return t, true
		}
	}
	return target{}, false
}

// resolve finds the target of one dependency. ok is false for a
// dependency that Bun left unresolved: an optional dependency listed as
// "unresolved", or an optional or peer dependency without a package.
func (b *builder) resolve(from []string, in *info, d dep, owner string) (target, bool, error) {
	if d.scope == domain.ScopeOptional && in.unresolved[d.name] {
		return target{}, false, nil
	}
	t, ok := b.find(from, d.name)
	if !ok {
		if d.mayStayUnresolved() {
			return target{}, false, nil
		}
		return target{}, false, fmt.Errorf("line %d: %s dependency %q of %s is not described by the lockfile", d.line, d.scope, d.name, owner)
	}
	return t, true, nil
}

// addEdges records the dependency edges of a third-party entry.
func (b *builder) addEdges(e *entry) error {
	if e.kind.firstParty() {
		return nil // its dependencies become roots
	}
	for _, d := range e.deps {
		t, ok, err := b.resolve(e.segs, &e.info, d, fmt.Sprintf("package %q", e.key))
		if err != nil || !ok {
			return err
		}
		if t.firstParty() {
			b.markFirstParty(t, d.scope)
			continue
		}
		b.edges = append(b.edges, edge{from: e, to: t.e, scope: d.scope, line: d.line})
	}
	return nil
}

// markFirstParty records that a local directory is used with scope, and
// schedules its dependencies to be added as roots when the scope is more
// important than before. Workspace members need nothing: their
// dependencies are roots already.
func (b *builder) markFirstParty(t target, scope domain.Scope) {
	if t.e == nil || (t.e.kind != resFolder && t.e.kind != resLink) {
		return
	}
	cur, ok := b.firstParty[t.e]
	if ok && (cur == scope || npm.Weaker(cur, scope) == scope) {
		return
	}
	b.firstParty[t.e] = scope
	b.queue = append(b.queue, t.e)
}

// addRoots records the dependencies of the workspaces and of local
// directories as the direct dependencies of the project.
func (b *builder) addRoots() error {
	for _, w := range b.doc.workspaces {
		from := b.installPath(w)
		owner := fmt.Sprintf("workspace %q", w.path)
		if err := b.addRootDeps(from, &w.info, domain.ScopeProd, owner); err != nil {
			return err
		}
	}
	for len(b.queue) > 0 {
		e := b.queue[0]
		b.queue = b.queue[1:]
		if err := b.addRootDeps(e.segs, &e.info, b.firstParty[e], fmt.Sprintf("package %q", e.key)); err != nil {
			return err
		}
	}
	return nil
}

// installPath returns the path from which the dependencies of a workspace are
// found.
func (b *builder) installPath(w *workspace) []string {
	if w.path == "" {
		return nil
	}
	if t, ok := b.nodes[w.name]; ok && t.member != w {
		// A root dependency took the member's name: Bun keeps the member's
		// dependencies under "./name".
		return []string{".", w.name}
	}
	return []string{w.name}
}

func (b *builder) addRootDeps(from []string, in *info, base domain.Scope, owner string) error {
	for _, d := range in.deps {
		t, ok, err := b.resolve(from, in, d, owner)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		scope := npm.Weaker(base, d.scope)
		if t.firstParty() {
			b.markFirstParty(t, scope)
			continue
		}
		b.roots = append(b.roots, edge{to: t.e, scope: scope, line: d.line})
	}
	return nil
}

// reachableScopes gives the packages reachable from a project the least
// important scope, dev. Bun does not record whether a package is only used
// in development; the scanner computes the real scope from the
// declarations of the projects and the edges, so a package is only dev if
// every path to it is. Packages no project reaches keep an unknown scope,
// which counts as production.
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
}

// commit adds the packages, edges and roots to the graph.
func (b *builder) commit() error {
	keys := make(map[*entry]string, len(b.pkgs))
	for _, e := range b.doc.entries {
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
			continue // a package that depends on its own name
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
