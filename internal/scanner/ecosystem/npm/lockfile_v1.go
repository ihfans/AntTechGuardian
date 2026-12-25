// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// node is one entry of a lockfile version 1 "dependencies" tree.
type node struct {
	name      string // the name it is installed under (an alias if aliased)
	parent    *node  // nil for top-level entries
	children  map[string]*node
	version   string
	resolved  string
	integrity string
	dev       bool
	optional  bool
	bundled   bool
	requires  map[string]string
	line      int

	local bool   // a "file:" directory: first-party code
	key   string // graph key of a third-party package
	pkg   *domain.Package
	alias []domain.Alias
}

func (n *node) path() string {
	if n.parent == nil {
		return n.name
	}
	return n.parent.path() + " > " + n.name
}

// v1 holds the state of one lockfile version 1 parse.
type v1 struct {
	ctx   context.Context
	file  string
	top   map[string]*node
	all   []*node
	g     *domain.DependencyGraph
	count int
}

func parseV1(ctx context.Context, fsys fs.FS, file string, r *reader, manifest *manifest) (*domain.DependencyGraph, error) {
	s := &v1{ctx: ctx, file: file, g: domain.NewDependencyGraph()}
	top, err := s.readDeps(r, nil, 1)
	if err != nil {
		return nil, err
	}
	s.top = top
	s.checkAliases(manifest, ReadReplacements(fsys, path.Dir(file)))
	for _, n := range s.all {
		if err := s.addNode(n); err != nil {
			return nil, err
		}
	}
	for _, n := range s.all {
		if err := s.addEdges(n); err != nil {
			return nil, err
		}
	}
	if err := s.addRoots(manifest); err != nil {
		return nil, err
	}
	return s.g, nil
}

// readDeps reads a "dependencies" object whose entries are children of
// parent.
func (s *v1) readDeps(r *reader, parent *node, depth int) (map[string]*node, error) {
	if depth > maxNesting {
		return nil, fmt.Errorf("dependencies are nested deeper than %d levels", maxNesting)
	}
	out := make(map[string]*node)
	err := r.object("dependencies", func(name string, line int) error {
		if s.count++; s.count%checkEvery == 0 {
			if err := s.ctx.Err(); err != nil {
				return err
			}
		}
		if err := checkName(name); err != nil {
			return err
		}
		n := &node{name: name, parent: parent, line: line}
		if err := s.readEntry(r, n, depth); err != nil {
			return fmt.Errorf("%s: %w", n.path(), err)
		}
		out[name] = n
		s.all = append(s.all, n)
		return nil
	})
	return out, err
}

func (s *v1) readEntry(r *reader, n *node, depth int) error {
	return r.object("entry", func(key string, _ int) error {
		switch key {
		case "version":
			return r.value(key, &n.version)
		case "resolved":
			return r.value(key, &n.resolved)
		case "integrity":
			return r.value(key, &n.integrity)
		case "dev":
			return r.value(key, &n.dev)
		case "optional":
			return r.value(key, &n.optional)
		case "bundled":
			return r.value(key, &n.bundled)
		case "requires":
			return r.value(key, &n.requires)
		case "dependencies":
			children, err := s.readDeps(r, n, depth+1)
			n.children = children
			return err
		default:
			var skip json.RawMessage
			return r.value(key, &skip)
		}
	})
}

// addNode adds the package of n to the graph, unless n is first-party.
func (s *v1) addNode(n *node) error {
	if n.version == "" {
		return fmt.Errorf("%s: no version", n.path())
	}
	name, version := n.name, n.version
	if real, spec, ok, err := parseAlias(n.version); err != nil {
		return fmt.Errorf("%s: %w", n.path(), err)
	} else if ok {
		name, version = real, spec
	} else if rest, ok := strings.CutPrefix(version, "file:"); ok && !tarballPath(rest) {
		n.local = true
		return nil
	}
	pkg, err := newPackage(name, version, flagScope(n.dev, n.optional, false, false),
		domain.Location{Path: s.file, Line: n.line})
	if err != nil {
		return fmt.Errorf("%s: %w", n.path(), err)
	}
	pkg.Resolved, pkg.Integrity, pkg.Bundled = n.resolved, n.integrity, n.bundled
	if !exactVersion(version) {
		// A git or tarball dependency records its source in place of a
		// version; keep it as the source when none is given.
		pkg.Unresolved = true
		if pkg.Resolved == "" {
			pkg.Resolved = n.version
		}
	}
	withAliases(pkg, n.alias)
	key, err := s.g.AddPackage(pkg)
	if err != nil {
		return fmt.Errorf("%s: %w", n.path(), err)
	}
	n.key, n.pkg = key, pkg
	return nil
}

// checkAliases is like the method of [v2] for a lockfile version 1.
func (s *v1) checkAliases(m *manifest, rules *Replacements) {
	checks := map[*node]*AliasCheck{}
	check := func(n *node) *AliasCheck {
		c := checks[n]
		if c == nil {
			real := n.name
			if r, _, ok, err := parseAlias(n.version); ok && err == nil {
				real = r
			} else if rest, ok := strings.CutPrefix(n.version, "file:"); ok && !tarballPath(rest) {
				return nil
			}
			c = &AliasCheck{Name: n.name, Real: real, Location: domain.Location{Path: s.file, Line: n.line}, Bundled: n.bundled}
			if c.Name != c.Real && rules.Backing(c.Name, nil, c.Real) == BackingConfirmed {
				c.Project(BackingConfirmed, domain.Location{})
			}
			checks[n] = c
		}
		return c
	}
	if m != nil {
		at := path.Join(path.Dir(s.file), manifestName)
		for _, d := range m.declarations() {
			if n := s.top[d.name]; n != nil {
				if c := check(n); c != nil {
					c.Project(rules.Backing(d.name, []string{d.spec}, c.Real), domain.Location{Path: at, Line: d.line})
				}
			}
		}
	}
	for _, n := range s.all {
		check(n)
		for name, spec := range n.requires {
			dep := s.resolve(n, name)
			if dep == nil {
				continue
			}
			c := check(dep)
			switch {
			case c == nil || c.Name == c.Real:
			case check(n) == nil:
				c.Project(BackingUnknown, domain.Location{}) // a local directory; its manifest is not read
			default:
				c.Package(SpecBacking(name, spec, c.Real), domain.Location{Path: s.file, Line: n.line})
			}
		}
	}
	for n, c := range checks {
		if a, ok := c.Result(true, rules != nil); ok {
			n.alias = []domain.Alias{a}
		}
	}
}

// resolve finds the node that satisfies a dependency on name from n: its
// own nested dependencies first, then those of each ancestor, then the
// top level.
func (s *v1) resolve(n *node, name string) *node {
	for cur := n; cur != nil; cur = cur.parent {
		if c, ok := cur.children[name]; ok {
			return c
		}
	}
	return s.top[name]
}

// edgeScope infers the scope of the edge from n to dep. Version 1 merges
// optionalDependencies into "requires", but npm flags a package optional
// when every path to it passes an optional edge. So an optional package
// required by a package that is neither optional nor dev is required
// through an optional edge.
func edgeScope(n, dep *node) domain.Scope {
	if dep.optional && !n.optional && !n.dev {
		return domain.ScopeOptional
	}
	return domain.ScopeProd
}

func (s *v1) addEdges(n *node) error {
	if n.local {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(n.requires)) {
		dep := s.resolve(n, name)
		if dep == nil || dep.local || dep.key == n.key {
			continue
		}
		if err := s.g.AddScopedEdge(n.key, dep.key, edgeScope(n, dep)); err != nil {
			return fmt.Errorf("%s: %w", n.path(), err)
		}
	}
	return nil
}

// addRoots marks the direct dependencies. They come from the package.json
// next to the lockfile, which version 1 does not repeat. Without it, the
// top-level entries that no other entry requires are the roots: a direct
// dependency that is also required by another package is then reported
// as transitive.
func (s *v1) addRoots(m *manifest) error {
	type root struct {
		n     *node
		scope domain.Scope
	}
	var roots []root
	if m != nil {
		for _, d := range m.declarations() {
			if n := s.top[d.name]; n != nil {
				roots = append(roots, root{n, d.scope})
			}
		}
	} else {
		required := make(map[*node]bool)
		for _, n := range s.all {
			for name := range n.requires {
				if dep := s.resolve(n, name); dep != nil {
					required[dep] = true
				}
			}
		}
		for _, name := range slices.Sorted(maps.Keys(s.top)) {
			if n := s.top[name]; !required[n] {
				roots = append(roots, root{n, flagScope(n.dev, n.optional, false, false)})
			}
		}
	}
	seen := make(map[*node]bool)
	for len(roots) > 0 {
		r := roots[0]
		roots = roots[1:]
		if !r.n.local {
			if err := addRoot(s.g, r.n.pkg, r.scope); err != nil {
				return err
			}
			continue
		}
		// A linked local directory: its requirements are direct
		// dependencies of the project too.
		if seen[r.n] {
			continue
		}
		seen[r.n] = true
		for _, name := range slices.Sorted(maps.Keys(r.n.requires)) {
			if dep := s.resolve(r.n, name); dep != nil {
				roots = append(roots, root{dep, r.scope})
			}
		}
	}
	return nil
}
