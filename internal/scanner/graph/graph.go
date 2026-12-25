// SPDX-License-Identifier: AGPL-3.0-or-later

// Package graph builds the dependency graph of a scanned project from the
// results of the ecosystem adapters.
//
// An adapter parses one manifest or lockfile and returns a
// [domain.ParseResult] holding a partial graph. [Build] merges any number of
// such results into one graph and then classifies every package:
//
// Merge rules:
//
//   - Packages are identified by [domain.Package.Key] (the canonical PURL).
//     The same package found in several files is one node; its locations
//     are unioned, a direct relationship wins over a transitive one and the
//     more important scope wins (see [domain.DependencyGraph.AddPackage]).
//   - Edges are unioned. When the same edge is declared with different
//     scopes the more important one is kept (see
//     [domain.DependencyGraph.AddScopedEdge]).
//   - The roots of the merged graph are the union of the roots of every
//     result, plus every package an adapter marked as
//     [domain.RelationshipDirect].
//
// Classification rules, applied after merging:
//
//   - Relationship and depth: roots are direct dependencies with depth 1.
//     Every other package reachable from a root is transitive, with depth
//     equal to the length of the shortest path from a root (a dependency of
//     a direct dependency has depth 2). Cycles are allowed. Packages not
//     reachable from any root keep the relationship the adapter declared
//     and have no depth.
//   - Scope: the scope of one path from the project to a package is the
//     least important scope along it, counting the declared scope of the
//     root (the project's own declaration) and the scope of every edge.
//     Importance is ordered prod > optional > peer > dev, and an unknown
//     scope counts as prod, so missing information never lowers the
//     importance of a package. The scope of a reachable package is the most
//     important scope over all its paths. In particular a package
//     reachable only through dev edges or dev roots is dev, a package
//     reachable through at least one production path is prod, and a
//     package that is only needed through an optional edge is optional.
//     A reachable package whose best path is production is reported as
//     [domain.ScopeProd]. Packages not reachable from any root keep their
//     declared scope.
//
// The merged relationship says whether any file declares a package. One file
// can declare it while it is only a dependency of a dependency in another;
// [Graph.FileRelationship] answers for a single file.
package graph

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Graph is a merged and classified dependency graph. It is read-only after
// [Build] returns and safe for concurrent reads.
type Graph struct {
	g     *domain.DependencyGraph
	depth map[string]int
	files map[fileKey]domain.Relationship
}

// fileKey is a package in one file.
type fileKey struct{ key, path string }

// Node is one package of a [Graph] with its classification.
type Node struct {
	// Key is the canonical PURL that identifies the package.
	Key string
	// Package is a copy of the merged package. Its Scope and Relationship
	// hold the computed classification and its Locations and Origins are
	// sorted.
	Package domain.Package
	// Depth is the length of the shortest path from a root (1 for a direct
	// dependency), or 0 if the package is not reachable from any root.
	Depth int
}

// Reachable reports whether the package is reachable from a root.
func (n Node) Reachable() bool { return n.Depth > 0 }

// Edge is one dependency relation: From depends on To.
type Edge struct {
	From, To string
	// Scope is the declared scope of the relation, [domain.ScopeUnknown]
	// when the adapter did not record one.
	Scope domain.Scope
}

// Build merges the dependency graphs of results and classifies the merged
// graph as described in the package documentation. Nil results and results
// without a graph are skipped. The output does not depend on the order of
// results, except for a package license, which is taken from the first
// result that declares one.
func Build(results ...*domain.ParseResult) (*Graph, error) {
	merged := domain.NewDependencyGraph()
	files := map[fileKey]domain.Relationship{}
	var roots []string
	for i, r := range results {
		if r == nil || r.Graph == nil {
			continue
		}
		src := r.Graph
		for _, key := range src.Keys() {
			p, _ := src.Package(key)
			if _, err := merged.AddPackage(p); err != nil {
				return nil, fmt.Errorf("result %d: package %q: %w", i, key, err)
			}
			if p.Relationship == domain.RelationshipDirect {
				roots = append(roots, key)
			}
		}
		roots = append(roots, src.Roots()...)
		addFileRelationships(files, src)
		for _, from := range src.Keys() {
			for _, to := range src.Dependencies(from) {
				if err := merged.AddScopedEdge(from, to, src.EdgeScope(from, to)); err != nil {
					return nil, fmt.Errorf("result %d: edge %q -> %q: %w", i, from, to, err)
				}
			}
		}
	}
	for _, key := range roots {
		if err := merged.AddRoot(key); err != nil {
			return nil, err
		}
	}
	g := &Graph{g: merged, files: files}
	g.classify()
	return g, nil
}

// addFileRelationships records the relationship of every package of src, the
// result of one file, for the files it was found in. The rules are those for
// the merged graph, applied to src alone.
func addFileRelationships(files map[fileKey]domain.Relationship, src *domain.DependencyGraph) {
	queue := src.Roots()
	for _, key := range src.Keys() {
		if p, _ := src.Package(key); p.Relationship == domain.RelationshipDirect && !src.IsRoot(key) {
			queue = append(queue, key)
		}
	}
	direct := make(map[string]bool, len(queue))
	for _, key := range queue {
		direct[key] = true
	}
	reached := make(map[string]bool, src.Len())
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		for _, d := range src.Dependencies(key) {
			if !reached[d] && !direct[d] {
				reached[d] = true
				queue = append(queue, d)
			}
		}
	}
	for _, key := range src.Keys() {
		p, _ := src.Package(key)
		rel := p.Relationship
		switch {
		case direct[key]:
			rel = domain.RelationshipDirect
		case reached[key]:
			rel = domain.RelationshipTransitive
		}
		for _, l := range p.Locations {
			// Several results can describe the same file, for example one
			// that others include.
			k := fileKey{key, l.Path}
			if old := files[k]; old == domain.RelationshipUnknown || rel == domain.RelationshipDirect {
				files[k] = rel
			}
		}
	}
}

// scopeLevels lists the scope levels from most to least important.
var scopeLevels = []domain.Scope{domain.ScopeProd, domain.ScopeOptional, domain.ScopePeer, domain.ScopeDev}

// rank orders scopes by importance; unknown counts as prod.
func rank(s domain.Scope) int {
	switch s {
	case domain.ScopeDev:
		return 1
	case domain.ScopePeer:
		return 2
	case domain.ScopeOptional:
		return 3
	default:
		return 4
	}
}

// classify computes depth, relationship and scope of every node.
func (g *Graph) classify() {
	roots := g.g.Roots()

	// Depth and relationship: one breadth-first walk from all roots.
	g.depth = make(map[string]int, g.g.Len())
	frontier := slices.Clone(roots)
	for _, r := range roots {
		g.depth[r] = 1
	}
	for depth := 2; len(frontier) > 0; depth++ {
		var next []string
		for _, k := range frontier {
			for _, d := range g.g.Dependencies(k) {
				if _, seen := g.depth[d]; !seen {
					g.depth[d] = depth
					next = append(next, d)
				}
			}
		}
		frontier = next
	}
	for key := range g.depth {
		p, _ := g.g.Package(key)
		if !g.g.IsRoot(key) {
			p.Relationship = domain.RelationshipTransitive
		}
	}

	// Scope: for each level from the most important down, walk from the
	// roots whose declared scope is at least that level, following only
	// edges whose scope is at least that level. A node first reached at
	// level L has L as the most important minimum scope over its paths.
	declared := make(map[string]domain.Scope, len(roots))
	for _, r := range roots {
		p, _ := g.g.Package(r)
		declared[r] = p.Scope
	}
	assigned := make(map[string]domain.Scope, len(g.depth))
	for _, level := range scopeLevels {
		floor := rank(level)
		seen := map[string]bool{}
		var queue []string
		for _, r := range roots {
			if rank(declared[r]) >= floor {
				seen[r] = true
				queue = append(queue, r)
			}
		}
		for len(queue) > 0 {
			k := queue[0]
			queue = queue[1:]
			if _, ok := assigned[k]; !ok {
				assigned[k] = level
			}
			for _, d := range g.g.Dependencies(k) {
				if !seen[d] && rank(g.g.EdgeScope(k, d)) >= floor {
					seen[d] = true
					queue = append(queue, d)
				}
			}
		}
	}
	for key, s := range assigned {
		p, _ := g.g.Package(key)
		p.Scope = s
	}
}

// Len returns the number of packages.
func (g *Graph) Len() int { return g.g.Len() }

// Roots returns the keys of the direct dependencies in ascending order.
func (g *Graph) Roots() []string { return g.g.Roots() }

// Depth returns the depth of the package (1 for a direct dependency) and
// whether it is reachable from a root.
func (g *Graph) Depth(key string) (int, bool) {
	d, ok := g.depth[key]
	return d, ok
}

// FileRelationship returns the relationship of the package in the file at
// path alone. It is [domain.RelationshipUnknown] when the file does not say,
// or does not contain the package.
func (g *Graph) FileRelationship(key, path string) domain.Relationship {
	return g.files[fileKey{key, path}]
}

// Node returns the classified package with the given key.
func (g *Graph) Node(key string) (Node, bool) {
	p, ok := g.g.Package(key)
	if !ok {
		return Node{}, false
	}
	cp := *p
	cp.Locations = slices.Clone(p.Locations)
	slices.SortFunc(cp.Locations, func(a, b domain.Location) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line))
	})
	cp.Origins = slices.Clone(p.Origins)
	slices.SortStableFunc(cp.Origins, domain.CompareOrigins)
	cp.PURL.Qualifiers = slices.Clone(p.PURL.Qualifiers)
	return Node{Key: key, Package: cp, Depth: g.depth[key]}, true
}

// Nodes returns every package in ascending key order.
func (g *Graph) Nodes() []Node {
	keys := g.g.Keys()
	out := make([]Node, 0, len(keys))
	for _, k := range keys {
		n, _ := g.Node(k)
		out = append(out, n)
	}
	return out
}

// Edges returns every edge ordered by From, then To.
func (g *Graph) Edges() []Edge {
	var out []Edge
	for _, from := range g.g.Keys() {
		for _, to := range g.g.Dependencies(from) {
			out = append(out, Edge{From: from, To: to, Scope: g.g.EdgeScope(from, to)})
		}
	}
	return out
}

// Dependencies returns the keys the package depends on, sorted.
func (g *Graph) Dependencies(key string) []string { return g.g.Dependencies(key) }

// Dependents returns the keys of packages that depend on the package,
// sorted.
func (g *Graph) Dependents(key string) []string { return g.g.Dependents(key) }

// Paths returns up to limit paths from a root to the package; see
// [domain.DependencyGraph.Paths].
func (g *Graph) Paths(key string, limit int) [][]string { return g.g.Paths(key, limit) }
