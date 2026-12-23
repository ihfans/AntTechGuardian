// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"fmt"
	"slices"
)

// DefaultMaxPaths is the number of dependency paths [DependencyGraph.Paths]
// returns when called with a non-positive limit. Graphs with many shared
// dependencies can have an exponential number of paths, so callers always get
// a bounded result.
const DefaultMaxPaths = 50

// DependencyGraph is a directed graph of packages. Nodes are keyed by
// [Package.Key]; an edge from A to B means A depends on B. Direct
// dependencies of the scanned project are the graph roots. Cycles are allowed
// and handled by every traversal.
//
// The zero value is not usable; create graphs with [NewDependencyGraph]. A
// DependencyGraph is not safe for concurrent mutation.
type DependencyGraph struct {
	nodes      map[string]*Package
	deps       map[string][]string // sorted, deduplicated
	dependents map[string][]string // sorted, deduplicated
	roots      []string            // sorted, deduplicated
	// edgeScopes holds the scope of edges declared with a known scope.
	// Edges without an entry have [ScopeUnknown]. Allocated lazily.
	edgeScopes map[[2]string]Scope
}

// NewDependencyGraph returns an empty graph.
func NewDependencyGraph() *DependencyGraph {
	return &DependencyGraph{
		nodes:      make(map[string]*Package),
		deps:       make(map[string][]string),
		dependents: make(map[string][]string),
	}
}

// AddPackage validates p and adds it to the graph, returning its key. If a
// package with the same key exists, the information of p is merged into the
// existing node (locations are unioned, direct beats transitive, production
// scope beats dev). The graph keeps its own copy of p.
func (g *DependencyGraph) AddPackage(p *Package) (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	key := p.Key()
	if existing, ok := g.nodes[key]; ok {
		existing.merge(p)
		return key, nil
	}
	cp := *p
	cp.Locations = slices.Clone(p.Locations)
	cp.Origins = p.origins()
	g.nodes[key] = &cp
	return key, nil
}

// AddRoot marks the package with the given key as a direct dependency of the
// scanned project and sets its relationship to direct.
func (g *DependencyGraph) AddRoot(key string) error {
	p, ok := g.nodes[key]
	if !ok {
		return fmt.Errorf("unknown package %q", key)
	}
	p.Relationship = RelationshipDirect
	g.roots = insertSorted(g.roots, key)
	return nil
}

// AddEdge records that the package from depends on the package to. Both
// packages must already be in the graph. Self-dependencies are rejected.
// The edge scope is [ScopeUnknown]; see [DependencyGraph.AddScopedEdge].
func (g *DependencyGraph) AddEdge(from, to string) error {
	return g.AddScopedEdge(from, to, ScopeUnknown)
}

// AddScopedEdge is like [DependencyGraph.AddEdge] but also records the
// scope of the dependency relation, for example [ScopeDev] when from lists
// to as a development dependency. If the edge already exists, the more
// important scope is kept, with the same order as for packages: production
// (or unknown) first, then optional, peer and dev.
func (g *DependencyGraph) AddScopedEdge(from, to string, scope Scope) error {
	if !scope.Valid() {
		return fmt.Errorf("invalid scope %q", scope)
	}
	if _, ok := g.nodes[from]; !ok {
		return fmt.Errorf("unknown package %q", from)
	}
	if _, ok := g.nodes[to]; !ok {
		return fmt.Errorf("unknown package %q", to)
	}
	if from == to {
		return fmt.Errorf("package %q cannot depend on itself", from)
	}
	_, exists := slices.BinarySearch(g.deps[from], to)
	if exists {
		cur := g.EdgeScope(from, to)
		if scopeRank(scope) < scopeRank(cur) || (scopeRank(scope) == scopeRank(cur) && scope == ScopeUnknown) {
			return nil
		}
	}
	g.deps[from] = insertSorted(g.deps[from], to)
	g.dependents[to] = insertSorted(g.dependents[to], from)
	edge := [2]string{from, to}
	if scope == ScopeUnknown {
		delete(g.edgeScopes, edge)
		return nil
	}
	if g.edgeScopes == nil {
		g.edgeScopes = make(map[[2]string]Scope)
	}
	g.edgeScopes[edge] = scope
	return nil
}

// EdgeScope returns the scope recorded for the edge from -> to. It returns
// [ScopeUnknown] for edges added without a scope and for missing edges.
func (g *DependencyGraph) EdgeScope(from, to string) Scope {
	return g.edgeScopes[[2]string{from, to}]
}

// Len returns the number of packages in the graph.
func (g *DependencyGraph) Len() int { return len(g.nodes) }

// Package returns the package with the given key. The returned pointer refers
// to the graph's node and must not be modified concurrently with graph use.
func (g *DependencyGraph) Package(key string) (*Package, bool) {
	p, ok := g.nodes[key]
	return p, ok
}

// Keys returns all package keys in ascending order.
func (g *DependencyGraph) Keys() []string {
	keys := make([]string, 0, len(g.nodes))
	for k := range g.nodes {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Roots returns the keys of the direct dependencies in ascending order.
func (g *DependencyGraph) Roots() []string { return slices.Clone(g.roots) }

// IsRoot reports whether key is a direct dependency of the project.
func (g *DependencyGraph) IsRoot(key string) bool {
	_, ok := slices.BinarySearch(g.roots, key)
	return ok
}

// Dependencies returns the keys the given package depends on, sorted.
func (g *DependencyGraph) Dependencies(key string) []string { return slices.Clone(g.deps[key]) }

// Dependents returns the keys of packages that depend on the given package,
// sorted.
func (g *DependencyGraph) Dependents(key string) []string {
	return slices.Clone(g.dependents[key])
}

// Depth returns the length of the shortest path from a root to the package:
// 1 for a direct dependency, 2 for a dependency of a direct dependency, and
// so on. It returns false if the package is not reachable from any root.
func (g *DependencyGraph) Depth(key string) (int, bool) {
	if _, ok := g.nodes[key]; !ok {
		return 0, false
	}
	seen := make(map[string]bool, len(g.nodes))
	frontier := make([]string, 0, len(g.roots))
	for _, r := range g.roots {
		seen[r] = true
		frontier = append(frontier, r)
	}
	for depth := 1; len(frontier) > 0; depth++ {
		var next []string
		for _, k := range frontier {
			if k == key {
				return depth, true
			}
			for _, d := range g.deps[k] {
				if !seen[d] {
					seen[d] = true
					next = append(next, d)
				}
			}
		}
		frontier = next
	}
	return 0, false
}

// Paths returns up to limit dependency paths that lead from a root to the
// package with the given key. Each path lists package keys starting at a root
// and ending at key; a direct dependency has the one-element path [key].
// Paths never repeat a node, so cycles are skipped. The result is
// deterministic: shorter paths first, then lexical order. A non-positive
// limit means [DefaultMaxPaths].
func (g *DependencyGraph) Paths(key string, limit int) [][]string {
	if _, ok := g.nodes[key]; !ok {
		return nil
	}
	if limit <= 0 {
		limit = DefaultMaxPaths
	}
	// Walk the reverse edges from the target towards the roots, breadth
	// first, so the shortest paths are found first. Each queue entry is a
	// reversed partial path (target first).
	var out [][]string
	queue := [][]string{{key}}
	for len(queue) > 0 && len(out) < limit {
		rev := queue[0]
		queue = queue[1:]
		head := rev[len(rev)-1]
		if g.IsRoot(head) {
			path := slices.Clone(rev)
			slices.Reverse(path)
			out = append(out, path)
			if len(out) == limit {
				break
			}
		}
		// Bound the work: never keep more pending partial paths than needed
		// to explore a reasonably wide graph.
		if len(queue) > limit*len(g.nodes)+1 {
			continue
		}
		for _, parent := range g.dependents[head] {
			if slices.Contains(rev, parent) {
				continue
			}
			ext := make([]string, len(rev)+1)
			copy(ext, rev)
			ext[len(rev)] = parent
			queue = append(queue, ext)
		}
	}
	slices.SortStableFunc(out, func(a, b []string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return slices.Compare(a, b)
	})
	return out
}

// insertSorted inserts s into the sorted slice xs unless it is present.
func insertSorted(xs []string, s string) []string {
	i, found := slices.BinarySearch(xs, s)
	if found {
		return xs
	}
	return slices.Insert(xs, i, s)
}
