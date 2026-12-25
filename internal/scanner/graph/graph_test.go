// SPDX-License-Identifier: AGPL-3.0-or-later

package graph

import (
	"reflect"
	"slices"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph/graphtest"
)

func build(t *testing.T, results ...*domain.ParseResult) *Graph {
	t.Helper()
	g, err := Build(results...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestBuildClassification(t *testing.T) {
	g := build(t, graphtest.Results()...)
	type want struct {
		scope domain.Scope
		rel   domain.Relationship
		depth int
	}
	const (
		prod = domain.ScopeProd
		dev  = domain.ScopeDev
		opt  = domain.ScopeOptional
		peer = domain.ScopePeer
		dir  = domain.RelationshipDirect
		tr   = domain.RelationshipTransitive
	)
	cases := map[string]want{
		"app-a":            {prod, dir, 1},
		"app-b":            {prod, dir, 1},
		"devtool":          {dev, dir, 1},
		"extra":            {dev, dir, 1},
		graphtest.EvilName: {prod, dir, 1},
		"left":             {prod, tr, 2},
		"right":            {prod, tr, 2},
		"shared":           {prod, tr, 3}, // diamond, also reachable via dev
		"cyc1":             {prod, tr, 4},
		"cyc2":             {prod, tr, 5},
		"devhelper":        {dev, tr, 3}, // only via a dev edge
		"devonly":          {dev, tr, 2},
		"devleaf":          {dev, tr, 3},
		"opt":              {opt, tr, 2}, // optional edge beats the dev root
		"optchild":         {opt, tr, 3},
		"peerdep":          {peer, tr, 2},
		"orphan":           {prod, tr, 0}, // unreachable keeps declared values
	}
	if g.Len() != len(cases) {
		t.Fatalf("Len = %d, want %d", g.Len(), len(cases))
	}
	for name, w := range cases {
		n, ok := g.Node(graphtest.Key(name, "1.0.0"))
		if !ok {
			t.Errorf("%s missing", name)
			continue
		}
		got := want{n.Package.Scope, n.Package.Relationship, n.Depth}
		if got != w {
			t.Errorf("%s = %+v, want %+v", name, got, w)
		}
		if d, ok := g.Depth(n.Key); ok != n.Reachable() || d != n.Depth {
			t.Errorf("%s Depth = %d,%v", name, d, ok)
		}
	}
	wantRoots := []string{}
	for _, n := range []string{"app-a", "app-b", "devtool", "extra", graphtest.EvilName} {
		wantRoots = append(wantRoots, graphtest.Key(n, "1.0.0"))
	}
	slices.Sort(wantRoots)
	if got := g.Roots(); !reflect.DeepEqual(got, wantRoots) {
		t.Errorf("Roots = %v, want %v", got, wantRoots)
	}
}

func TestBuildMerge(t *testing.T) {
	g := build(t, graphtest.Results()...)
	n, _ := g.Node(graphtest.Key("app-b", "1.0.0"))
	wantLocs := []domain.Location{{Path: "package-lock.json"}, {Path: "web/package-lock.json"}}
	if !reflect.DeepEqual(n.Package.Locations, wantLocs) {
		t.Errorf("app-b locations = %v", n.Package.Locations)
	}
	left, shared := graphtest.Key("left", "1.0.0"), graphtest.Key("shared", "1.0.0")
	var edge *Edge
	for _, e := range g.Edges() {
		if e.From == left && e.To == shared {
			edge = &e
		}
	}
	if edge == nil || edge.Scope != domain.ScopeUnknown {
		t.Errorf("merged edge left->shared = %+v, want unknown scope (unscoped beats dev)", edge)
	}
	if got := len(g.Edges()); got != 15 {
		t.Errorf("edges = %d, want 15", got)
	}
	paths := g.Paths(shared, 0)
	if len(paths) != 3 {
		t.Errorf("Paths(shared) = %v, want 3 paths", paths)
	}
	if got := g.Dependents(shared); len(got) != 3 {
		t.Errorf("Dependents(shared) = %v", got)
	}
	if got := g.Dependencies(left); len(got) != 2 {
		t.Errorf("Dependencies(left) = %v", got)
	}
}

func TestBuildOrderIndependent(t *testing.T) {
	r := graphtest.Results()
	g1 := build(t, r[0], r[1])
	g2 := build(t, r[1], nil, r[0], &domain.ParseResult{})
	if !reflect.DeepEqual(g1.Nodes(), g2.Nodes()) {
		t.Error("nodes depend on result order")
	}
	if !reflect.DeepEqual(g1.Edges(), g2.Edges()) {
		t.Error("edges depend on result order")
	}
}

func TestBuildDoesNotModifyInput(t *testing.T) {
	r := graphtest.Results()
	before, _ := r[0].Graph.Package(graphtest.Key("left", "1.0.0"))
	snapshot := *before
	build(t, r...)
	after, _ := r[0].Graph.Package(graphtest.Key("left", "1.0.0"))
	if !reflect.DeepEqual(snapshot, *after) {
		t.Errorf("input changed: %+v -> %+v", snapshot, *after)
	}
}

func TestBuildEmpty(t *testing.T) {
	g := build(t)
	if g.Len() != 0 || len(g.Nodes()) != 0 || len(g.Edges()) != 0 || len(g.Roots()) != 0 {
		t.Error("empty build is not empty")
	}
	if _, ok := g.Node("pkg:npm/x@1"); ok {
		t.Error("Node found in empty graph")
	}
}

func TestNodeIsCopy(t *testing.T) {
	g := build(t, graphtest.Results()...)
	key := graphtest.Key("app-b", "1.0.0")
	n, _ := g.Node(key)
	n.Package.Locations[0].Path = "changed"
	n.Package.Scope = domain.ScopeDev
	again, _ := g.Node(key)
	if again.Package.Locations[0].Path == "changed" || again.Package.Scope != domain.ScopeProd {
		t.Error("Node exposes internal state")
	}
}

// TestFileRelationship: the relationship in one file does not depend on what
// other files declare, and with one file it is the merged one.
func TestFileRelationship(t *testing.T) {
	results := graphtest.Results()
	g := build(t, results...)
	const (
		root, web  = "package-lock.json", "web/package-lock.json"
		direct     = domain.RelationshipDirect
		transitive = domain.RelationshipTransitive
	)
	for _, tc := range []struct {
		name, path string
		want       domain.Relationship
	}{
		{"app-a", root, direct},
		{"app-a", web, domain.RelationshipUnknown}, // not in that file
		{"app-b", root, direct},
		{"app-b", web, direct},
		{"extra", web, direct},
		{"left", root, transitive},
		{"left", web, transitive}, // not reached there, but the adapter says so
		{"opt", web, transitive},
		{"cyc1", root, transitive},
		{"missing", root, domain.RelationshipUnknown},
	} {
		if got := g.FileRelationship(graphtest.Key(tc.name, "1.0.0"), tc.path); got != tc.want {
			t.Errorf("%s in %s = %q, want %q", tc.name, tc.path, got, tc.want)
		}
	}
	for _, r := range results {
		one := build(t, r)
		for _, n := range one.Nodes() {
			for _, l := range n.Package.Locations {
				if got := one.FileRelationship(n.Key, l.Path); got != n.Package.Relationship {
					t.Errorf("%s: %q in the file, %q merged", n.Key, got, n.Package.Relationship)
				}
			}
		}
	}

	// Direct in one file, transitive in the second, not known in the third.
	file := func(path string, rel domain.Relationship, viaTop bool) *domain.ParseResult {
		dg := domain.NewDependencyGraph()
		add := func(name string, rel domain.Relationship) string {
			p, err := domain.NewPackage(graphtest.Key(name, "1.0.0"), name, domain.ScopeProd, rel, domain.Location{Path: path})
			if err != nil {
				t.Fatal(err)
			}
			key, err := dg.AddPackage(p)
			if err != nil {
				t.Fatal(err)
			}
			return key
		}
		key := add("shared", rel)
		if viaTop {
			top := add("top", direct)
			if err := dg.AddEdge(top, key); err != nil {
				t.Fatal(err)
			}
		}
		return &domain.ParseResult{Graph: dg}
	}
	files := []*domain.ParseResult{file("a", direct, false), file("b", domain.RelationshipUnknown, true), file("c", domain.RelationshipUnknown, false)}
	for range 2 {
		g = build(t, files...)
		key := graphtest.Key("shared", "1.0.0")
		if a, b, c := g.FileRelationship(key, "a"), g.FileRelationship(key, "b"), g.FileRelationship(key, "c"); a != direct || b != transitive || c != domain.RelationshipUnknown {
			t.Errorf("a %q, b %q, c %q", a, b, c)
		}
		if n, _ := g.Node(key); n.Package.Relationship != direct || n.Depth != 1 {
			t.Errorf("merged %+v", n)
		}
		slices.Reverse(files)
	}
}
