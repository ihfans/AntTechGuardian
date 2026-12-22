// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"reflect"
	"testing"
)

// buildGraph creates the graph
//
//	root a ─> b ─> d
//	root c ─> b, c ─> d, d ─> b (cycle)
func buildGraph(t *testing.T) (*DependencyGraph, map[string]string) {
	t.Helper()
	g := NewDependencyGraph()
	keys := map[string]string{}
	for _, n := range []string{"a", "b", "c", "d", "orphan"} {
		k, err := g.AddPackage(mustPackage(t, "pkg:npm/"+n+"@1.0.0", n, Location{Path: "package-lock.json"}))
		if err != nil {
			t.Fatal(err)
		}
		keys[n] = k
	}
	for _, r := range []string{"a", "c"} {
		if err := g.AddRoot(keys[r]); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range [][2]string{{"a", "b"}, {"b", "d"}, {"c", "b"}, {"c", "d"}, {"d", "b"}, {"a", "b"}} {
		if err := g.AddEdge(keys[e[0]], keys[e[1]]); err != nil {
			t.Fatal(err)
		}
	}
	return g, keys
}

func TestGraphPathsAndDepth(t *testing.T) {
	g, k := buildGraph(t)
	if g.Len() != 5 {
		t.Fatalf("Len = %d", g.Len())
	}
	gotPaths := g.Paths(k["d"], 0)
	want := [][]string{
		{k["c"], k["d"]},
		{k["a"], k["b"], k["d"]},
		{k["c"], k["b"], k["d"]},
	}
	if !reflect.DeepEqual(gotPaths, want) {
		t.Errorf("Paths(d) = %v, want %v", gotPaths, want)
	}
	if got := g.Paths(k["d"], 1); !reflect.DeepEqual(got, want[:1]) {
		t.Errorf("Paths(d, 1) = %v", got)
	}
	if got := g.Paths(k["a"], 0); !reflect.DeepEqual(got, [][]string{{k["a"]}}) {
		t.Errorf("Paths(a) = %v", got)
	}
	if got := g.Paths(k["orphan"], 0); len(got) != 0 {
		t.Errorf("Paths(orphan) = %v, want none", got)
	}
	if got := g.Paths("pkg:npm/missing@1", 0); got != nil {
		t.Errorf("Paths(missing) = %v", got)
	}

	for name, want := range map[string]int{"a": 1, "c": 1, "b": 2, "d": 2} {
		if got, ok := g.Depth(k[name]); !ok || got != want {
			t.Errorf("Depth(%s) = %d, %v; want %d", name, got, ok, want)
		}
	}
	if _, ok := g.Depth(k["orphan"]); ok {
		t.Error("orphan should be unreachable")
	}
	if got := g.Dependents(k["b"]); !reflect.DeepEqual(got, []string{k["a"], k["c"], k["d"]}) {
		t.Errorf("Dependents(b) = %v", got)
	}
	if got := g.Dependencies(k["a"]); !reflect.DeepEqual(got, []string{k["b"]}) {
		t.Errorf("Dependencies(a) = %v (duplicate edges must collapse)", got)
	}
	if p, _ := g.Package(k["a"]); p.Relationship != RelationshipDirect {
		t.Errorf("root relationship = %q", p.Relationship)
	}
	if !g.IsRoot(k["c"]) || g.IsRoot(k["b"]) {
		t.Error("IsRoot wrong")
	}
}

func TestGraphErrors(t *testing.T) {
	g, k := buildGraph(t)
	if err := g.AddEdge(k["a"], "pkg:npm/missing@1"); err == nil {
		t.Error("edge to unknown package accepted")
	}
	if err := g.AddEdge("pkg:npm/missing@1", k["a"]); err == nil {
		t.Error("edge from unknown package accepted")
	}
	if err := g.AddEdge(k["a"], k["a"]); err == nil {
		t.Error("self edge accepted")
	}
	if err := g.AddRoot("pkg:npm/missing@1"); err == nil {
		t.Error("unknown root accepted")
	}
	if _, err := g.AddPackage(&Package{Name: "x"}); err == nil {
		t.Error("invalid package accepted")
	}
}

func TestGraphMergesDuplicates(t *testing.T) {
	g := NewDependencyGraph()
	first, _ := NewPackage("pkg:npm/x@1.0.0", "x", ScopeDev, RelationshipTransitive, Location{Path: "a/package-lock.json"})
	second, _ := NewPackage("pkg:npm/x@1.0.0", "x", ScopeProd, RelationshipDirect, Location{Path: "b/package-lock.json"})
	k1, _ := g.AddPackage(first)
	k2, _ := g.AddPackage(second)
	if k1 != k2 || g.Len() != 1 {
		t.Fatalf("duplicate not merged: %q %q len=%d", k1, k2, g.Len())
	}
	p, _ := g.Package(k1)
	if p.Scope != ScopeProd || p.Relationship != RelationshipDirect || len(p.Locations) != 2 {
		t.Errorf("merge result = %+v", p)
	}
	if len(first.Locations) != 1 {
		t.Error("AddPackage mutated the caller's package")
	}
	// Unknown scope counts as production and must not be downgraded.
	third, _ := NewPackage("pkg:npm/y@1.0.0", "y", ScopeUnknown, RelationshipUnknown)
	dev, _ := NewPackage("pkg:npm/y@1.0.0", "y", ScopeDev, RelationshipTransitive)
	ky, _ := g.AddPackage(third)
	_, _ = g.AddPackage(dev)
	if p, _ := g.Package(ky); p.Scope != ScopeUnknown || p.Relationship != RelationshipTransitive {
		t.Errorf("unknown scope merge = %q/%q", p.Scope, p.Relationship)
	}
}

func TestGraphMergesOrigin(t *testing.T) {
	g := NewDependencyGraph()
	bundled, _ := NewPackage("pkg:npm/z@1.0.0", "z", ScopeProd, RelationshipTransitive)
	bundled.Bundled = true
	fetched, _ := NewPackage("pkg:npm/z@1.0.0", "z", ScopeProd, RelationshipTransitive)
	fetched.Resolved = "https://registry.npmjs.org/z/-/z-1.0.0.tgz"
	fetched.Integrity = "sha512-AAAA"
	other, _ := NewPackage("pkg:npm/z@1.0.0", "z", ScopeProd, RelationshipTransitive)
	other.Resolved = "https://example.invalid/z.tgz"
	k, _ := g.AddPackage(bundled)
	_, _ = g.AddPackage(fetched)
	_, _ = g.AddPackage(other)
	p, _ := g.Package(k)
	if p.Bundled || p.Resolved != fetched.Resolved || p.Integrity != fetched.Integrity {
		t.Errorf("origin merge = %+v", p)
	}

	declared, _ := NewPackage("pkg:npm/r@1.0.0", "r", ScopeProd, RelationshipDirect)
	declared.Unresolved = true
	locked, _ := NewPackage("pkg:npm/r@1.0.0", "r", ScopeProd, RelationshipDirect)
	kr, _ := g.AddPackage(declared)
	if p, _ := g.Package(kr); !p.Unresolved {
		t.Error("unresolved flag lost")
	}
	_, _ = g.AddPackage(locked)
	if p, _ := g.Package(kr); p.Unresolved {
		t.Error("a resolved copy must clear the unresolved flag")
	}
}

func TestGraphPathsBoundedOnDenseGraph(t *testing.T) {
	// A layered graph with 2^10 distinct paths to the sink.
	g := NewDependencyGraph()
	add := func(name string) string {
		k, err := g.AddPackage(mustPackage(t, "pkg:npm/"+name+"@1.0.0", name))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	prev := []string{add("root")}
	_ = g.AddRoot(prev[0])
	for layer := range 10 {
		cur := []string{add("l" + string(rune('a'+layer)) + "0"), add("l" + string(rune('a'+layer)) + "1")}
		for _, p := range prev {
			for _, c := range cur {
				_ = g.AddEdge(p, c)
			}
		}
		prev = cur
	}
	sink := add("sink")
	for _, p := range prev {
		_ = g.AddEdge(p, sink)
	}
	if got := len(g.Paths(sink, 0)); got != DefaultMaxPaths {
		t.Errorf("got %d paths, want %d", got, DefaultMaxPaths)
	}
	if got := len(g.Paths(sink, 5000)); got != 1024 {
		t.Errorf("got %d paths with large limit, want 1024", got)
	}
}

func TestGraphEdgeScope(t *testing.T) {
	g, k := buildGraph(t)
	if s := g.EdgeScope(k["a"], k["b"]); s != ScopeUnknown {
		t.Errorf("unscoped edge scope = %q", s)
	}
	if s := g.EdgeScope(k["a"], k["orphan"]); s != ScopeUnknown {
		t.Errorf("missing edge scope = %q", s)
	}
	if err := g.AddScopedEdge(k["a"], k["orphan"], "bogus"); err == nil {
		t.Error("invalid scope accepted")
	}
	steps := []struct {
		add  Scope
		want Scope
	}{
		{ScopeDev, ScopeDev},
		{ScopePeer, ScopePeer},
		{ScopeDev, ScopePeer}, // never downgraded
		{ScopeOptional, ScopeOptional},
		{ScopeProd, ScopeProd},
		{ScopeUnknown, ScopeProd}, // unknown does not replace a known prod
		{ScopeDev, ScopeProd},
	}
	for i, st := range steps {
		if err := g.AddScopedEdge(k["a"], k["orphan"], st.add); err != nil {
			t.Fatal(err)
		}
		if got := g.EdgeScope(k["a"], k["orphan"]); got != st.want {
			t.Errorf("step %d: scope = %q, want %q", i, got, st.want)
		}
	}
	// A dev edge merged with an unscoped declaration of the same edge
	// becomes unknown, which counts as production.
	if err := g.AddScopedEdge(k["c"], k["orphan"], ScopeDev); err != nil {
		t.Fatal(err)
	}
	if err := g.AddEdge(k["c"], k["orphan"]); err != nil {
		t.Fatal(err)
	}
	if got := g.EdgeScope(k["c"], k["orphan"]); got != ScopeUnknown {
		t.Errorf("dev + unscoped = %q, want unknown", got)
	}
	if got := g.Dependencies(k["a"]); !reflect.DeepEqual(got, []string{k["b"], k["orphan"]}) {
		t.Errorf("edges duplicated: %v", got)
	}
}
