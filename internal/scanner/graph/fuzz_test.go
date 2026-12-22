// SPDX-License-Identifier: AGPL-3.0-or-later

package graph_test

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"reflect"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/reporting/graphexport"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph/graphtest"
)

var fuzzScopes = []domain.Scope{domain.ScopeUnknown, domain.ScopeProd, domain.ScopeOptional, domain.ScopePeer, domain.ScopeDev}

func scopeRank(s domain.Scope) int {
	switch s {
	case domain.ScopeDev:
		return 1
	case domain.ScopePeer:
		return 2
	case domain.ScopeOptional:
		return 3
	}
	return 4
}

// decode turns arbitrary bytes into two parse results over the same set of
// up to 16 packages. data[0] selects the node count; the next byte per node
// selects root membership (bit 0), declared scope (bits 1-3) and a
// tricky name (bit 4); the rest is read as (from, to, scope) edge triples,
// alternating between the two results.
func decode(t *testing.T, data []byte) []*domain.ParseResult {
	t.Helper()
	if len(data) == 0 {
		return nil
	}
	n := 1 + int(data[0])%16
	data = data[1:]
	gs := []*domain.DependencyGraph{domain.NewDependencyGraph(), domain.NewDependencyGraph()}
	keys := make([]string, n)
	for i := range n {
		var b byte
		if i < len(data) {
			b = data[i]
		}
		name := fmt.Sprintf("p%d", i)
		if b&16 != 0 {
			name = fmt.Sprintf("%s%d", graphtest.EvilName, i)
		}
		scope := fuzzScopes[int(b>>1&7)%len(fuzzScopes)]
		for gi, g := range gs {
			p, err := domain.NewPackage(graphtest.Key(name, "1.0.0"), name, scope, domain.RelationshipUnknown,
				domain.Location{Path: fmt.Sprintf("f%d.lock", gi)})
			if err != nil {
				t.Fatal(err)
			}
			k, err := g.AddPackage(p)
			if err != nil {
				t.Fatal(err)
			}
			keys[i] = k
		}
		if b&1 != 0 {
			if err := gs[i%2].AddRoot(keys[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n < len(data) {
		data = data[n:]
	} else {
		data = nil
	}
	for i := 0; i+2 < len(data); i += 3 {
		from, to := keys[int(data[i])%n], keys[int(data[i+1])%n]
		if from == to {
			continue
		}
		scope := fuzzScopes[int(data[i+2])%len(fuzzScopes)]
		if err := gs[(i/3)%2].AddScopedEdge(from, to, scope); err != nil {
			t.Fatal(err)
		}
	}
	return []*domain.ParseResult{{Graph: gs[0]}, {Graph: gs[1]}}
}

func exportAll(t *testing.T, g *graph.Graph) [3][]byte {
	t.Helper()
	var out [3]bytes.Buffer
	if err := graphexport.WriteJSON(&out[0], g); err != nil {
		t.Fatal(err)
	}
	if err := graphexport.WriteDOT(&out[1], g); err != nil {
		t.Fatal(err)
	}
	if err := graphexport.WriteGraphML(&out[2], g); err != nil {
		t.Fatal(err)
	}
	return [3][]byte{out[0].Bytes(), out[1].Bytes(), out[2].Bytes()}
}

// FuzzBuild builds graphs from arbitrary edge lists and checks that the
// builder never panics, that its output is independent of input order and
// deterministic, that the classification invariants hold and that the
// GraphML export is well-formed XML.
func FuzzBuild(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{3, 1, 0, 0, 0, 1, 0, 1, 2, 4})
	f.Add([]byte{5, 1, 3, 16, 0, 0, 0, 1, 0, 1, 2, 3, 2, 1, 0, 3, 4, 1})
	f.Add([]byte{15, 0xff, 0x11, 2, 4, 6, 8, 1, 3, 5, 7, 9, 11, 13, 15, 17, 0, 1, 2, 1, 2, 3, 2, 0, 4})
	f.Fuzz(func(t *testing.T, data []byte) {
		results := decode(t, data)
		g, err := graph.Build(results...)
		if err != nil {
			t.Fatal(err)
		}
		var rev []*domain.ParseResult
		for i := len(results) - 1; i >= 0; i-- {
			rev = append(rev, results[i])
		}
		g2, err := graph.Build(rev...)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(g.Nodes(), g2.Nodes()) || !reflect.DeepEqual(g.Edges(), g2.Edges()) {
			t.Fatal("result depends on input order")
		}
		if a, b := exportAll(t, g), exportAll(t, g2); !reflect.DeepEqual(a, b) {
			t.Fatal("exports are not deterministic")
		}

		nodes := map[string]graph.Node{}
		for _, n := range g.Nodes() {
			nodes[n.Key] = n
			isRoot := false
			for _, r := range g.Roots() {
				isRoot = isRoot || r == n.Key
			}
			if isRoot != (n.Depth == 1) {
				t.Fatalf("%s: root=%v depth=%d", n.Key, isRoot, n.Depth)
			}
			if isRoot != (n.Package.Relationship == domain.RelationshipDirect) {
				t.Fatalf("%s: root=%v relationship=%q", n.Key, isRoot, n.Package.Relationship)
			}
			if n.Reachable() && !isRoot && n.Package.Relationship != domain.RelationshipTransitive {
				t.Fatalf("%s: reachable non-root is %q", n.Key, n.Package.Relationship)
			}
		}
		for _, e := range g.Edges() {
			from, to := nodes[e.From], nodes[e.To]
			if !from.Reachable() {
				continue
			}
			if !to.Reachable() || to.Depth > from.Depth+1 {
				t.Fatalf("edge %s -> %s: depth %d -> %d", e.From, e.To, from.Depth, to.Depth)
			}
			if want := min(scopeRank(from.Package.Scope), scopeRank(e.Scope)); scopeRank(to.Package.Scope) < want {
				t.Fatalf("edge %s -> %s: scope %q -> %q via %q", e.From, e.To, from.Package.Scope, to.Package.Scope, e.Scope)
			}
		}

		dec := xml.NewDecoder(bytes.NewReader(exportAll(t, g)[2]))
		for {
			if _, err := dec.Token(); err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				t.Fatalf("GraphML is not well-formed: %v", err)
			}
		}
	})
}
