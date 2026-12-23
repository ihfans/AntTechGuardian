// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

// ladder builds a graph with one root and n layers of two packages, each
// depending on both packages of the next layer, down to "target". It has
// 2^n paths to the target.
func ladder(t *testing.T, n int, cycle bool) (*graph.Graph, string) {
	t.Helper()
	g := domain.NewDependencyGraph()
	add := func(name string) string {
		p, err := domain.NewPackage("pkg:npm/"+name+"@1.0.0", name, domain.ScopeProd, domain.RelationshipUnknown, domain.Location{Path: "x.lock"})
		if err != nil {
			t.Fatal(err)
		}
		k, err := g.AddPackage(p)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	edge := func(from, to string) {
		if err := g.AddEdge(from, to); err != nil {
			t.Fatal(err)
		}
	}
	root := add("root")
	if err := g.AddRoot(root); err != nil {
		t.Fatal(err)
	}
	prev := []string{root}
	for i := range n {
		layer := []string{add(fmt.Sprintf("a%d", i)), add(fmt.Sprintf("b%d", i))}
		for _, p := range prev {
			for _, l := range layer {
				edge(p, l)
			}
		}
		prev = layer
	}
	target := add("target")
	for _, p := range prev {
		edge(p, target)
	}
	if cycle {
		edge(target, root)
	}
	// An orphan that depends on the target is on no path.
	edge(add("orphan"), target)
	out, err := graph.Build(&domain.ParseResult{Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	return out, target
}

func TestCountPaths(t *testing.T) {
	for _, cycle := range []bool{false, true} {
		g, target := ladder(t, 5, cycle)
		if n, exact := countPaths(g, target, pathCountBudget); n != 32 || !exact {
			t.Errorf("cycle %v: %d exact %v, want 32", cycle, n, exact)
		}
	}
	g, target := ladder(t, 60, false)
	lp := newLookupPaths(g, target, 3)
	if lp.PathsTotalExact || len(lp.Paths) != 3 || lp.PathsTotal < 3 {
		t.Errorf("2^60 paths: %d shown, total %d exact %v", len(lp.Paths), lp.PathsTotal, lp.PathsTotalExact)
	}
	if lp := newLookupPaths(g, "pkg:npm/orphan@1.0.0", 3); lp.Paths == nil || lp.PathsTotal != 0 || !lp.PathsTotalExact {
		t.Errorf("orphan: %+v", lp)
	}
}

const hostile = "a\x1b[31mred\x07 \u202egnp\u202c \u200bzero \u009b2J \x7f\U000e0041 caf\u00e9"

func assertPrintable(t *testing.T, what, s string) {
	t.Helper()
	for _, r := range s {
		if r != '\n' && !unicode.IsPrint(r) {
			t.Fatalf("%s: unprintable %U in %q", what, r, s)
		}
	}
}

func TestProseNeutralizesUntrustedText(t *testing.T) {
	got := prose(hostile + "\nsecond\tline \xff")
	assertPrintable(t, "prose", got)
	want := `a\u001b[31mred\u0007 \u202egnp\u202c \u200bzero \u009b2J \u007f\udb40\udc41 café second line \xff`
	if got != want {
		t.Errorf("prose = %s\nwant    %s", got, want)
	}
	if got := prose(strings.Repeat("é", maxProse+5)); got != strings.Repeat("é", maxProse)+"..." {
		t.Errorf("long text not bounded: %d bytes", len(got))
	}
}

func TestWriteSafeJSONIsLossless(t *testing.T) {
	var buf bytes.Buffer
	if err := writeSafeJSON(&buf, map[string]string{"k": hostile}); err != nil {
		t.Fatal(err)
	}
	assertPrintable(t, "JSON", buf.String())
	var back map[string]string
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || back["k"] != hostile {
		t.Errorf("round trip = %q (%v)", back["k"], err)
	}
}

// TestLookupMessageMaps checks the message IDs that are chosen through
// maps, which the literal check in TestMessageIDsExist does not see.
func TestLookupMessageMaps(t *testing.T) {
	loc, err := i18n.New("en")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range scopeKeys {
		loc.T(k)
	}
	for _, k := range relationshipKeys {
		loc.T(k)
	}
	for _, k := range explainStatusKeys {
		loc.T(k, map[string]any{})
	}
	for _, k := range confidenceKeys {
		loc.T(k)
	}
	loc.T("explain_result_unknown_finding", map[string]any{})
	if m := loc.Missing(); len(m) > 0 {
		t.Errorf("missing: %v", m)
	}
}
