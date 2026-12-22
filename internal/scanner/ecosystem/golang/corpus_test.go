// SPDX-License-Identifier: AGPL-3.0-or-later

package golang_test

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/golang"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
)

func goCases(t *testing.T) []*fixture.Case {
	t.Helper()
	cases, err := fixture.Discover(testutil.FixturesDir(t))
	if err != nil {
		t.Fatal(err)
	}
	var out []*fixture.Case
	for _, c := range cases {
		if c.Ecosystem == "go" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatal("no go fixture cases")
	}
	return out
}

func scanCase(t *testing.T, dir string) *scanner.Result {
	t.Helper()
	reg, err := scanner.NewRegistry(golang.Adapter{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Scan(context.Background(), dir, scanner.Options{Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestFixtureCorpus scans every go case of the shared corpus and checks
// the packages, their relationship and source file, and the coverage
// against expected.json.
func TestFixtureCorpus(t *testing.T) {
	for _, c := range goCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			res := scanCase(t, c.Dir)
			exp := c.Expected

			var parsed []string
			for _, f := range res.Coverage.Files {
				if f.Status == domain.FileScanned {
					parsed = append(parsed, f.Path)
				} else {
					t.Errorf("file %s: %s (%s)", f.Path, f.Status, f.Detail)
				}
			}
			want := slices.Sorted(slices.Values(exp.Coverage.Parsed))
			if !slices.Equal(parsed, want) {
				t.Errorf("parsed files = %v, want %v", parsed, want)
			}
			if reasons := res.ExitReasons(time.Now()); (len(reasons) == 0) != (exp.ExitCode == fixture.ExitOK) {
				t.Errorf("exit reasons %v, expected exit code %d", reasons, exp.ExitCode)
			}

			type pkg struct {
				name, version string
				direct        bool
			}
			got := make(map[pkg][]string)
			for _, n := range res.Graph.Nodes() {
				k := pkg{n.Package.Name, n.Package.Version, n.Package.Relationship == domain.RelationshipDirect}
				for _, l := range n.Package.Locations {
					got[k] = append(got[k], l.Path)
				}
			}
			if len(got) != len(exp.Packages) {
				t.Errorf("got %d packages, want %d", len(got), len(exp.Packages))
			}
			for _, p := range exp.Packages {
				k := pkg{p.Name, p.Version, p.Direct != nil && *p.Direct}
				locs, ok := got[k]
				if !ok {
					t.Errorf("missing package %s@%s direct=%v", p.Name, p.Version, k.direct)
					continue
				}
				if p.Source != "" && !slices.Contains(locs, p.Source) {
					t.Errorf("package %s@%s found in %v, want %s", p.Name, p.Version, locs, p.Source)
				}
				delete(got, k)
			}
			for k := range got {
				t.Errorf("unexpected package %s@%s direct=%v", k.name, k.version, k.direct)
			}
		})
	}
}

// goldenNode is the golden form of one graph node.
type goldenNode struct {
	PURL         string   `json:"purl"`
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Relationship string   `json:"relationship"`
	Scope        string   `json:"scope"`
	Depth        int      `json:"depth"`
	Locations    []string `json:"locations"`
}

// TestFixtureGolden records the complete merged graph of every go case,
// including PURLs and line numbers, as a golden file.
func TestFixtureGolden(t *testing.T) {
	for _, c := range goCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			res := scanCase(t, c.Dir)
			var nodes []goldenNode
			for _, n := range res.Graph.Nodes() {
				gn := goldenNode{
					PURL:         n.Key,
					Name:         n.Package.Name,
					Version:      n.Package.Version,
					Relationship: string(n.Package.Relationship),
					Scope:        string(n.Package.Scope),
					Depth:        n.Depth,
				}
				for _, l := range n.Package.Locations {
					gn.Locations = append(gn.Locations, fmt.Sprintf("%s:%d", l.Path, l.Line))
				}
				nodes = append(nodes, gn)
			}
			out, err := json.MarshalIndent(map[string]any{"roots": res.Graph.Roots(), "packages": nodes}, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			golden.Assert(t, filepath.Join("corpus", c.Name+".json"), append(out, '\n'))
		})
	}
}
