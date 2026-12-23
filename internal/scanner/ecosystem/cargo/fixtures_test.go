// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/cargo"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
)

// scanDir scans dir with only the Cargo adapter registered.
func scanDir(t *testing.T, dir string) *scanner.Result {
	t.Helper()
	reg, err := scanner.NewRegistry(cargo.Adapter{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Scan(context.Background(), dir, scanner.Options{Registry: reg})
	if err != nil {
		t.Fatalf("scan %s: %v", dir, err)
	}
	return res
}

func cargoCases(t *testing.T) []*fixture.Case {
	t.Helper()
	all, err := fixture.Discover(testutil.FixturesDir(t))
	if err != nil {
		t.Fatal(err)
	}
	var out []*fixture.Case
	for _, c := range all {
		if c.Ecosystem == "cargo" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatal("no cargo fixture cases")
	}
	return out
}

// TestFixtureCorpus checks every cargo case of the regression corpus: the
// scan must report exactly the expected packages (name, version,
// direct flag and source file), coverage and exit code.
func TestFixtureCorpus(t *testing.T) {
	for _, c := range cargoCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			res := scanDir(t, c.Dir)
			exp := c.Expected

			reasons := res.ExitReasons(time.Now())
			code := int(domain.ResolveExitCode(reasons))
			if code != exp.ExitCode {
				t.Errorf("exit code %d, want %d (reasons %v)", code, exp.ExitCode, reasons)
			}
			var gotReasons []string
			for _, r := range reasons {
				if !slices.Contains(gotReasons, string(r.Code)) {
					gotReasons = append(gotReasons, string(r.Code))
				}
			}
			if !sameSet(gotReasons, exp.ExitReasons) {
				t.Errorf("exit reasons %v, want %v", gotReasons, exp.ExitReasons)
			}

			var parsed, failed, unsupported []string
			for _, f := range res.Coverage.Files {
				switch f.Status {
				case domain.FileScanned:
					parsed = append(parsed, f.Path)
				case domain.FileParseError:
					failed = append(failed, f.Path)
				case domain.FileUnsupported:
					unsupported = append(unsupported, f.Path)
				}
			}
			if !sameSet(parsed, exp.Coverage.Parsed) || !sameSet(failed, exp.Coverage.Failed) || !sameSet(unsupported, exp.Coverage.Unsupported) {
				t.Errorf("coverage parsed=%v failed=%v unsupported=%v, want %+v", parsed, failed, unsupported, exp.Coverage)
			}

			type pk struct {
				name, version string
				direct        bool
			}
			got := map[pk][]string{}
			for _, n := range res.Graph.Nodes() {
				k := pk{n.Package.PURL.Name, n.Package.Version, n.Package.Relationship == domain.RelationshipDirect}
				for _, l := range n.Package.Locations {
					got[k] = append(got[k], l.Path)
				}
			}
			want := map[pk]string{}
			for _, p := range exp.Packages {
				direct := p.Direct != nil && *p.Direct
				want[pk{p.Name, p.Version, direct}] = p.Source
			}
			for k, src := range want {
				locs, ok := got[k]
				if !ok {
					t.Errorf("missing package %s@%s (direct=%v)", k.name, k.version, k.direct)
					continue
				}
				if src != "" && !slices.Contains(locs, src) {
					t.Errorf("package %s@%s found in %v, want %s", k.name, k.version, locs, src)
				}
			}
			for k := range got {
				if _, ok := want[k]; !ok {
					t.Errorf("unexpected package %s@%s (direct=%v)", k.name, k.version, k.direct)
				}
			}
		})
	}
}

// TestFixtureGolden locks the complete scan result of every cargo case:
// packages with scope, relationship, depth and locations, edges with
// scope, requirements and coverage.
func TestFixtureGolden(t *testing.T) {
	for _, c := range cargoCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			res := scanDir(t, c.Dir)
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(dump(res)); err != nil {
				t.Fatal(err)
			}
			golden.Assert(t, filepath.Join("fixtures", c.Name+".json"), buf.Bytes())
		})
	}
}

type dumpNode struct {
	Key          string   `json:"key"`
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Scope        string   `json:"scope,omitempty"`
	Relationship string   `json:"relationship,omitempty"`
	Depth        int      `json:"depth"`
	Locations    []string `json:"locations"`
	Resolved     string   `json:"resolved,omitempty"`
	Integrity    string   `json:"integrity,omitempty"`
}

type dumpEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Scope string `json:"scope,omitempty"`
}

type dumpRequirement struct {
	Name      string   `json:"name,omitempty"`
	Specifier string   `json:"specifier,omitempty"`
	Extras    []string `json:"extras,omitempty"`
	Marker    string   `json:"marker,omitempty"`
	Hashes    []string `json:"hashes,omitempty"`
	Kind      string   `json:"kind"`
	Source    string   `json:"source,omitempty"`
	Editable  bool     `json:"editable,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	Location  string   `json:"location"`
	Package   string   `json:"package,omitempty"`
}

type dumpFile struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type dumpResult struct {
	Coverage     []dumpFile        `json:"coverage"`
	Packages     []dumpNode        `json:"packages"`
	Edges        []dumpEdge        `json:"edges"`
	Requirements []dumpRequirement `json:"requirements"`
}

func loc(l domain.Location) string {
	if l.Line > 0 {
		return l.Path + ":" + itoa(l.Line)
	}
	return l.Path
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func dump(res *scanner.Result) dumpResult {
	d := dumpResult{Coverage: []dumpFile{}, Packages: []dumpNode{}, Edges: []dumpEdge{}, Requirements: []dumpRequirement{}}
	for _, f := range res.Coverage.Files {
		d.Coverage = append(d.Coverage, dumpFile{f.Path, string(f.Status), f.Detail})
	}
	for _, n := range res.Graph.Nodes() {
		dn := dumpNode{Key: n.Key, Name: n.Package.Name, Version: n.Package.Version, Scope: string(n.Package.Scope),
			Relationship: string(n.Package.Relationship), Depth: n.Depth, Locations: []string{},
			Resolved: n.Package.Resolved, Integrity: n.Package.Integrity}
		for _, l := range n.Package.Locations {
			dn.Locations = append(dn.Locations, loc(l))
		}
		d.Packages = append(d.Packages, dn)
	}
	for _, e := range res.Graph.Edges() {
		d.Edges = append(d.Edges, dumpEdge{e.From, e.To, string(e.Scope)})
	}
	for _, q := range res.Requirements {
		d.Requirements = append(d.Requirements, dumpRequirement{
			Name: q.Name, Specifier: q.Specifier, Extras: q.Extras, Marker: q.Marker, Hashes: q.Hashes,
			Kind: string(q.Kind), Source: q.Source, Editable: q.Editable, Scope: string(q.Scope),
			Location: loc(q.Location), Package: q.Package,
		})
	}
	return d
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}
