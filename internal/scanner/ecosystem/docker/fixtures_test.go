// SPDX-License-Identifier: AGPL-3.0-or-later

package docker_test

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/docker"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
)

// scanDir scans dir with only the container image adapter registered.
func scanDir(t *testing.T, dir string) *scanner.Result {
	t.Helper()
	reg, err := scanner.NewRegistry(docker.Adapter{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Scan(context.Background(), dir, scanner.Options{Registry: reg})
	if err != nil {
		t.Fatalf("scan %s: %v", dir, err)
	}
	return res
}

func dockerCases(t *testing.T) []*fixture.Case {
	t.Helper()
	all, err := fixture.Discover(testutil.FixturesDir(t))
	if err != nil {
		t.Fatal(err)
	}
	var out []*fixture.Case
	for _, c := range all {
		if c.Ecosystem == "docker" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatal("no docker fixture cases")
	}
	return out
}

// TestFixtureCorpus checks every docker case of the regression corpus:
// the scan must report exactly the expected images (name, version, direct
// flag and source file), coverage and exit code.
func TestFixtureCorpus(t *testing.T) {
	for _, c := range dockerCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			res := scanDir(t, c.Dir)
			exp := c.Expected

			reasons := res.ExitReasons(time.Now())
			if code := int(domain.ResolveExitCode(reasons)); code != exp.ExitCode {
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
				name, version, source string
				direct                bool
			}
			got := map[pk]bool{}
			for _, n := range res.Graph.Nodes() {
				for _, l := range n.Package.Locations {
					got[pk{n.Package.Name, n.Package.Version, l.Path, n.Package.Relationship == domain.RelationshipDirect}] = true
				}
			}
			want := map[pk]bool{}
			for _, p := range exp.Packages {
				want[pk{p.Name, p.Version, p.Source, p.Direct != nil && *p.Direct}] = true
			}
			for k := range want {
				if !got[k] {
					t.Errorf("missing image %s@%s in %s (direct=%v)", k.name, k.version, k.source, k.direct)
				}
			}
			for k := range got {
				if !want[k] {
					t.Errorf("unexpected image %s@%s in %s (direct=%v)", k.name, k.version, k.source, k.direct)
				}
			}
		})
	}
}

// TestFixtureGolden locks the complete scan result of every docker case:
// images with PURL, scope, locations, origin and digest, unresolved
// references and coverage.
func TestFixtureGolden(t *testing.T) {
	for _, c := range dockerCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(dump(scanDir(t, c.Dir))); err != nil {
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
	Locations    []string `json:"locations"`
	Resolved     string   `json:"resolved,omitempty"`
	Integrity    string   `json:"integrity,omitempty"`
	Unresolved   bool     `json:"unresolved,omitempty"`
}

type dumpRequirement struct {
	Name      string `json:"name"`
	Specifier string `json:"specifier,omitempty"`
	Kind      string `json:"kind"`
	Scope     string `json:"scope,omitempty"`
	Location  string `json:"location"`
}

type dumpFile struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type dumpResult struct {
	Coverage     []dumpFile        `json:"coverage"`
	Packages     []dumpNode        `json:"packages"`
	Requirements []dumpRequirement `json:"requirements"`
}

func loc(l domain.Location) string {
	if l.Line > 0 {
		return l.Path + ":" + strconv.Itoa(l.Line)
	}
	return l.Path
}

func dump(res *scanner.Result) dumpResult {
	d := dumpResult{Coverage: []dumpFile{}, Packages: []dumpNode{}, Requirements: []dumpRequirement{}}
	for _, f := range res.Coverage.Files {
		d.Coverage = append(d.Coverage, dumpFile{f.Path, string(f.Status), f.Detail})
	}
	for _, n := range res.Graph.Nodes() {
		p := n.Package
		dn := dumpNode{Key: n.Key, Name: p.Name, Version: p.Version, Scope: string(p.Scope),
			Relationship: string(p.Relationship), Locations: []string{},
			Resolved: p.Resolved, Integrity: p.Integrity, Unresolved: p.Unresolved}
		for _, l := range p.Locations {
			dn.Locations = append(dn.Locations, loc(l))
		}
		d.Packages = append(d.Packages, dn)
	}
	for _, q := range res.Requirements {
		d.Requirements = append(d.Requirements, dumpRequirement{
			Name: q.Name, Specifier: q.Specifier, Kind: string(q.Kind), Scope: string(q.Scope), Location: loc(q.Location),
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
