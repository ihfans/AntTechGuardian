// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions_test

import (
	"bytes"
	"cmp"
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
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
	"github.com/ihfans/AntTechGuardian/internal/testutil"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fixture"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
)

// scanDir scans dir with the GitHub Actions adapter, and the one that reads
// the Dockerfiles of actions.
func scanDir(t *testing.T, dir string) *scanner.Result {
	t.Helper()
	reg, err := scanner.NewRegistry(githubactions.Adapter{}, docker.Adapter{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Scan(context.Background(), dir, scanner.Options{Registry: reg})
	if err != nil {
		t.Fatalf("scan %s: %v", dir, err)
	}
	return res
}

func actionCases(t *testing.T) []*fixture.Case {
	t.Helper()
	all, err := fixture.Discover(testutil.FixturesDir(t))
	if err != nil {
		t.Fatal(err)
	}
	var out []*fixture.Case
	for _, c := range all {
		if c.Ecosystem == "github-actions" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatal("no GitHub Actions fixture cases")
	}
	return out
}

// TestFixtureCorpus checks every GitHub Actions case of the regression corpus:
// the scan must report exactly the expected packages (name, version,
// ecosystem, direct flag and first source file), coverage and exit code.
func TestFixtureCorpus(t *testing.T) {
	for _, c := range actionCases(t) {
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
				name, version, ecosystem, source string
				direct                           bool
			}
			got := map[pk]bool{}
			for _, n := range res.Graph.Nodes() {
				p := n.Package
				got[pk{p.Name, p.Version, string(p.Ecosystem), p.Locations[0].Path, p.Relationship == domain.RelationshipDirect}] = true
			}
			want := map[pk]bool{}
			for _, p := range exp.Packages {
				eco := cmp.Or(p.Ecosystem, string(domain.EcosystemGitHubActions))
				want[pk{p.Name, p.Version, eco, p.Source, p.Direct != nil && *p.Direct}] = true
			}
			for k := range want {
				if !got[k] {
					t.Errorf("missing package %+v", k)
				}
			}
			for k := range got {
				if !want[k] {
					t.Errorf("unexpected package %+v", k)
				}
			}
		})
	}
}

// TestFixtureGolden locks the complete scan result of every GitHub Actions case:
// packages with every place that uses them, local references that are
// missing and coverage.
func TestFixtureGolden(t *testing.T) {
	for _, c := range actionCases(t) {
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

type dumpUse struct {
	Location       string `json:"location"`
	Reference      string `json:"reference"`
	VersionComment string `json:"version_comment,omitempty"`
}

type dumpNode struct {
	Key          string    `json:"key"`
	Name         string    `json:"name"`
	Version      string    `json:"version"`
	RefKind      string    `json:"ref_kind,omitempty"`
	Scope        string    `json:"scope,omitempty"`
	Relationship string    `json:"relationship"`
	Integrity    string    `json:"integrity,omitempty"`
	Unresolved   bool      `json:"unresolved,omitempty"`
	Uses         []dumpUse `json:"uses"`
}

type dumpRequirement struct {
	Name      string `json:"name,omitempty"`
	Specifier string `json:"specifier,omitempty"`
	Source    string `json:"source"`
	Kind      string `json:"kind"`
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
			Relationship: string(p.Relationship), Integrity: p.Integrity, Unresolved: p.Unresolved}
		if p.Ecosystem == domain.EcosystemGitHubActions {
			dn.RefKind = string(domain.ClassifyGitRef(p.Version))
		}
		for _, o := range p.Origins {
			dn.Uses = append(dn.Uses, dumpUse{loc(o.Location), o.Resolved, o.VersionComment})
		}
		d.Packages = append(d.Packages, dn)
	}
	for _, q := range res.Requirements {
		d.Requirements = append(d.Requirements, dumpRequirement{
			Name: q.Name, Specifier: q.Specifier, Source: q.Source, Kind: string(q.Kind), Location: loc(q.Location),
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
