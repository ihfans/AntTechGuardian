// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/archivehash"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

type memArchives struct {
	recs []archivehash.Record
	err  error
}

func (m memArchives) ArchivesByDigest(_ context.Context, ds []archivehash.Digest) ([]archivehash.Record, error) {
	var out []archivehash.Record
	for _, r := range m.recs {
		if slices.Contains(ds, r.Digest) {
			out = append(out, r)
		}
	}
	return out, m.err
}

func digestOf(algorithm, c string, n int) archivehash.Digest {
	return archivehash.Digest{Algorithm: algorithm, Hex: strings.Repeat(c, n)}
}

func integrity(ds ...archivehash.Digest) string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Algorithm+":"+d.Hex)
	}
	return strings.Join(out, " ")
}

func graphOf(t *testing.T, pkgs ...*domain.Package) *graph.Graph {
	t.Helper()
	dg := domain.NewDependencyGraph()
	for _, p := range pkgs {
		if _, err := dg.AddPackage(p); err != nil {
			t.Fatal(err)
		}
	}
	g, err := graph.Build(&domain.ParseResult{Graph: dg})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func lockedPackage(t *testing.T, purl, name, file, hashes string) *domain.Package {
	t.Helper()
	loc := domain.Location{Path: file, Line: 7}
	p, err := domain.NewPackage(purl, name, domain.ScopeProd, domain.RelationshipDirect, loc)
	if err != nil {
		t.Fatal(err)
	}
	p.Origins = []domain.Origin{{Location: loc, Integrity: hashes}}
	return p
}

func recordedFile(adv *domain.Advisory, eco domain.Ecosystem, name string, ds ...archivehash.Digest) []archivehash.Record {
	var out []archivehash.Record
	for _, d := range ds {
		out = append(out, archivehash.Record{File: archivehash.File{Ecosystem: eco, Package: name, Name: name + ".tgz"}, Digest: d, Advisory: adv})
	}
	return out
}

func malware(id, name string) *domain.Advisory {
	return synthetic(id, domain.EcosystemNPM, name, domain.RangeSemver, domain.RangeEvent{Introduced: "1.0.0"}, domain.RangeEvent{Fixed: "1.0.1"})
}

func TestMatchArchives(t *testing.T) {
	strong, weak, other := digestOf("sha512", "a", 128), digestOf("sha1", "a", 40), digestOf("sha512", "b", 128)
	evil, twin := malware("MAL-2026-1", "evil"), malware("MAL-2026-2", "twin")
	src := memArchives{recs: slices.Concat(
		recordedFile(evil, domain.EcosystemNPM, "evil", weak, strong), recordedFile(twin, domain.EcosystemNPM, "twin", strong))}
	const lock = "package-lock.json"
	for name, tc := range map[string]struct {
		pkg *domain.Package
		// findings are the advisories, matches the recorded names.
		findings, matches []string
	}{
		"other name":      {lockedPackage(t, "pkg:npm/nice@3.0.0", "nice", lock, integrity(weak, strong)), []string{"MAL-2026-1", "MAL-2026-2"}, []string{"evil", "twin"}},
		"other ecosystem": {lockedPackage(t, "pkg:pypi/evil@1.0.0", "evil", "uv.lock", integrity(weak)), []string{"MAL-2026-1"}, []string{"evil"}},
		"other hash":      {lockedPackage(t, "pkg:npm/nice@3.0.0", "nice", lock, integrity(other)), nil, nil},
		"no hash":         {lockedPackage(t, "pkg:npm/nice@3.0.0", "nice", lock, ""), nil, nil},
		// By its version, and by the file it shares with the other package.
		"same name":                {lockedPackage(t, "pkg:npm/evil@1.0.0", "evil", lock, integrity(strong)), []string{"MAL-2026-1", "MAL-2026-2"}, []string{"evil", "twin"}},
		"same name, other version": {lockedPackage(t, "pkg:npm/evil@2.0.0", "evil", lock, integrity(weak)), nil, []string{"evil"}},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := Match(t.Context(), &memSource{advs: []*domain.Advisory{evil, twin}}, graphOf(t, tc.pkg), nil, Options{Archives: src})
			if err != nil {
				t.Fatal(err)
			}
			var findings, matches []string
			for _, f := range res.Findings {
				findings = append(findings, string(f.AdvisoryID))
				if f.Kind != domain.FindingMalicious || f.Risk.Level != domain.RiskCritical || f.Location.Path != tc.pkg.Locations[0].Path {
					t.Errorf("finding %+v", f)
				}
			}
			for _, m := range res.Archives.Matches {
				matches = append(matches, m.Recorded.Package)
				if want := m.Recorded.Package == tc.pkg.Name && tc.pkg.Ecosystem == domain.EcosystemNPM; m.SameName != want {
					t.Errorf("same name = %t for %s", m.SameName, m.Recorded.Package)
				}
			}
			slices.Sort(findings)
			if !slices.Equal(findings, tc.findings) || !slices.Equal(matches, tc.matches) {
				t.Errorf("findings %v, matches %v", findings, matches)
			}
			if a := res.Archives; a.Packages+a.NoHash != 1 || (a.NoHash == 1) != (name == "no hash") || (a.Hashes == 0) != (name == "no hash") {
				t.Errorf("counts %+v", a)
			}
		})
	}

	// The evidence names the recorded package and the strongest equal hash.
	res, err := Match(t.Context(), &memSource{}, graphOf(t, lockedPackage(t, "pkg:npm/nice@3.0.0", "nice", lock, integrity(weak, strong))), nil,
		Options{Archives: memArchives{recs: recordedFile(evil, domain.EcosystemNPM, "evil", weak, strong)}})
	if err != nil || len(res.Findings) != 1 {
		t.Fatalf("findings %+v, %v", res, err)
	}
	e := res.Findings[0].Evidence[0]
	if e.Kind != domain.EvidenceArchiveHash || e.Facts["name"] != "evil" || e.Facts["file"] != "evil.tgz" || e.Facts["algorithm"] != "sha512" ||
		e.Facts["digest"] != strong.Hex || e.Location.Path != lock || e.Location.Line != 7 {
		t.Errorf("evidence %+v", e)
	}
	// Every file with the hash has a finding.
	res, err = Match(t.Context(), &memSource{}, graphOf(t, lockedPackage(t, "pkg:npm/nice@3.0.0", "nice", "a/"+lock, integrity(strong)),
		lockedPackage(t, "pkg:npm/nice@3.0.0", "nice", "b/"+lock, integrity(strong)), lockedPackage(t, "pkg:npm/nice@3.0.0", "nice", "c/"+lock, integrity(other))),
		nil, Options{Archives: memArchives{recs: recordedFile(evil, domain.EcosystemNPM, "evil", strong)}})
	if err != nil || len(res.Findings) != 2 {
		t.Errorf("two files: %+v, %v", res, err)
	}
}

// TestMatchArchivesOnce: an advisory about both packages that matches one by
// its version gives one finding for it.
func TestMatchArchivesOnce(t *testing.T) {
	d := digestOf("sha512", "a", 128)
	both := malware("MAL-2026-1", "evil")
	both.Affected = append(both.Affected, malware("MAL-2026-1", "twin").Affected...)
	res, err := Match(t.Context(), &memSource{advs: []*domain.Advisory{both}},
		graphOf(t, lockedPackage(t, "pkg:npm/twin@1.0.0", "twin", "package-lock.json", integrity(d))), nil,
		Options{Archives: memArchives{recs: recordedFile(both, domain.EcosystemNPM, "evil", d)}})
	if err != nil || len(res.Findings) != 1 || res.Findings[0].Evidence[0].Kind != domain.EvidencePackageIdentity || len(res.Archives.Matches) != 1 {
		t.Errorf("result %+v, %v", res, err)
	}
}

// TestMatchArchivesOfRequirements: a declared file without a known version is
// compared too.
func TestMatchArchivesOfRequirements(t *testing.T) {
	d := digestOf("sha256", "a", 64)
	src := memArchives{recs: recordedFile(malware("MAL-2026-1", "evil"), domain.EcosystemNPM, "evil", d)}
	loc := domain.Location{Path: "requirements.txt", Line: 2}
	url := "https://example.invalid/nice-1.0-py3-none-any.whl"
	for name, r := range map[string]domain.Requirement{
		"hash option": {Ecosystem: domain.EcosystemPyPI, Name: "nice", Kind: domain.RequirementURL, Source: url, Hashes: []string{integrity(d)}, Location: loc},
		"fragment":    {Ecosystem: domain.EcosystemPyPI, Name: "nice", Kind: domain.RequirementURL, Source: url + "#sha256=" + d.Hex, Location: loc},
		"no name":     {Ecosystem: domain.EcosystemPyPI, Kind: domain.RequirementURL, Source: url, Hashes: []string{integrity(d)}, Location: loc},
		"range":       {Ecosystem: domain.EcosystemPyPI, Name: "nice", Specifier: ">=1", Kind: domain.RequirementRegistry, Hashes: []string{integrity(d)}, Location: loc},
		"scoped":      {Ecosystem: domain.EcosystemNPM, Name: "@a/b", Kind: domain.RequirementURL, Source: url, Hashes: []string{integrity(d)}, Location: loc},
	} {
		res, err := Match(t.Context(), &memSource{}, graphOf(t), []domain.Requirement{r}, Options{Archives: src})
		if err != nil || len(res.Findings) != 1 || !res.Findings[0].Package.Unresolved || res.Findings[0].Location != loc {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
	}
}

func TestMatchArchivesErrors(t *testing.T) {
	g := graphOf(t, lockedPackage(t, "pkg:npm/nice@3.0.0", "nice", "package-lock.json", integrity(digestOf("sha1", "a", 40))))
	broken := errors.New("broken")
	if _, err := Match(t.Context(), &memSource{}, g, nil, Options{Archives: memArchives{err: broken}}); !errors.Is(err, broken) {
		t.Errorf("error %v", err)
	}
	if res, err := Match(t.Context(), &memSource{}, g, nil, Options{}); err != nil || res.Archives != nil {
		t.Errorf("without a source: %+v, %v", res, err)
	}
}
