// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/pkgpattern"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

func parseURL(t *testing.T, raw string) registryurl.URL {
	t.Helper()
	u, err := registryurl.Parse(raw)
	if err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return u
}

// TestSourceMirror: only what lies below the declared URL comes from the
// mirror. Every other spelling stays a foreign source.
func TestSourceMirror(t *testing.T) {
	const mirror = "https://repo.example.invalid/api/npm/public/"
	mirrors := Mirrors{domain.EcosystemNPM: {parseURL(t, mirror)}}
	s := NewSources(mirrors, nil)
	for raw, want := range map[string]bool{
		mirror + "demo/-/demo-1.0.0.tgz":                                              true,
		"https://u:secret@repo.example.invalid/api/npm/public/demo.tgz":               true, // credentials for the mirror itself
		"https://REPO.example.invalid:443/api/npm/public/demo.tgz":                    true,
		"http://repo.example.invalid/api/npm/public/demo.tgz":                         false,
		"https://repo.example.invalid:8443/api/npm/public/demo.tgz":                   false,
		"https://repo.example.invalid/api/npm/public-evil/demo.tgz":                   false,
		"https://repo.example.invalid/api/npm/private/demo.tgz":                       false,
		"https://repo.example.invalid/api/npm/public/../private/demo.tgz":             false,
		"https://repo.example.invalid/api/npm/public/%2e%2e/private/demo.tgz":         false,
		"https://repo.example.invalid/api/npm/public%2Fdemo.tgz":                      false,
		"https://repo.example.invalid.evil.invalid/api/npm/public/demo.tgz":           false,
		"https://repo.example.invalid@evil.invalid/api/npm/public/demo.tgz":           false,
		"https://evil.invalid/https://repo.example.invalid/api/npm/public/demo.tgz":   false,
		"https://evil.invalid/api/npm/public/demo.tgz?https://repo.example.invalid":   false,
		"https://evil.invalid\\@repo.example.invalid/api/npm/public/demo.tgz":         false,
		"https://evil.invalid#@repo.example.invalid/api/npm/public/demo.tgz":          false,
		"git+https://repo.example.invalid/api/npm/public/demo.git#" + "0123456789abc": false,
		"file:///api/npm/public/demo.tgz":                                             false,
	} {
		p := &domain.Package{Ecosystem: domain.EcosystemNPM, Name: "demo", Version: "1.0.0"}
		o := &domain.Origin{Location: domain.Location{Path: "package-lock.json"}, Resolved: raw}
		got := s.Of(p, o)
		if want != (got.Mirror == mirror) || want != (got.Kind == SourcePublic) {
			t.Errorf("%s: %+v, want mirror %t", raw, got, want)
		}
		// The declaration is for one ecosystem.
		p.Ecosystem, o.Location.Path, o.Resolved, o.Registry = domain.EcosystemPyPI, "uv.lock", "", mirror
		if got := s.Of(p, o); got.Kind != SourceOtherHost {
			t.Errorf("another ecosystem: %+v", got)
		}
	}
}

// TestSourceFileIndex: a requirements file or Pipfile.lock names its indexes
// once, for all packages that record no source of their own.
func TestSourceFileIndex(t *testing.T) {
	const (
		public  = "https://pypi.org/simple"
		private = "https://pypi.example.invalid/simple"
		mirror  = "https://mirror.example.invalid/pypi/"
		file    = "requirements.txt"
	)
	type ref struct {
		kind domain.RegistryKind
		url  string
	}
	const main, extra = domain.RegistryIndex, domain.RegistryExtraIndex
	for _, tt := range []struct {
		name   string
		refs   []ref
		kind   SourceKind
		mirror bool
	}{
		{"none", nil, SourcePublic, false},
		{"public", []ref{{main, public}}, SourcePublic, false},
		{"private", []ref{{main, private}}, SourceOtherHost, false},
		{"mirror", []ref{{main, mirror + "simple"}}, SourcePublic, true},
		{"mirror over http", []ref{{main, "http://mirror.example.invalid/pypi/simple"}}, SourceOtherHost, false},
		{"mirror and private", []ref{{main, mirror}, {extra, private}}, SourcePublic, true},
		{"private and public", []ref{{main, private}, {extra, public}}, SourcePublic, false},
		{"only an extra index", []ref{{extra, private}}, SourcePublic, false},
		{"environment", []ref{{main, "https://$HOST/simple"}}, SourceUnreadable, false},
		{"directory", []ref{{main, "./wheels"}}, SourceLocal, false},
		{"directory and private", []ref{{main, "./wheels"}, {extra, private}}, SourceOtherHost, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var refs []domain.RegistryRef
			for _, r := range tt.refs {
				refs = append(refs, domain.RegistryRef{Ecosystem: domain.EcosystemPyPI, Kind: r.kind, URL: r.url,
					Location: domain.Location{Path: "base.txt", Line: 1}, Covers: file})
			}
			s := NewSources(Mirrors{domain.EcosystemPyPI: {parseURL(t, mirror)}}, refs)
			p := &domain.Package{Ecosystem: domain.EcosystemPyPI, Name: "demo", Version: "1.0"}
			got := s.Of(p, &domain.Origin{Location: domain.Location{Path: file}})
			if got.Kind != tt.kind || (got.Mirror != "") != tt.mirror {
				t.Errorf("got %+v, want %q, mirror %t", got, tt.kind, tt.mirror)
			}
			// A source of its own and other files are not concerned.
			own := domain.Origin{Location: domain.Location{Path: file}, Resolved: "https://files.pythonhosted.org/demo-1.0.whl"}
			if got := s.Of(p, &own); got != (Source{}) {
				t.Errorf("own source: %+v", got)
			}
			if got := s.Of(p, &domain.Origin{Location: domain.Location{Path: "other/requirements.txt"}}); got != (Source{}) {
				t.Errorf("other file: %+v", got)
			}
		})
	}
}

// TestSourceIgnoresPackageManagerConfig: a registry that a scanned
// file declares is never trusted for that.
func TestSourceIgnoresPackageManagerConfig(t *testing.T) {
	refs := []domain.RegistryRef{{Ecosystem: domain.EcosystemNPM, Kind: domain.RegistryIndex,
		URL: "https://npm.example.invalid/", Location: domain.Location{Path: ".npmrc", Line: 1}}}
	p := &domain.Package{Ecosystem: domain.EcosystemNPM, Name: "demo", Version: "1.0.0"}
	o := &domain.Origin{Location: domain.Location{Path: "package-lock.json"}, Resolved: "https://npm.example.invalid/demo/-/demo-1.0.0.tgz"}
	if got := NewSources(nil, refs).Of(p, o); got.Kind != SourceOtherHost {
		t.Errorf("got %+v", got)
	}
}

func TestCheckMirror(t *testing.T) {
	for _, tt := range []struct {
		eco domain.Ecosystem
		url string
		ok  bool
	}{
		{domain.EcosystemPyPI, "https://mirror.example.invalid/pypi/", true},
		{domain.EcosystemPyPI, "https://pypi.org/simple/", true}, // redundant, not wrong
		{domain.EcosystemPyPI, "https://test.pypi.org/simple/", false},
		{domain.EcosystemPyPI, "https://mirrors.aliyun.com/", false},
		{domain.EcosystemCratesIO, "https://github.com/", false},
		{domain.EcosystemCratesIO, "https://github.com/rust-lang/", false},
		{domain.EcosystemCratesIO, "https://github.com/acme/index/", true},
		{domain.EcosystemNPM, "https://github.com/", true},
	} {
		if err := CheckMirror(tt.eco, parseURL(t, tt.url)); (err == nil) != tt.ok {
			t.Errorf("%s %s: %v", tt.eco, tt.url, err)
		}
	}
}

// TestMirrorKeepsOtherChecks: the declaration neither allows the registry nor
// lets an internal name come from it.
func TestMirrorKeepsOtherChecks(t *testing.T) {
	const url = "https://npm.example.invalid/public/"
	loc := domain.Location{Path: "package-lock.json", Line: 5}
	p, err := domain.NewPackage("pkg:npm/%40acme/demo@1.0.0", "@acme/demo", domain.ScopeProd, domain.RelationshipDirect, loc)
	if err != nil {
		t.Fatal(err)
	}
	p.Origins = []domain.Origin{{Location: loc, Resolved: url + "@acme/demo/-/demo-1.0.0.tgz"}}
	in := Input{Mirrors: Mirrors{domain.EcosystemNPM: {parseURL(t, url)}}, Packages: []domain.Package{*p}}
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	with, err := Check(in, now)
	if err != nil {
		t.Fatal(err)
	}
	bare := in
	bare.Mirrors = nil
	without, err := Check(bare, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(with.Findings) == 0 || len(with.Findings) != len(without.Findings) {
		t.Errorf("lockfile findings: %d with the mirror, %d without", len(with.Findings), len(without.Findings))
	}

	pattern, err := pkgpattern.Parse(domain.EcosystemNPM, "@acme")
	if err != nil {
		t.Fatal(err)
	}
	for _, allowed := range []bool{false, true} {
		c := ConfusionInput{Input: in, Internal: []pkgpattern.Pattern{pattern}}
		if allowed {
			c.Allowed = map[domain.Ecosystem][]registryurl.URL{domain.EcosystemNPM: {parseURL(t, url)}}
		}
		res, err := CheckConfusion(c, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 1 || res.Findings[0].RuleID != RulePublic || res.Findings[0].Evidence[0].Facts["issue"] != IssueMirror {
			t.Errorf("allowed %t: %+v", allowed, res)
		}
	}
}
