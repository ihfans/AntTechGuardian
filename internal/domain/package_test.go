// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"strings"
	"testing"
)

func TestNewPackage(t *testing.T) {
	loc := Location{Path: "package-lock.json", Line: 12}
	tests := []struct {
		name      string
		purl      string
		pkgName   string
		scope     Scope
		rel       Relationship
		locs      []Location
		wantErr   string
		wantKey   string
		wantEco   Ecosystem
		wantVer   string
		wantScope Scope
	}{
		{
			name: "npm scoped", purl: "pkg:npm/%40babel/core@7.24.0", pkgName: "@babel/core",
			scope: ScopeDev, rel: RelationshipTransitive, locs: []Location{loc},
			wantKey: "pkg:npm/%40babel/core@7.24.0", wantEco: EcosystemNPM, wantVer: "7.24.0", wantScope: ScopeDev,
		},
		{
			name: "go module keeps native name", purl: "pkg:golang/github.com/BurntSushi/toml@v1.3.2",
			pkgName: "github.com/BurntSushi/toml", scope: ScopeProd, rel: RelationshipDirect,
			wantKey: "pkg:golang/github.com/burntsushi/toml@v1.3.2", wantEco: EcosystemGo, wantVer: "v1.3.2", wantScope: ScopeProd,
		},
		{
			name: "pypi name normalized", purl: "pkg:pypi/Django_Rest@3.0", pkgName: "Django_Rest",
			wantKey: "pkg:pypi/django-rest@3.0", wantEco: EcosystemPyPI, wantVer: "3.0", wantScope: ScopeUnknown,
		},
		{
			name: "github action", purl: "pkg:github/actions/checkout@v4", pkgName: "actions/checkout",
			wantKey: "pkg:github/actions/checkout@v4", wantEco: EcosystemGitHubActions, wantVer: "v4",
		},
		{
			name: "container image digest", purl: "pkg:docker/customer/app@sha256%3A" + strings.Repeat("a", 64) + "?repository_url=gcr.io",
			pkgName: "gcr.io/customer/app", scope: ScopeProd, rel: RelationshipDirect,
			wantKey: "pkg:docker/customer/app@sha256:" + strings.Repeat("a", 64) + "?repository_url=gcr.io",
			wantEco: EcosystemContainerImage, wantVer: "sha256:" + strings.Repeat("a", 64), wantScope: ScopeProd,
		},
		{name: "not a purl", purl: "npm/left-pad@1.0.0", pkgName: "left-pad", wantErr: "invalid purl"},
		{name: "unknown type", purl: "pkg:hackage/aeson@2.0", pkgName: "aeson", wantErr: "known ecosystem"},
		{name: "missing version", purl: "pkg:npm/left-pad", pkgName: "left-pad", wantErr: "version is empty"},
		{name: "missing name", purl: "pkg:npm/left-pad@1.0.0", wantErr: "name is empty"},
		{name: "bad scope", purl: "pkg:npm/left-pad@1.0.0", pkgName: "left-pad", scope: "runtime", wantErr: "invalid scope"},
		{name: "bad relationship", purl: "pkg:npm/left-pad@1.0.0", pkgName: "left-pad", rel: "indirect", wantErr: "invalid relationship"},
		{name: "absolute location", purl: "pkg:npm/left-pad@1.0.0", pkgName: "left-pad", locs: []Location{{Path: "/etc/passwd"}}, wantErr: "relative"},
		{name: "traversal location", purl: "pkg:npm/left-pad@1.0.0", pkgName: "left-pad", locs: []Location{{Path: "../x/package.json"}}, wantErr: "relative"},
		{name: "negative line", purl: "pkg:npm/left-pad@1.0.0", pkgName: "left-pad", locs: []Location{{Path: "a", Line: -1}}, wantErr: "negative line"},
		{name: "too long", purl: "pkg:npm/" + strings.Repeat("a", maxPURLLength) + "@1", pkgName: "a", wantErr: "longer than"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewPackage(tt.purl, tt.pkgName, tt.scope, tt.rel, tt.locs...)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("NewPackage error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewPackage: %v", err)
			}
			if p.Key() != tt.wantKey || p.Ecosystem != tt.wantEco || p.Version != tt.wantVer || p.Scope != tt.wantScope {
				t.Errorf("got key=%q eco=%q ver=%q scope=%q", p.Key(), p.Ecosystem, p.Version, p.Scope)
			}
			if p.Name != tt.pkgName {
				t.Errorf("Name = %q, want native %q", p.Name, tt.pkgName)
			}
		})
	}
}

func TestPackageValidateDetectsInconsistency(t *testing.T) {
	p := mustPackage(t, "pkg:npm/left-pad@1.0.0", "left-pad")
	p.Version = "1.0.1"
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Errorf("version mismatch: got %v", err)
	}
	p = mustPackage(t, "pkg:npm/left-pad@1.0.0", "left-pad")
	p.Ecosystem = EcosystemPyPI
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "does not match ecosystem") {
		t.Errorf("ecosystem mismatch: got %v", err)
	}
	p = mustPackage(t, "pkg:golang/github.com/a/b@v1.0.0", "github.com/A/B")
	p.PURL.Name = "B"
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "not normalized") {
		t.Errorf("unnormalized purl: got %v", err)
	}
}

func TestEcosystemPURLMapping(t *testing.T) {
	for eco, typ := range ecosystemPURLTypes {
		got, ok := EcosystemForPURLType(typ)
		if !ok || got != eco {
			t.Errorf("EcosystemForPURLType(%q) = %q, %v; want %q", typ, got, ok, eco)
		}
		if !eco.Known() {
			t.Errorf("%q not Known", eco)
		}
	}
	if Ecosystem("Debian:12").Known() {
		t.Error("Debian:12 should not be a known adapter ecosystem")
	}
}

func FuzzParsePURL(f *testing.F) {
	for _, s := range []string{
		"pkg:npm/%40babel/core@7.24.0", "pkg:golang/github.com/BurntSushi/toml@v1.3.2",
		"pkg:maven/org.apache/log4j@2.0?type=jar#sub/path", "pkg:pypi/Django_Rest@3.0", "pkg:", "",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		p, err := ParsePURL(s)
		if err != nil {
			return
		}
		str := p.ToString()
		again, err := ParsePURL(str)
		if err != nil {
			// The upstream parser does not guarantee that every accepted
			// input round-trips; we only require it not to panic.
			return
		}
		if again.ToString() != str {
			t.Fatalf("canonical form not stable: %q -> %q -> %q", s, str, again.ToString())
		}
	})
}

func mustPackage(t testing.TB, purl, name string, locs ...Location) *Package {
	t.Helper()
	p, err := NewPackage(purl, name, ScopeProd, RelationshipUnknown, locs...)
	if err != nil {
		t.Fatalf("NewPackage(%q): %v", purl, err)
	}
	return p
}
