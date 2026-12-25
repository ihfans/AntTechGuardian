// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"slices"
	"strings"
	"testing"
)

func TestRequirementValidate(t *testing.T) {
	ok := Requirement{Ecosystem: EcosystemPyPI, Name: "a", Kind: RequirementRegistry, Location: Location{Path: "requirements.txt", Line: 3}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid requirement rejected: %v", err)
	}
	if ok.Resolved() {
		t.Error("requirement without package is resolved")
	}
	path := Requirement{Ecosystem: EcosystemPyPI, Kind: RequirementPath, Source: "./x", Location: Location{Path: "r.txt"}}
	if err := path.Validate(); err != nil {
		t.Errorf("nameless path requirement rejected: %v", err)
	}
	for name, mutate := range map[string]func(*Requirement){
		"ecosystem":     func(r *Requirement) { r.Ecosystem = "nope" },
		"empty":         func(r *Requirement) { r.Name = "" },
		"kind":          func(r *Requirement) { r.Kind = "ftp" },
		"scope":         func(r *Requirement) { r.Scope = "build" },
		"location":      func(r *Requirement) { r.Location = Location{Path: "../x"} },
		"registry name": func(r *Requirement) { r.Name, r.Source = "", "x" },
		"credentials": func(r *Requirement) {
			r.Kind, r.Source = RequirementVCS, "git+https://user:token@example.invalid/r.git"
		},
	} {
		r := ok
		mutate(&r)
		if err := r.Validate(); err == nil {
			t.Errorf("%s: invalid requirement accepted: %+v", name, r)
		}
	}
	at := Requirement{Ecosystem: EcosystemPyPI, Name: "a", Kind: RequirementVCS, Source: "git+https://example.invalid/r.git@v1", Location: Location{Path: "r.txt"}}
	if err := at.Validate(); err != nil {
		t.Errorf("revision after the path rejected as credentials: %v", err)
	}
}

func TestRegistryURL(t *testing.T) {
	for raw, want := range map[string]string{
		"https://pypi.org/simple":                                       "https://pypi.org/simple",
		"HTTPS://PyPI.org:443/simple/":                                  "https://pypi.org/simple/",
		"http://corp.example.invalid:8080/a/b":                          "http://corp.example.invalid:8080/a/b",
		"https://user:SECRET@corp.example.invalid/simple":               "https://corp.example.invalid/simple",
		"https://SECRET@corp.example.invalid/simple":                    "https://corp.example.invalid/simple",
		"https://corp.example.invalid/simple?token=SECRET":              "https://corp.example.invalid/simple",
		"https://corp.example.invalid/simple#SECRET":                    "https://corp.example.invalid/simple",
		"https://corp.example.invalid/SECRET0a1b2c3d4e5f/acme/simple":   "https://corp.example.invalid/redacted/acme/simple",
		"https://corp.example.invalid/ghp_SECRETabcdefghijklmn/simple":  "https://corp.example.invalid/redacted/simple",
		"https://corp.example.invalid/1234567890123456/simple":          "https://corp.example.invalid/redacted/simple",
		"https://corp.example.invalid/%53ECRET0a1b2c3d4e5f/simple":      "https://corp.example.invalid/redacted/simple",
		"https://github.com/rust-lang/crates.io-index":                  "https://github.com/rust-lang/crates.io-index",
		"https://corp.example.invalid/artifactory/api/pypi/python-2024": "https://corp.example.invalid/artifactory/api/pypi/python-2024",
		"https://${USER}:${SECRET}@corp.example.invalid/simple":         "https://corp.example.invalid/simple",
		"https://$SECRET@corp.example.invalid/simple":                   "https://corp.example.invalid/simple",
		"https://corp.example.invalid/${SECRET}/simple":                 "$",
		"https://corp.example.invalid/simple?key=$SECRET":               "$",
		"${SECRET}": "$",
		"https://https://user:SECRET@corp.example.invalid/simple": "",
		"https://user:SEC/RET@corp.example.invalid/simple":        "",
		"https://corp.example.invalid/user:SECRET@x/simple":       "",
		"user:SECRET@corp.example.invalid/simple":                 "",
		"corp":                           "",
		"":                               "",
		"./wheels":                       "file:///",
		"file://user:SECRET@host/wheels": "file:///",
	} {
		got := RegistryURL(raw)
		if got != want || strings.Contains(got, "SECRET") {
			t.Errorf("RegistryURL(%q) = %q, want %q", raw, got, want)
		}
		if again := RegistryURL(got); again != got {
			t.Errorf("%q becomes %q", got, again)
		}
	}
	r := Requirement{Ecosystem: EcosystemPyPI, Name: "a", Kind: RequirementRegistry, Scope: ScopeProd, Location: Location{Path: "Pipfile"}}
	for raw, ok := range map[string]bool{"https://a.example.invalid/x": true, "": true, "$": true, "https://u@a.example.invalid/x": false, "https://a.example.invalid/x?y": false} {
		r.Registries = []string{raw}
		if err := r.Validate(); (err == nil) != ok {
			t.Errorf("Validate with %q: %v", raw, err)
		}
	}
}

func TestMergeRegistries(t *testing.T) {
	for _, tt := range []struct{ a, b, want []string }{
		{nil, nil, nil},
		{[]string{"x"}, []string{"x"}, []string{"x"}},
		{[]string{"y", "x"}, []string{"x"}, []string{"x", "y"}},
		{[]string{"x"}, nil, []string{"", "x"}},
	} {
		for _, got := range [][]string{MergeRegistries(tt.a, tt.b), MergeRegistries(tt.b, tt.a)} {
			if !slices.Equal(got, tt.want) {
				t.Errorf("%q and %q: %q, want %q", tt.a, tt.b, got, tt.want)
			}
		}
	}
}

func FuzzRegistryURL(f *testing.F) {
	for _, s := range []string{"https://u:p@h.example/a?b#c", "https://h/%2541/x", "https://[::1]:443/a//b", "$", "file:x", "https://h/a0a0a0a0a0a0a0a0a0;x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got := RegistryURL(raw)
		if RegistryURL(got) != got || hasControl(got) {
			t.Errorf("%q becomes %q, then %q", raw, got, RegistryURL(got))
		}
		// Whatever is put where a credential belongs is not kept.
		for _, u := range []string{"https://u:SECRETVALUE@" + raw, "https://h.example/x?t=SECRETVALUE" + raw} {
			if got := RegistryURL(u); strings.Contains(got, "SECRETVALUE") {
				t.Errorf("%q becomes %q", u, got)
			}
		}
	})
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f })
}
