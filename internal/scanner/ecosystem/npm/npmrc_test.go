// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func configURLs(refs []domain.RegistryRef) (out []string) {
	for _, r := range refs {
		out = append(out, strconv.Itoa(r.Location.Line)+" "+r.URL)
	}
	return out
}

func TestNpmrcRegistries(t *testing.T) {
	for name, tt := range map[string]struct {
		content string
		want    []string
	}{
		"default and scope": {"registry=https://a.example.invalid/\n@acme:registry = https://b.example.invalid\n", []string{"1 https://a.example.invalid/", "2 https://b.example.invalid"}},
		"CRLF and BOM":      {"\ufeffregistry=https://a.example.invalid\r\nx=y\r\n", []string{"1 https://a.example.invalid"}},
		"quotes":            {"\"registry\" = \"https://a.example.invalid\"\n@b:registry='https://b.example.invalid'\n", []string{"1 https://a.example.invalid", "2 https://b.example.invalid"}},
		"comments":          {"; registry=https://a.example.invalid\n# registry=https://a.example.invalid\nregistry=https://b.example.invalid ; note\n", []string{"3 https://b.example.invalid"}},
		"section":           {"[x]\nregistry=https://a.example.invalid\n", nil},
		"environment":       {"registry=${REGISTRY}\n", []string{"1 ${REGISTRY}"}},
		"other settings": {"//a.example.invalid/:_authToken=hunter2\n_auth=hunter2\n_password=hunter2\nmy:registry=hunter2\n" +
			"//a.example.invalid/:registry=hunter2\nregistry\nregistry=\n=hunter2\nemail=hunter2\n", nil},
	} {
		if got := configURLs(npmrcRegistries(".npmrc", []byte(tt.content))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func TestConfigRegistries(t *testing.T) {
	if got := ConfigRegistries(files("package.json", "{}"), "."); got != nil {
		t.Errorf("no file: %+v", got)
	}
	big := files("web/.npmrc", strings.Repeat("#", maxNpmrcSize+1))
	want := []domain.RegistryRef{{Ecosystem: domain.EcosystemNPM, Kind: domain.RegistryConfig, Location: domain.Location{Path: "web/.npmrc"}}}
	if got := ConfigRegistries(big, "web"); !slices.Equal(got, want) {
		t.Errorf("too large: %+v, want a reference without URL", got)
	}
}

func FuzzNpmrcRegistries(f *testing.F) {
	for _, s := range []string{
		"registry=https://a.example.invalid/\n@acme:registry='https://b.example.invalid'\r\n", "//a/:_authToken=SECRET\n", "\ufeff\"registry\"=\"x\\u0041\"", "[a]\nregistry=b", "=", "registry=\"",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		lines := strings.Count(string(data), "\n") + 1
		for _, r := range npmrcRegistries(".npmrc", data) {
			if r.URL == "" || r.Kind != domain.RegistryConfig || r.Location.Line < 1 || r.Location.Line > lines {
				t.Fatalf("reference %+v", r)
			}
		}
	})
}

func TestSpecBacking(t *testing.T) {
	const c, r, u = BackingConfirmed, BackingRefuted, BackingUnknown
	for _, tt := range []struct {
		name, spec, real string
		want             Backing
	}{
		{"a", "^1.0.0", "b", r},
		{"a", "latest", "b", r},
		{"a", "", "b", r},
		{"a", "1.0.0", "a", c},
		{"a", "npm:b@^1.0.0", "b", c},
		{"a", "npm:b", "b", c},
		{"a", "npm:@x/b@1", "@x/b", c},
		{"a", "npm:@x/b", "@x/b", c},
		{"a", "npm:c@1", "b", r},
		{"a", "npm:^1.0.0", "a", c},
		{"a", "npm:^1.0.0", "b", r},
		{"a", "npm:b@1::__archiveUrl=x", "b", c},
		{"@x/a", "jsr:^1", "@jsr/x__a", c},
		{"a", "jsr:@x/b@1", "@jsr/x__b", c},
		{"a", "jsr:@x/b@1", "b", r},
		{"a", "jsr:1", "b", u},
		{"a", "patch:a@npm%3A1.0.0#./a.patch", "a", c},
		{"a", "patch:a@npm%3A1.0.0#./a.patch", "b", r},
		{"a", "patch:a@npm%3Ab@1.0.0#./a.patch", "b", c},
		{"a", "patch:%zz", "b", u},
		{"a", "patch:", "b", u},
		{"a", "https://example.invalid/a.tgz", "b", u},
		{"a", "github:x/b", "b", u},
		{"a", "x/b", "b", u},
		{"a", "file:../b", "b", u},
		{"a", "workspace:*", "b", u},
		{"a", "catalog:", "b", u},
		{"a", "$b", "b", u},
	} {
		if got := SpecBacking(tt.name, tt.spec, tt.real); got != tt.want {
			t.Errorf("SpecBacking(%q, %q, %q) = %d, want %d", tt.name, tt.spec, tt.real, got, tt.want)
		}
	}
}

func TestReplacements(t *testing.T) {
	r := ReadReplacements(files("package.json", `{
		"dependencies": {"src": "npm:real-ref@1"},
		"overrides": {"a": "npm:real-a@1", "parent": {".": "npm:real-parent@1", "b@^2": "npm:real-b@1"}, "c": "$src"},
		"pnpm": {"overrides": {"p@1>d": "npm:real-d@1", "e@>=1 <2": "npm:real-e@1"}},
		"resolutions": {"**/@x/f": "npm:real-f@1", "p/g": "npm:real-g@1"},
		"workspaces": {"packages": [], "catalog": {"h": "npm:real-h@1"}, "catalogs": {"n": {"i": "npm:real-i@1"}}}
	}`), ".")
	for name, spec := range map[string]string{
		"a": "1", "b": "1", "d": "1", "e": "1", "@x/f": "1", "g": "1", "parent": "1", "h": "catalog:", "i": "catalog:n",
	} {
		_, base := splitName(name)
		real := "real-" + base
		if got := r.Backing(name, []string{spec}, real); got != BackingConfirmed {
			t.Errorf("%s: %d, want confirmed", name, got)
		}
		if got := r.Backing(name, []string{spec}, "evil"); got != BackingRefuted {
			t.Errorf("%s for another package: %d, want refuted", name, got)
		}
	}
	if got := r.Backing("c", []string{"1"}, "real-ref"); got != BackingConfirmed {
		t.Errorf("reference to a dependency: %d", got)
	}
	if got := r.Backing("i", []string{"catalog:other"}, "real-i"); got != BackingUnknown {
		t.Errorf("unknown catalog: %d", got)
	}
	var none *Replacements
	if none.Backing("a", nil, "b") != BackingUnknown || none.Backing("a", []string{"1"}, "b") != BackingRefuted {
		t.Error("without rules only the declaration counts")
	}
}

func FuzzSpecBacking(f *testing.F) {
	for _, s := range []string{"^1", "npm:b@1", "npm:", "jsr:@a/b@1", "jsr:@", "patch:a@npm%3A1#x", "patch:patch%3Aa", "$a", "catalog:x"} {
		f.Add("a", s, "a>b@1", s)
	}
	f.Fuzz(func(t *testing.T, name, spec, selector, rule string) {
		if SpecBacking(name, spec, "\x00other") == BackingConfirmed && !strings.Contains(spec+name, "\x00") && !strings.Contains(spec, "%00") {
			t.Fatalf("%q %q confirms a package that it does not name", name, spec)
		}
		r := &Replacements{}
		r.AddOverride(selector, rule)
		r.AddCatalog("", map[string]string{name: rule})
		r.Backing(name, []string{spec, "catalog:"}, "b")
	})
}

// TestNpmrcScopes: which names a registry is for decides which names may be
// sent to the public one.
func TestNpmrcScopes(t *testing.T) {
	refs := npmrcRegistries(".npmrc", []byte("registry=https://a.example.invalid/\n@Acme:registry = https://b.example.invalid/\n\"@c:registry\"=https://c.example.invalid/\nx:registry=https://d.example.invalid/\n"))
	got := map[string]string{}
	for _, r := range refs {
		got[r.URL] = r.Scope
	}
	want := map[string]string{"https://a.example.invalid/": "", "https://b.example.invalid/": "@Acme", "https://c.example.invalid/": "@c"}
	if !maps.Equal(got, want) {
		t.Errorf("scopes = %v, want %v", got, want)
	}
}
