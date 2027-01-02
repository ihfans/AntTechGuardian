// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"slices"
	"strconv"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func rcRegistries(content string) (out []string) {
	fsys := fstest.MapFS{"web/" + rcName: &fstest.MapFile{Data: []byte(content)}}
	for _, r := range configRegistries(fsys, "web") {
		out = append(out, strconv.Itoa(r.Location.Line)+" "+r.URL)
	}
	return out
}

func TestConfigRegistries(t *testing.T) {
	if got := configRegistries(fstest.MapFS{}, "."); got != nil {
		t.Errorf("no file: %+v", got)
	}
	for name, tt := range map[string]struct {
		content string
		want    []string
	}{
		"empty":             {"", nil},
		"default and scope": {"npmRegistryServer: \"https://a.example.invalid\"\r\nnpmScopes:\r\n  acme:\r\n    npmRegistryServer: https://b.example.invalid\r\n    npmAuthToken: hunter2\r\n", []string{"1 https://a.example.invalid", "4 https://b.example.invalid"}},
		"other settings":    {"npmAuthToken: hunter2\nnpmRegistries:\n  //a.example.invalid:\n    npmAuthToken: hunter2\nnpmPublishRegistry: https://p.example.invalid\n", nil},
		"environment":       {"npmRegistryServer: ${REGISTRY}\n", []string{"1 ${REGISTRY}"}},
		"marked server":     {"npmRegistryServer:\n  onConflict: reset\n  value: https://a.example.invalid\n", []string{"3 https://a.example.invalid"}},
		"marked scopes":     {"npmScopes:\n  onConflict: extend\n  acme:\n    npmRegistryServer: https://b.example.invalid\n", []string{"4 https://b.example.invalid"}},
		"marked scope":      {"npmScopes:\n  onConflict: reset\n  value:\n    acme:\n      onConflict: reset\n      value:\n        npmRegistryServer: https://b.example.invalid\n", []string{"7 https://b.example.invalid"}},
		"marked file":       {"onConflict: reset\nvalue:\n  npmRegistryServer: https://a.example.invalid\n", []string{"3 https://a.example.invalid"}},
		"invalid":           {"npmAuthToken: *hunter2\n", []string{"0 "}},
		"unexpected shape":  {"npmRegistryServer: [hunter2]\n", []string{"0 "}},
	} {
		if got := rcRegistries(tt.content); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func FuzzConfigRegistries(f *testing.F) {
	for _, s := range []string{
		"npmRegistryServer: https://a.example.invalid\nnpmScopes:\n  a:\n    npmRegistryServer: b\n", "npmScopes: [a]", "a: &x\n  <<: *x\nnpmScopes: *x", "- a", "npmRegistryServer:",
		"onConflict: reset\nvalue:\n  npmScopes: {onConflict: extend, a: {onConflict: reset, value: {npmRegistryServer: b}}}\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, r := range configRegistries(fstest.MapFS{rcName: &fstest.MapFile{Data: data}}, ".") {
			if r.Kind != domain.RegistryConfig || r.Location.Path != rcName || (r.URL == "") != (r.Location.Line == 0) {
				t.Fatalf("reference %+v", r)
			}
		}
	})
}

func TestConfigRegistryScopes(t *testing.T) {
	refs := configRegistries(fstest.MapFS{rcName: {Data: []byte(
		"npmRegistryServer: https://a.example.invalid\nnpmScopes:\n  acme:\n    npmRegistryServer: https://b.example.invalid\n",
	)}}, ".")
	if len(refs) != 2 || refs[0].Scope != "" || refs[1].Scope != "@acme" || refs[1].URL != "https://b.example.invalid" {
		t.Errorf("refs = %+v", refs)
	}
}

// TestConfigRegistriesOfParents: every .yarnrc.yml up to the root of the scan
// counts, also when a nearer one sets the same key.
func TestConfigRegistriesOfParents(t *testing.T) {
	const scoped = "npmScopes:\n  acme:\n    npmRegistryServer: "
	fsys := fstest.MapFS{
		rcName:               {Data: []byte(scoped + "https://a.example.invalid\n")},
		"apps/" + rcName:     {Data: []byte("npmAuthToken: *hunter2\n")},
		"apps/web/" + rcName: {Data: []byte(scoped + "https://b.example.invalid\n")},
		"libs/" + rcName:     {Data: []byte("npmRegistryServer: https://c.example.invalid\n")},
	}
	want := []string{"apps/web/.yarnrc.yml:3 @acme https://b.example.invalid", "apps/.yarnrc.yml:0", ".yarnrc.yml:3 @acme https://a.example.invalid"}
	if got := shownRefs(configRegistries(fsys, "apps/web")); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
