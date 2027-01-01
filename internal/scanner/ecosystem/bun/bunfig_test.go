// SPDX-License-Identifier: AGPL-3.0-or-later

package bun

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func shownRefs(refs []domain.RegistryRef) (out []string) {
	for _, r := range refs {
		out = append(out, strings.Join(strings.Fields(r.Location.Path+":"+strconv.Itoa(r.Location.Line)+" "+r.Scope+" "+r.URL), " "))
	}
	return out
}

func TestBunfigRegistries(t *testing.T) {
	const a, b = "https://a.example.invalid/", "https://b.example.invalid/"
	for name, tt := range map[string]struct {
		content string
		want    []string
	}{
		"empty":          {"", nil},
		"text":           {"[install]\nregistry = \"" + a + "\"\n", []string{"f:2 " + a}},
		"CRLF":           {"[install]\r\nregistry = '" + a + "'\r\n", []string{"f:2 " + a}},
		"inline table":   {"[install]\nregistry = { url = \"" + a + "\", token = \"hunter2\" }\n", []string{"f:2 " + a}},
		"table":          {"[install.registry]\nusername = \"hunter2\"\nurl = \"" + a + "\"\n", []string{"f:3 " + a}},
		"dotted":         {"install.registry = \"" + a + "\"\n", []string{"f:1 " + a}},
		"scopes":         {"[install.scopes]\n\"@b\" = \"" + b + "\"\na = { token = \"$hunter2\", url = \"" + a + "\" }\n", []string{"f:2 @b " + b, "f:3 @a " + a}},
		"escapes":        {"[install]\nregistry = \"https:\\u002f/a.example.invalid/\"\n", []string{"f:0 " + a}},
		"no URL":         {"[install]\nregistry = { token = \"hunter2\" }\nscopes = { a = { token = \"hunter2\" }, \"\" = \"hunter2\", b = \"\" }\n", nil},
		"environment":    {"[install]\nregistry = \"$REGISTRY\"\n", []string{"f:2 $REGISTRY"}},
		"other settings": {"registry = \"hunter2\"\n[install]\nca = \"hunter2\"\ncafile = \"hunter2\"\n[serve]\nregistry = \"hunter2\"\n", nil},
		"syntax":         {"[install]\nregistry = \"" + a + "\"\nhunter2\n", []string{"f:0"}},
		"duplicate":      {"[install]\nregistry = \"" + a + "\"\nregistry = \"" + b + "\"\n", []string{"f:0"}},
		"list":           {"[install]\nregistry = [\"hunter2\"]\n[install.scopes]\na = \"" + a + "\"\n", []string{"f:4 @a " + a, "f:0"}},
		"URL of a table": {"[install]\nregistry = { url = 1 }\n", []string{"f:0"}},
		"scopes as text": {"[install]\nscopes = \"hunter2\"\n", []string{"f:0"}},
		"install text":   {"install = \"hunter2\"\n", []string{"f:0"}},
	} {
		if got := shownRefs(bunfigRegistries("f", []byte(tt.content))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func TestConfigRegistries(t *testing.T) {
	sample, err := os.ReadFile("testdata/config/bunfig.toml")
	if err != nil {
		t.Fatal(err)
	}
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	for name, tt := range map[string]struct {
		fsys fstest.MapFS
		want []string
	}{
		"none": {fstest.MapFS{"bunfig.toml": file(string(sample))}, nil}, // of another project
		"sample": {fstest.MapFS{"web/bunfig.toml": file(string(sample))},
			[]string{"web/bunfig.toml:6 https://npm.example.invalid/", "web/bunfig.toml:10 @tools https://bot:hunter2@tools.example.invalid/", "web/bunfig.toml:9 @acme https://acme.example.invalid/npm/"}},
		"both": {fstest.MapFS{"web/bunfig.toml": file("install.registry = \"b\""), "web/.npmrc": file("registry=a")},
			[]string{"web/.npmrc:1 a", "web/bunfig.toml:1 b"}},
		"too large": {fstest.MapFS{"web/bunfig.toml": file(strings.Repeat("#", maxBunfigSize+1))}, []string{"web/bunfig.toml:0"}},
		"directory": {fstest.MapFS{"web/bunfig.toml/x": file("")}, []string{"web/bunfig.toml:0"}},
		"others":    {fstest.MapFS{"web/.yarnrc": file("registry a"), "web/.yarnrc.yml": file("npmRegistryServer: a"), "web/pnpm-workspace.yaml": file("registry: a")}, nil},
	} {
		if got := shownRefs(configRegistries(tt.fsys, "web")); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func FuzzBunfigRegistries(f *testing.F) {
	sample, err := os.ReadFile("testdata/config/bunfig.toml")
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{string(sample), "[install]\nregistry = \"a\"", "install.scopes.a = { url = 'b' }", "[[install]]", "install = 1", "[install]\nregistry = \"\\u0061\""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		lines := strings.Count(string(data), "\n") + 1
		for _, r := range bunfigRegistries(bunfigName, data) {
			if r.Kind != domain.RegistryConfig || r.Ecosystem != domain.EcosystemNPM || r.Location.Path != bunfigName ||
				r.Location.Line < 0 || r.Location.Line > lines || r.URL == "" && (r.Location.Line != 0 || r.Scope != "") {
				t.Fatalf("reference %+v", r)
			}
		}
	})
}
