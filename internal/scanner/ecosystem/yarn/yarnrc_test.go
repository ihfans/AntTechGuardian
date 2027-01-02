// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

func shownRefs(refs []domain.RegistryRef) (out []string) {
	for _, r := range refs {
		out = append(out, strings.Join(strings.Fields(r.Location.Path+":"+strconv.Itoa(r.Location.Line)+" "+r.Scope+" "+r.URL), " "))
	}
	return out
}

func TestYarnrcRegistries(t *testing.T) {
	const a, b = "https://a.example.invalid/", "https://b.example.invalid/"
	for name, tt := range map[string]struct {
		content string
		want    []string
	}{
		"empty":             {"", nil},
		"comments":          {"\n# registry \"hunter2\"\n\n", nil},
		"default and scope": {"registry \"" + a + "\"\n\"@b:registry\" \"" + b + "\"\n", []string{"f:1 " + a, "f:2 @b " + b}},
		"CRLF and BOM":      {"\ufeffregistry \"" + a + "\"\r\n\r\n\"@b:registry\" \"" + b + "\"\r\n", []string{"f:1 " + a, "f:3 @b " + b}},
		"colon and comment": {"registry: \"" + a + "\" # note\n", []string{"f:1 " + a}},
		"several keys":      {"\"@a:registry\", registry \"" + a + "\"\n", []string{"f:1 @a " + a, "f:1 " + a}},
		"one line":          {"strict-ssl false registry \"" + a + "\"\n", []string{"f:1 " + a}},
		"option":            {"--registry \"" + a + "\"\n--install.registry \"" + b + "\"\n", []string{"f:1 " + a, "f:2 " + b}},
		"option with value": {"\"--registry=" + a + "\" \"\"\n\"--install.registry=" + b + "\" true\n", []string{"f:1 " + a, "f:2 " + b}},
		"after a block":     {"env:\n  registry \"hunter2\"\nregistry \"" + a + "\"\n", []string{"f:3 " + a}},
		"other settings":    {"network-timeout 600000\nstrict-ssl false\nmy:\n  registry hunter2\n\"_authToken\" hunter2\n\"my:registry\" hunter2\n--install.pure-lockfile true\nregistry \"\"\n", nil},
		"YAML":              {"registry: " + a + "\n\"@b:registry\": " + b + "\n_authToken: hunter2\n", []string{"f:1 " + a, "f:2 @b " + b}},
		"YAML list":         {"x: " + a + "\nregistry: [hunter2]\n", []string{"f:0"}},
		"YAML documents":    {"x: " + a + "\n---\nregistry: " + a + "\n", []string{"f:0"}},
		"YAML merge":        {"x: &x\n  registry: " + a + "\n<<: *x\n", []string{"f:0"}},
		"URL not quoted":    {"registry " + a + "\n", []string{"f:0"}},
		"scope not quoted":  {"@b:registry \"" + b + "\"\n", []string{"f:0"}},
		"no value":          {"registry\n", []string{"f:0"}},
		"open string":       {"registry \"hunter2\n", []string{"f:0"}},
		"odd indentation":   {"env:\n   a \"b\"\nregistry \"" + a + "\"\n", []string{"f:0"}},
		"merge conflict":    {"<<<<<<< HEAD\nregistry \"" + a + "\"\n=======\nregistry \"" + b + "\"\n>>>>>>> x\n", []string{"f:0"}},
	} {
		if got := shownRefs(yarnrcRegistries("f", []byte(tt.content))); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func TestClassicRegistries(t *testing.T) {
	sample, err := os.ReadFile("testdata/config/yarnrc")
	if err != nil {
		t.Fatal(err)
	}
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	for name, tt := range map[string]struct {
		fsys fstest.MapFS
		want []string
	}{
		"sample": {fstest.MapFS{"web/.yarnrc": file(string(sample))},
			[]string{"web/.yarnrc:5 @acme https://acme.example.invalid/npm/", "web/.yarnrc:10 https://bot:hunter2@npm.example.invalid/", "web/.yarnrc:13 https://add.example.invalid/"}},
		"all": {fstest.MapFS{"web/.npmrc": file("registry=a"), "web/.yarnrc": file("registry b"), ".yarnrc": file("registry c")},
			[]string{"web/.npmrc:1 a", "web/.yarnrc:1 b", ".yarnrc:1 c"}},
		"parents": {fstest.MapFS{".npmrc": file("@a:registry=a"), ".yarnrc": file("registry b"), "web/app/.npmrc": file("registry=c"), "other/.npmrc": file("registry=d")},
			[]string{".npmrc:1 @a a", ".yarnrc:1 b"}},
		"unreadable parent": {fstest.MapFS{".npmrc/x": file("")}, []string{".npmrc:0"}},
		"too large":         {fstest.MapFS{"web/.yarnrc": file(strings.Repeat("#", maxRCSize+1))}, []string{"web/.yarnrc:0"}},
		"directory":         {fstest.MapFS{"web/.yarnrc/x": file("")}, []string{"web/.yarnrc:0"}},
		"others":            {fstest.MapFS{"web/.yarnrc.yml": file("npmRegistryServer: a"), "web/bunfig.toml": file("install.registry = 'a'"), "web/pnpm-workspace.yaml": file("registry: a"), "web/app/.yarnrc": file("registry a")}, nil},
	} {
		if got := shownRefs(classicRegistries(tt.fsys, "web")); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

// TestRegistriesOfTheRightRelease: Yarn 1 reads .npmrc and .yarnrc, later
// releases only .yarnrc.yml.
func TestRegistriesOfTheRightRelease(t *testing.T) {
	for lock, want := range map[string][]string{
		v1Header + "\n":               {".npmrc:1 n", ".yarnrc:1 c"},
		"__metadata:\n  version: 8\n": {".yarnrc.yml:1 b"},
	} {
		for _, dir := range []string{"", "apps/web/"} { // a parent counts like the directory itself
			fsys := fstest.MapFS{dir + "package.json": {Data: []byte("{}")}, dir + lockfileName: {Data: []byte(lock)},
				".npmrc": {Data: []byte("registry=n")}, ".yarnrc": {Data: []byte("registry c")}, rcName: {Data: []byte("npmRegistryServer: b")}}
			res, err := Adapter{}.Parse(context.Background(), fsys, dir+lockfileName)
			if err != nil {
				t.Fatal(err)
			}
			if got := shownRefs(res.Registries); !slices.Equal(got, want) {
				t.Errorf("%q in %q: got %q, want %q", lock, dir, got, want)
			}
		}
	}
}

func FuzzYarnrcRegistries(f *testing.F) {
	sample, err := os.ReadFile("testdata/config/yarnrc")
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{string(sample), "registry: https://a\n", "a, b: \"c\"\r\n  d 1\n", "\"--x.registry=a\" true", "registry \"\\u0061\"", "a:\n  b:\n", "\"", "x: &x\n<<: *x"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		lines := strings.Count(string(data), "\n") + strings.Count(string(data), "\r") + 1
		for _, r := range yarnrcRegistries(classicRCName, data) {
			if r.Kind != domain.RegistryConfig || r.Location.Path != classicRCName || (r.URL == "") != (r.Location.Line == 0) ||
				r.URL == "" && r.Scope != "" || r.Scope != "" && r.Scope[0] != '@' {
				t.Fatalf("reference %+v", r)
			}
			// YAML also counts other characters as the end of a line.
			if _, classic := classicSettings(data); classic && r.Location.Line > lines {
				t.Fatalf("line %d of %d", r.Location.Line, lines)
			}
		}
	})
}

// TestManifestRegistriesOnce: a file that counts for a member and for the root
// of its workspace is reported once.
func TestManifestRegistriesOnce(t *testing.T) {
	fsys := fstest.MapFS{
		".yarnrc":               {Data: []byte("registry \"https://a.example/\"\n\"@s:registry\" \"https://b.example/\"\n")},
		"package.json":          {Data: []byte(`{"workspaces": ["apps/*"]}`)},
		"apps/web/package.json": {Data: []byte(`{"dependencies": {"x": "1.0.0"}}`)},
	}
	res, err := npm.Adapter{}.Parse(context.Background(), fsys, "apps/web/package.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Registries) != 2 || res.Registries[0].Location.Line != 1 || res.Registries[1].Location.Line != 2 {
		t.Errorf("registries = %+v", res.Registries)
	}
}
