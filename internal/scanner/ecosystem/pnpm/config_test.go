// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"fmt"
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
		s := strings.Join(strings.Fields(r.Location.Path+":"+strconv.Itoa(r.Location.Line)+" "+r.Scope+" "+r.URL), " ")
		if r.Ecosystem != domain.EcosystemNPM {
			s += " " + string(r.Ecosystem)
		}
		out = append(out, s)
	}
	return out
}

func TestWorkspaceRegistries(t *testing.T) {
	const a, b = "https://a.example.invalid/", "https://b.example.invalid/"
	const f = workspaceName
	for name, tt := range map[string]struct {
		content string
		want    []string
	}{
		"empty":           {"", nil},
		"comment":         {"# registry: hunter2\n", nil},
		"default":         {"registry: " + a + "\r\n", []string{f + ":1 " + a}},
		"scopes":          {"registries:\n  default: " + a + "\n  '@b': " + b + "\n", []string{f + ":2 " + a, f + ":3 @b " + b}},
		"unknown key":     {"registries:\n  b: " + b + "\n", []string{f + ":2 " + b}},
		"declarations":    {"registries:\n  " + a + ":\n    scopes: ['@', '@a']\n  " + b + ":\n    scopes:\n      - '@b'\n", []string{f + ":2 " + a, f + ":2 @a " + a, f + ":4 @b " + b}},
		"no routes":       {"registries:\n  " + a + ":\n  " + b + ": {serverType: npm, scopes: }\n", []string{f + ":2 " + a, f + ":3 " + b}},
		"ecosystems":      {"registries: {" + a + ": {ecosystem: pypi, packages: [x]}, " + b + ": {ecosystem: cargo}}\n", []string{f + ":1 " + a + " PyPI", f + ":1 " + b + " crates.io"}},
		"other ecosystem": {"registries: {" + a + ": {ecosystem: hunter2}}\n", []string{f + ":0", f + ":1 " + a}},
		"prefix":          {"namedRegistries:\n  a: " + a + "\n", []string{f + ":2 " + a}},
		"aliases":         {"x: &x " + a + "\ny: &y {'@b': *x}\nregistry: *x\nregistries: *y\n", []string{f + ":3 " + a, f + ":2 @b " + a}},
		"nothing":         {"registry:\nregistries:\nnamedRegistries:\ninclude:\n", nil},
		"other settings":  {"packages: [a]\n_auth: hunter2\nhttpProxy: hunter2\ncatalog:\n  registry: hunter2\n", nil},
		"credentials":     {"registries:\n  " + a + ":\n    _authToken: hunter2\n", []string{f + ":2 " + a}},
		"environment":     {"registry: ${REGISTRY}\n", []string{f + ":1 ${REGISTRY}"}},
		"syntax":          {"registry: " + a + "\n hunter2: [\n", []string{f + ":0"}},
		"list":            {"- registry: hunter2\n", []string{f + ":0"}},
		"registry list":   {"registry: [hunter2]\n", []string{f + ":0"}},
		"registries text": {"registries: hunter2\n", []string{f + ":0"}},
		"scope of a list": {"registries: {" + a + ": {scopes: '@a'}, " + b + ": {scopes: [[x], x, '@b']}}\n", []string{f + ":0", f + ":1 " + a, f + ":0", f + ":0", f + ":1 @b " + b}},
		"entry list":      {"registries: {" + a + ": [hunter2]}\n", []string{f + ":0", f + ":1 " + a}},
		"mixed forms":     {"registries: {" + a + ": " + b + "}\n", []string{f + ":0", f + ":1 " + b}},
		"merge":           {"x: &x {registry: " + a + "}\n<<: *x\n", []string{f + ":0"}},
		"documents":       {"registry: " + a + "\n---\nregistry: " + b + "\n", []string{f + ":0", f + ":1 " + a}},
		"include":         {"include:\n  ./c/r.yaml: '*'\n  ../r.yaml: [catalog]\n", []string{"c/r.yaml:1 " + b, f + ":0"}},
		"broken include":  {"include: {./c/none.yaml: '*', ./c/bad.yaml: '*', ./c/nested.yaml: '*'}\n", []string{f + ":0", "c/bad.yaml:0", "c/nested.yaml:1 " + b, "c/nested.yaml:0"}},
		"package":         {"include: {'@b/policy': [trustPolicy], c: [registries], d: '*'}\n", []string{f + ":0", f + ":0"}},
		"include text":    {"include: hunter2\n", []string{f + ":0"}},
	} {
		fsys := fstest.MapFS{
			f: {Data: []byte(tt.content)}, "c/r.yaml": {Data: []byte("registry: " + b)}, "c/bad.yaml": {Data: []byte("[")},
			"c/nested.yaml": {Data: []byte("registry: " + b + "\ninclude: {./r.yaml: '*'}")},
		}
		if got := shownRefs(workspaceRegistries(fsys, f)); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func TestConfigRegistries(t *testing.T) {
	sample, err := os.ReadFile("testdata/config/pnpm-workspace.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var many strings.Builder
	many.WriteString("include:\n")
	for i := range maxIncludes + 1 {
		fmt.Fprintf(&many, "  p%d: [catalog]\n", i)
	}
	file := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	for name, tt := range map[string]struct {
		fsys fstest.MapFS
		want []string
	}{
		"none": {fstest.MapFS{}, nil},
		"sample": {fstest.MapFS{"web/pnpm-workspace.yaml": file(string(sample)), "web/config/registry.yaml": file("registry: a")}, []string{
			"web/pnpm-workspace.yaml:7 @acme https://npm.example.invalid/hunter2/npm/", "web/pnpm-workspace.yaml:7 @tools https://npm.example.invalid/hunter2/npm/",
			"web/pnpm-workspace.yaml:11 https://mirror.example.invalid/", "web/pnpm-workspace.yaml:14 https://pypi.example.invalid/simple/ PyPI",
			"web/pnpm-workspace.yaml:17 https://index.crates.io/ crates.io", "web/pnpm-workspace.yaml:20 https://bot:hunter2@old.example.invalid/", "web/config/registry.yaml:1 a",
		}},
		"both":      {fstest.MapFS{"web/.npmrc": file("registry=a"), "web/pnpm-workspace.yaml": file("registry: b")}, []string{"web/.npmrc:1 a", "web/pnpm-workspace.yaml:1 b"}},
		"nearest":   {fstest.MapFS{"web/pnpm-workspace.yaml": file("registry: a"), "pnpm-workspace.yaml": file("registry: b")}, []string{"web/pnpm-workspace.yaml:1 a"}},
		"parent":    {fstest.MapFS{"pnpm-workspace.yaml": file("registry: b")}, []string{"pnpm-workspace.yaml:1 b"}},
		"too large": {fstest.MapFS{"web/pnpm-workspace.yaml": file(strings.Repeat("#", maxWorkspaceSize+1))}, []string{"web/pnpm-workspace.yaml:0"}},
		"directory": {fstest.MapFS{"web/pnpm-workspace.yaml/x": file("")}, []string{"web/pnpm-workspace.yaml:0"}},
		"includes":  {fstest.MapFS{"web/pnpm-workspace.yaml": file(many.String())}, []string{"web/pnpm-workspace.yaml:0"}},
		"others":    {fstest.MapFS{"web/.yarnrc": file("registry a"), "web/.yarnrc.yml": file("npmRegistryServer: a"), "web/bunfig.toml": file("install.registry = 'a'")}, nil},
	} {
		if got := shownRefs(configRegistries(tt.fsys, "web")); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}

func FuzzWorkspaceRegistries(f *testing.F) {
	sample, err := os.ReadFile("testdata/config/pnpm-workspace.yaml")
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{string(sample), "registries: {default: a, '@b': c}", "a: &a\n  <<: *a\nregistries: *a\ninclude: *a", "include: {./x.yaml: '*', ../y: [], z: [registry]}", "registry: [", "- a", "---\n---"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fsys := fstest.MapFS{workspaceName: {Data: data}, "x.yaml": {Data: data}}
		for _, r := range workspaceRegistries(fsys, workspaceName) {
			if r.Kind != domain.RegistryConfig || r.Location.Path != workspaceName && r.Location.Path != "x.yaml" ||
				(r.URL == "") != (r.Location.Line == 0) || r.URL == "" && r.Scope != "" {
				t.Fatalf("reference %+v", r)
			}
		}
	})
}
