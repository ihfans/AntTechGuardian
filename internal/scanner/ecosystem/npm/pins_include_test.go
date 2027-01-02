// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestManifestPinsOfIncludedFiles: what replaces an exact version can be in a
// file that pnpm-workspace.yaml includes, and in a nested map.
func TestManifestPinsOfIncludedFiles(t *testing.T) {
	const override = "overrides: {is-odd: 'npm:is-even@1.0.0'}"
	for name, tt := range map[string]struct {
		workspace, included string
		known               bool
	}{
		"in the file":       {override, "", false},
		"other package":     {"include: {./c/a.yaml: [overrides]}", "overrides: {is-number: 6.0.0}", true},
		"included":          {"include: {./c/a.yaml: [overrides]}", override, false},
		"rules":             {"overrides: {unused: ignore, rules: {is-odd: 3.0.1}}", "", false},
		"rules, other":      {"overrides: {rules: {is-number: 6.0.0}}", "", true},
		"included rules":    {"include: {./c/a.yaml: '*'}", "overrides: {rules: {is-odd: 3.0.1}}", false},
		"catalog entries":   {"catalog: {mode: strict, entries: {is-odd: 3.0.1}}", "", true},
		"not delegated":     {"include: {./c/a.yaml: [catalog]}", override, false},
		"missing":           {"include: {./c/b.yaml: [overrides]}", "", false},
		"outside":           {"include: {../b.yaml: [overrides]}", "", false},
		"nested include":    {"include: {./c/a.yaml: '*'}", "include: {./b.yaml: '*'}", false},
		"broken":            {"include: {./c/a.yaml: '*'}", "overrides: [", false},
		"two owners":        {"overrides: {x: 1.0.0}\ninclude: {./c/a.yaml: '*'}", "overrides: {y: 1.0.0}", false},
		"package, policy":   {"configDependencies: {p: 1.0.0}\ninclude: {p: [trustPolicy]}", "", true},
		"package, override": {"configDependencies: {p: 1.0.0}\ninclude: {p: [overrides]}", "", false},
	} {
		// In the project itself, and in the root of its workspace.
		for _, member := range []bool{false, true} {
			dir, workspace := "", tt.workspace
			if member {
				dir, workspace = "apps/web/", "packages: ['apps/*']\n"+workspace
			}
			fsys := files(dir+"package.json", `{"dependencies": {"is-odd": "3.0.0"}}`, "pnpm-workspace.yaml", workspace, "c/a.yaml", tt.included)
			want := map[string]string{"is-odd@3.0.0?": "prod"}
			if tt.known {
				want = map[string]string{"is-odd@3.0.0": "prod"}
			}
			if d := cmp.Diff(want, versions(mustParse(t, fsys, dir+"package.json"))); d != "" {
				t.Errorf("%s, member %v (-want +got):\n%s", name, member, d)
			}
			if got := Overridden(fsys, dir+".", "is-odd", "3.0.0"); got == tt.known {
				t.Errorf("%s, member %v: overridden = %v", name, member, got)
			}
		}
	}
}

// TestManifestPinsOfIncludedMembers: the patterns of the members can be in an
// included file, relative to it.
func TestManifestPinsOfIncludedMembers(t *testing.T) {
	for name, tt := range map[string]struct {
		root, workspace, included, want string
	}{
		"relative to the file":  {"", "include: {./c/a.yaml: [packages]}", "packages: ['../apps/*', '../libs/*']", "x@1.0.0?"},
		"relative to the root":  {"", "include: {./c/a.yaml: [packages]}", "packages: ['apps/*', 'libs/*']", "x@1.0.0"},
		"workspace in the scan": {"w/", "include: {./c/a.yaml: [packages]}", "packages: ['../apps/*', '../libs/*']", "x@1.0.0?"},
		"excluded":              {"", "include: {./c/a.yaml: [packages]}", "packages: ['../*/*', '!../apps/web']", "x@1.0.0"},
		"missing file":          {"", "include: {./c/b.yaml: [packages]}", "", "x@1.0.0?"},
		"not a list":            {"", "include: {./c/a.yaml: [packages]}", "packages: a", "x@1.0.0?"},
		"broken workspace":      {"", "packages: [", "", "x@1.0.0?"},
	} {
		// The member of the same name is what is installed for x.
		fsys := files(tt.root+"pnpm-workspace.yaml", tt.workspace, tt.root+"c/a.yaml", tt.included,
			tt.root+"apps/web/package.json", `{"dependencies": {"x": "1.0.0"}}`, tt.root+"libs/x/package.json", `{"name": "x"}`)
		if d := cmp.Diff(map[string]string{tt.want: "prod"}, versions(mustParse(t, fsys, tt.root+"apps/web/package.json"))); d != "" {
			t.Errorf("%s (-want +got):\n%s", name, d)
		}
	}
}
