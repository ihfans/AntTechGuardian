// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestConfigurationSecretsAreNotShown: the configuration files of package
// managers are read for the names of registries only. Nothing else of them
// may reach a report, a message or an error.
func TestConfigurationSecretsAreNotShown(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	npmFiles := npmLock("7.6.0")
	yarnFiles := map[string]string{
		"package.json": `{"dependencies": {"ms": "2.1.3"}}`,
		"yarn.lock":    "__metadata:\n  version: 8\n\n\"ms@npm:2.1.3\":\n  version: 2.1.3\n  resolution: \"ms@npm:2.1.3\"\n  checksum: 10c0/00\n  languageName: node\n  linkType: hard\n",
	}
	bunFiles := map[string]string{
		"package.json": `{"dependencies": {"ms": "2.1.3"}}`,
		"bun.lock":     `{"lockfileVersion": 1, "workspaces": {"": {"dependencies": {"ms": "2.1.3"}}}, "packages": {"ms": ["ms@2.1.3", "", {}, "sha512-AAAA"]}}`,
	}
	yarn1Files := map[string]string{
		"package.json": bunFiles["package.json"],
		"yarn.lock":    "# yarn lockfile v1\n\n\nms@2.1.3:\n  version \"2.1.3\"\n  resolved \"https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#574c8138ce1d2b5861f0b44579dbadd60c6615b2\"\n  integrity sha512-AAAA\n",
	}
	pnpmFiles := map[string]string{
		"package.json":   bunFiles["package.json"],
		"pnpm-lock.yaml": "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ms:\n        specifier: 2.1.3\n        version: 2.1.3\n\npackages:\n\n  ms@2.1.3:\n    resolution: {integrity: sha512-AAAA}\n\nsnapshots:\n\n  ms@2.1.3: {}\n",
	}
	const s = "hunter2"
	for _, tt := range []struct {
		name, file, content string
		base                map[string]string
		reported            bool // the registry is reported
	}{
		{"npm token", ".npmrc", "//npm.example.invalid/:_authToken=" + s + "\n_auth=" + s + "\n_password=" + s + "\n", npmFiles, false},
		{"npm user", ".npmrc", "registry=https://bot:" + s + "@npm.example.invalid/\n", npmFiles, true},
		{"npm token as user", ".npmrc", "@acme:registry=https://" + s + "@npm.example.invalid/\n", npmFiles, true},
		{"npm path", ".npmrc", "registry=https://npm.example.invalid/" + s + "/org/npm/\n", npmFiles, true},
		{"npm query", ".npmrc", "registry=https://npm.example.invalid/?t=" + s + "#" + s + "\n", npmFiles, true},
		{"npm slash in password", ".npmrc", "registry=https://bot:1/" + s + "@npm.example.invalid/\n", npmFiles, true},
		{"npm no URL", ".npmrc", "registry=" + s + "\n", npmFiles, true},
		{"npm environment", ".npmrc", "registry=https://${X}:" + s + "@npm.example.invalid/\n", npmFiles, false},
		{"npm wrong syntax", ".npmrc", "registry=\"https://bot:" + s + "@npm.example.invalid/\n" + s + "\n=" + s + "\n", npmFiles, true},
		{"yarn token", ".yarnrc.yml", "npmAuthToken: " + s + "\nnpmRegistryServer: https://npm.example.invalid/" + s + "\n", yarnFiles, true},
		{"yarn scope", ".yarnrc.yml", "npmScopes:\n  acme:\n    npmAuthIdent: bot:" + s + "\n    npmRegistryServer: https://bot:" + s + "@npm.example.invalid\n", yarnFiles, true},
		{"yarn alias", ".yarnrc.yml", "npmAuthToken: *" + s + "\n", yarnFiles, false},
		{"yarn duplicate key", ".yarnrc.yml", s + ": 1\n" + s + ": 2\nnpmRegistryServer: [" + s + "]\n", yarnFiles, false},
		{"yarn catalog shape", ".yarnrc.yml", "catalog: " + s + "\nnpmAuthToken: " + s + "\n", yarnFiles, false},
		{"bun token", "bunfig.toml", "[install]\nregistry = { url = \"https://npm.example.invalid/" + s + "\", token = \"" + s + "\" }\n", bunFiles, true},
		{"bun scope", "bunfig.toml", "[install.scopes]\nacme = \"https://bot:" + s + "@npm.example.invalid/\"\nb = { username = \"" + s + "\", password = \"" + s + "\", url = \"https://" + s + "@npm.example.invalid\" }\n", bunFiles, true},
		{"bun only credentials", "bunfig.toml", "[install]\nregistry = { token = \"" + s + "\" }\nca = \"" + s + "\"\n", bunFiles, false},
		{"bun no URL", "bunfig.toml", "[install]\nregistry = \"" + s + "\"\n", bunFiles, true},
		{"bun environment", "bunfig.toml", "[install]\nregistry = \"https://$USER:" + s + "@npm.example.invalid/\"\n", bunFiles, false},
		{"bun wrong syntax", "bunfig.toml", "[install]\nregistry = \"" + s + "\n" + s + "\n", bunFiles, false},
		{"bun wrong type", "bunfig.toml", "[install]\nregistry = [\"" + s + "\"]\nscopes = \"" + s + "\"\n", bunFiles, false},
		{"yarn 1 token", ".yarnrc", "\"//npm.example.invalid/:_authToken\" " + s + "\n_password \"" + s + "\"\n", yarn1Files, false},
		{"yarn 1 user", ".yarnrc", "registry \"https://bot:" + s + "@npm.example.invalid/" + s + "?t=" + s + "#" + s + "\"\n", yarn1Files, true},
		{"yarn 1 scope", ".yarnrc", "\"@acme:registry\" \"https://" + s + "@npm.example.invalid/\"\n", yarn1Files, true},
		{"yarn 1 option", ".yarnrc", "--install.registry \"https://bot:" + s + "@npm.example.invalid/\"\n", yarn1Files, true},
		{"yarn 1 environment", ".yarnrc", "registry \"https://${X}:" + s + "@npm.example.invalid/\"\n", yarn1Files, false},
		{"yarn 1 wrong syntax", ".yarnrc", "registry \"https://bot:" + s + "@npm.example.invalid/\n" + s + "\n", yarn1Files, false},
		{"pnpm user", "pnpm-workspace.yaml", "registry: https://bot:" + s + "@npm.example.invalid/" + s + "\n_auth: " + s + "\n", pnpmFiles, true},
		{"pnpm scope", "pnpm-workspace.yaml", "registries:\n  '@acme': https://" + s + "@npm.example.invalid/\n", pnpmFiles, true},
		{"pnpm declaration", "pnpm-workspace.yaml", "registries:\n  https://bot:" + s + "@npm.example.invalid/" + s + "/:\n    _authToken: " + s + "\n    scopes: ['@acme', " + s + "]\n", pnpmFiles, true},
		{"pnpm named", "pnpm-workspace.yaml", "namedRegistries:\n  work: https://bot:1/" + s + "@npm.example.invalid/\n", pnpmFiles, true},
		{"pnpm environment", "pnpm-workspace.yaml", "registry: https://${X}:" + s + "@npm.example.invalid/\n", pnpmFiles, false},
		{"pnpm include", "pnpm-workspace.yaml", "include:\n  ./" + s + ".yaml: '*'\n  '@acme/" + s + "': [registries]\n", pnpmFiles, false},
		{"pnpm wrong syntax", "pnpm-workspace.yaml", "registry: [" + s + "\n" + s + ": *" + s + "\n", pnpmFiles, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := temprepo.New(t, withFile(tt.base, tt.file, tt.content), temprepo.Options{})
			reported, listed := false, false
			for _, args := range [][]string{
				{"scan", "--db-path", db, "--output", "json"}, {"scan", "--db-path", db}, {"scan", "--db-path", db, "--lang", "id"},
				{"explain", "AG-LOCK-005", "--output", "json"}, {"explain", "AG-LOCK-005"}, {"why", "ms", "--output", "json"},
			} {
				r := scanIn(t, dir, args...)
				if strings.Contains(r.stdout+r.stderr, s) {
					t.Errorf("%v shows the secret:\n%s\n%s", args, r.stdout, r.stderr)
				}
				listed = listed || args[0] == "scan" && strings.Contains(r.stdout, `"path": "`+tt.file+`"`) &&
					(strings.Contains(r.stdout, `"source_unreadable"`) || strings.Contains(r.stdout, `"environment_variable"`))
				reported = reported || args[0] == "scan" && strings.Contains(r.stdout, `"rule_id": "AG-LOCK-005"`)
			}
			if reported != tt.reported {
				t.Errorf("registry reported: %v, want %v", reported, tt.reported)
			}
			if doubt := strings.Contains(tt.name, "environment") || strings.Contains(tt.name, "wrong") || strings.Contains(tt.name, "include"); doubt && !reported && !listed {
				t.Error("the file is skipped without a word")
			}
		})
	}
}
