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
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := temprepo.New(t, withFile(tt.base, tt.file, tt.content), temprepo.Options{})
			reported := false
			for _, args := range [][]string{
				{"scan", "--db-path", db, "--output", "json"}, {"scan", "--db-path", db}, {"scan", "--db-path", db, "--lang", "id"},
				{"explain", "AG-LOCK-005", "--output", "json"}, {"explain", "AG-LOCK-005"}, {"why", "ms", "--output", "json"},
			} {
				r := scanIn(t, dir, args...)
				if strings.Contains(r.stdout+r.stderr, s) {
					t.Errorf("%v shows the secret:\n%s\n%s", args, r.stdout, r.stderr)
				}
				reported = reported || args[0] == "scan" && strings.Contains(r.stdout, `"rule_id": "AG-LOCK-005"`)
			}
			if reported != tt.reported {
				t.Errorf("registry reported: %v, want %v", reported, tt.reported)
			}
		})
	}
}
