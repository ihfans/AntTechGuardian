// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestIgnoredKeys(t *testing.T) {
	tests := []struct {
		name, yaml, code, key, suggestion string
	}{
		{"misspelled in a section", "scope:\n  exlude: []\n", WarnUnknownKey, "scope.exlude", "scope.exclude"},
		{"misspelled at the top", "minimum_relase_age: 7d\n", WarnUnknownKey, "minimum_relase_age", "minimum_release_age"},
		{"misspelled section", "registry:\n  npm: [\"https://npm.example.com\"]\n", WarnUnknownKey, "registry", "registries"},
		{"hyphens", "log-level: debug\n", WarnUnknownKey, "log-level", "log_level"},
		{"wrong case of a key read on its own", "Policy:\n  fail_severity: low\n", WarnUnknownKey, "Policy", "policy"},
		{"key outside its section", "max_age: 7d\n", WarnUnknownKey, "max_age", "db.max_age"},
		{"first part of a key", "scope:\n  acknowledge: []\n", WarnUnknownKey, "scope.acknowledge", "scope.acknowledge_unsupported"},
		{"entry of a list", "scope:\n  exclude:\n    - {path: a, reason: b, expires: 2027-01-01}\n    - {path: c, reason: d, expires: 2027-01-01, resaon: e}\n",
			WarnUnknownKey, "scope.exclude[1].resaon", "scope.exclude[1].reason"},
		{"nothing close", "telemetry: true\n", WarnUnknownKey, "telemetry", ""},
		{"ambiguous", "npm: []\n", WarnUnknownKey, "npm", ""},
		{"key with a dot", "db.mode: airgapped\n", WarnDottedKey, "db.mode", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			file := writeFile(t, dir, DefaultFile, tt.yaml)
			cfg, err := Load(Source{Dir: dir})
			if err != nil {
				t.Fatal(err)
			}
			want := []Warning{{Code: tt.code, File: file, Name: tt.key, Suggestion: tt.suggestion}}
			if !slices.Equal(cfg.Warnings, want) {
				t.Errorf("warnings = %+v\nwant       %+v", cfg.Warnings, want)
			}
		})
	}
}

// TestValidKeysAreNotReported uses every key that exists, also in another
// case, which was always accepted.
func TestValidKeysAreNotReported(t *testing.T) {
	for _, doc := range []string{
		"", "{}\n", "LANG: id\nDB:\n  Mode: online\n",
		`lang: id
ci: true
no_color: true
log_level: info
db: {mode: airgapped, max_age: 7d}
minimum_release_age: 7d
scope:
  acknowledge_unsupported: [{path: a, reason: b, expires: 2027-01-01}]
  exclude: [{path: c, reason: d, expires: 2027-01-01}]
registries: {npm: ["https://npm.example.com"], pypi: ["https://pypi.example.com"], cargo: ["https://cargo.example.com"]}
public_mirrors: {npm: ["https://npm.example.com/m"], pypi: ["https://pypi.example.com/m"], cargo: ["https://cargo.example.com/m"]}
internal_packages: {npm: ["@acme"], pypi: [acme-tool], cargo: [acme-tool]}
policy:
  fail_severity: medium
  exceptions: [{rule: release-cooldown, package: "pkg:npm/a@1.0.0", reason: b, expires: 2027-01-01}]
`} {
		cfg, err := Load(Source{File: writeFile(t, t.TempDir(), "c.yaml", doc)})
		if err != nil || cfg.Policy.Err != nil {
			t.Fatalf("%q: %v, %v", doc, err, cfg.Policy.Err)
		}
		if len(cfg.Warnings) > 0 {
			t.Errorf("%q: %+v", doc, cfg.Warnings)
		}
	}
	// An invalid policy stays an error and is not reported twice.
	cfg, err := Load(Source{File: writeFile(t, t.TempDir(), "c.yaml", "policies: []\npolicy: {fail_severty: low}\n")})
	if err != nil || cfg.Policy.Err == nil || len(cfg.Warnings) > 0 {
		t.Errorf("policy: %v, %v, %+v", err, cfg.Policy.Err, cfg.Warnings)
	}
}

func TestIgnoredVariables(t *testing.T) {
	for name, want := range map[string]Warning{
		"ANTGUARD_LAGN":                          {Code: WarnUnknownVariable, Suggestion: "ANTGUARD_LANG"},
		"ANTGUARD_DB_MAXAGE":                     {Code: WarnUnknownVariable, Suggestion: "ANTGUARD_DB_MAX_AGE"},
		"ANTGUARD_MAX_AGE":                       {Code: WarnUnknownVariable, Suggestion: "ANTGUARD_DB_MAX_AGE"},
		"ANTGUARD_CONFG":                         {Code: WarnUnknownVariable, Suggestion: "ANTGUARD_CONFIG"},
		"ANTGUARD_SOMETHING":                     {Code: WarnUnknownVariable},
		"ANTGUARD_POLICY_FAIL_SEVERITY":          {Code: WarnFileOnly, Suggestion: "policy.fail_severity"},
		"ANTGUARD_SCOPE__EXCLUDE":                {Code: WarnFileOnly, Suggestion: "scope.exclude"},
		"ANTGUARD_SCOPE_ACKNOWLEDGE_UNSUPPORTED": {Code: WarnFileOnly, Suggestion: "scope.acknowledge_unsupported"},
	} {
		cfg, err := Load(Source{Environ: []string{name + "=s3cret", name + "=s3cret"}})
		if err != nil {
			t.Fatal(err)
		}
		want.Name = name
		if !slices.Equal(cfg.Warnings, []Warning{want}) {
			t.Errorf("%s: %+v, want %+v", name, cfg.Warnings, want)
		}
	}

	environ := []string{"ANTGUARDIAN=1", "OTHER_ANTGUARD_LAGN=1", "ANTGUARD_CONFIG=", "PATH=/bin"}
	for _, key := range knownKeys {
		environ = append(environ, envName(key)+"=")
	}
	for _, name := range internalVariables {
		environ = append(environ, name+"=1")
	}
	if got := ignoredVariables(environ); len(got) > 0 {
		t.Errorf("known variables reported: %+v", got)
	}
}

// TestInternalVariables keeps the list of antguard's own test and build
// variables complete.
func TestInternalVariables(t *testing.T) {
	root := filepath.Join("..", "..")
	quoted := regexp.MustCompile(`["']?(ANTGUARD_[A-Z_]*[A-Z])\b`)
	inGo := regexp.MustCompile(`(?:Getenv|LookupEnv|Setenv)\("(ANTGUARD_[A-Z_]*[A-Z])"|= "(ANTGUARD_[A-Z_]*[A-Z])"`)
	found := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == ".git" || name == "docs" || name == "testdata" || name == "bin" || name == "dist" || name == ".worktrees" {
				return fs.SkipDir
			}
			return nil
		}
		re := quoted
		switch ext := filepath.Ext(path); {
		case ext == ".go":
			re = inGo
		case ext != ".sh" && ext != ".yml" && ext != ".yaml" && d.Name() != "Makefile":
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			found[strings.Join(m[1:], "")] = path
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range internalVariables {
		if found[name] == "" {
			t.Errorf("%s is no longer used", name)
		}
		delete(found, name)
	}
	for name, path := range found {
		if name != EnvConfig && !isKnownKey(envKey(name)) {
			t.Errorf("%s in %s would be reported to a developer; add it to internalVariables", name, path)
		}
	}
}

// TestCIValues: other ways to say yes turn CI mode on, and nothing but the
// documented false turns off a CI mode that the file turns on.
func TestCIValues(t *testing.T) {
	off := t.TempDir()
	on := t.TempDir()
	writeFile(t, on, DefaultFile, "ci: true\n")
	for value, want := range map[string][2]bool{ // without and with "ci: true" in the file
		"true": {true, true}, "TRUE": {true, true}, "1": {true, true}, "yes": {true, true}, "Yes": {true, true},
		"on": {true, true}, "y": {true, true}, "yes\t": {true, true},
		"": {false, true}, "no": {false, true}, "off": {false, true}, "woodpecker": {false, true},
		"false": {false, false}, "0": {false, false},
	} {
		for i, dir := range []string{off, on} {
			cfg, err := Load(Source{Dir: dir, Environ: []string{"CI=" + value}})
			if err != nil || cfg.CI != want[i] {
				t.Errorf("CI=%q, file %d: %t, %v; want %t", value, i, cfg.CI, err, want[i])
			}
		}
	}
}

func TestLanguage(t *testing.T) {
	dir := t.TempDir()
	// The rest of the file is invalid.
	file := writeFile(t, dir, "c.yaml", "lang: id\nlog_level: loud\n")
	broken := writeFile(t, dir, "broken.yaml", "lang: [\n")
	for _, tt := range []struct {
		name string
		src  Source
		want string
	}{
		{"none", Source{Dir: dir}, ""},
		{"file", Source{File: file}, "id"},
		{"variable over file", Source{File: file, Environ: []string{"ANTGUARD_LANG=en"}}, "en"},
		{"flag over variable", Source{File: file, Environ: []string{"ANTGUARD_LANG=en"}, Flags: map[string]any{KeyLang: "id"}}, "id"},
		{"broken file", Source{File: broken}, ""},
		{"flag with a broken file", Source{File: broken, Flags: map[string]any{KeyLang: "id"}}, "id"},
	} {
		if got := Language(tt.src); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestTypeErrors(t *testing.T) {
	for doc, want := range map[string]string{
		"ci: maybe\nno_color: [1]\n": "ci must be true or false\nno_color must be true or false",
		"db: 3\n":                    "db must be a section with keys of its own",
		"db: {max_age: [1]}\n":       "db.max_age must be one value, not a list or a section",
		"registries: 3\n":            "registries must be a section with keys of its own",
		"- token-s3cret\n":           "the file must hold settings as keys with values, for example lang: en",
		"s3cret\n":                   "the file must hold settings as keys with values, for example lang: en",
	} {
		file := writeFile(t, t.TempDir(), "c.yaml", doc)
		_, err := Load(Source{File: file})
		if err == nil || err.Error() != file+": "+want {
			t.Errorf("%q: %v\nwant %s", doc, err, want)
		}
	}
}
