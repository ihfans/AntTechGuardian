// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestIgnoredSettingsAreReported: a misspelled key or variable is named on
// stderr and in every JSON report, without its value and without changing the
// exit code.
func TestIgnoredSettingsAreReported(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	dir := temprepo.New(t, withFile(npmLock("7.6.0"), config.DefaultFile, "scope:\n  exlude: hunter2\n"), temprepo.Options{})
	environ := []string{"ANTGUARD_DB_MAXAGE=hunter2"}
	want := []configWarning{
		{Code: "unknown_key", File: ".antguard.yaml", Name: "scope.exlude", Suggestion: "scope.exclude"},
		{Code: "unknown_variable", Name: "ANTGUARD_DB_MAXAGE", Suggestion: "ANTGUARD_DB_MAX_AGE"},
	}
	for _, args := range [][]string{
		{"scan", "--db-path", db}, {"why", "semver"}, {"explain", "AG-LOCK-001"}, {"db", "status", "--db-path", db},
		{"explain", "CVE-2022-25883", "--db-path", db},
	} {
		plain := temprepo.New(t, npmLock("7.6.0"), temprepo.Options{})
		if a, b := execIn(t, t.Context(), plain, nil, args...), execIn(t, t.Context(), dir, environ, args...); a.code != b.code {
			t.Errorf("%v: exit %d with ignored settings, %d without", args, b.code, a.code)
		}
		r := execIn(t, t.Context(), dir, environ, append(args, "--output", "json")...)
		var rep struct {
			ConfigWarnings []configWarning `json:"config_warnings"`
		}
		if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, r.stderr)
		}
		if !slices.Equal(rep.ConfigWarnings, want) {
			t.Errorf("%v: warnings = %+v", args, rep.ConfigWarnings)
		}
		for _, s := range []string{
			`.antguard.yaml: unknown key scope.exlude is ignored; did you mean scope.exclude?`,
			`Warning: unknown environment variable ANTGUARD_DB_MAXAGE is ignored; did you mean ANTGUARD_DB_MAX_AGE?`,
		} {
			if strings.Count(r.stderr, s) != 1 {
				t.Errorf("%v: stderr lacks %q:\n%s", args, s, r.stderr)
			}
		}
		if strings.Contains(r.stdout+r.stderr, "hunter2") {
			t.Errorf("%v shows the value", args)
		}
	}
	r := execIn(t, t.Context(), dir, environ, "version", "--lang", "id")
	if r.code != domain.ExitOK || !strings.Contains(r.stderr, "Peringatan: ") || !strings.Contains(r.stderr, "key scope.exlude tidak dikenal dan diabaikan; mungkin maksud Anda scope.exclude?") {
		t.Errorf("id: exit %d\n%s", r.code, r.stderr)
	}
}

func TestIgnoredSettingTexts(t *testing.T) {
	var many strings.Builder
	for i := range 30 {
		fmt.Fprintf(&many, "zz%02d: 1\n", i)
	}
	for _, tt := range []struct{ name, yaml, env, want string }{
		{"dotted key", "db.max_age: 7d\n", "", "key db.max_age is ignored, because a key with a dot is not read as a section; write db: "},
		{"file only", "", "ANTGUARD_POLICY_FAIL_SEVERITY", "ANTGUARD_POLICY_FAIL_SEVERITY is ignored: policy.fail_severity can only be set in the configuration file"},
		{"no suggestion", "", "ANTGUARD_SOMETHING", "unknown environment variable ANTGUARD_SOMETHING is ignored\n"},
		{"control characters", "\"a\\e[31m\": 1\n", "", `unknown key "a\x1b[31m" is ignored`},
		{"long key", strings.Repeat("k", 300) + ": 1\n", "", strings.Repeat("k", maxWarningName) + "... is ignored"},
		{"many", many.String(), "", "zz19 is ignored\nWarning: 10 more ignored settings"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, tt.yaml)
			r := execIn(t, t.Context(), dir, []string{tt.env + "=x"}, "version")
			if r.code != domain.ExitOK || !strings.Contains(r.stderr, tt.want) {
				t.Errorf("exit %d, stderr lacks %q:\n%s", r.code, tt.want, r.stderr)
			}
		})
	}
}

func writeConfig(t *testing.T, dir, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, config.DefaultFile), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestUnusedConfigurationFile: a configuration in the scanned directory is
// named but has no effect.
func TestUnusedConfigurationFile(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	files := map[string]string{"shop/" + config.DefaultFile: "log_level: invalid\nscope: hunter2\n"}
	for name, content := range npmLock("7.6.0") {
		files["shop/"+name] = content
	}
	dir := temprepo.New(t, files, temprepo.Options{})
	shop := filepath.Join(dir, "shop")
	const code = "unused_file"

	r := execIn(t, t.Context(), dir, nil, "scan", "shop", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if want := (configWarning{Code: code, File: "shop/.antguard.yaml"}); r.code != domain.ExitOK || !slices.Equal(rep.ConfigWarnings, []configWarning{want}) {
		t.Errorf("exit %d, warnings %+v", r.code, rep.ConfigWarnings)
	}
	name := filepath.Join("shop", config.DefaultFile)
	if !strings.Contains(r.stderr, name+" exists but is not used: settings are read from the directory where antguard runs") || strings.Contains(r.stderr, "hunter2") {
		t.Errorf("stderr = %s", r.stderr)
	}
	r = execIn(t, t.Context(), dir, nil, "why", "semver", "shop", "--lang", "id")
	if !strings.Contains(r.stderr, name+" ada tetapi tidak dipakai") {
		t.Errorf("why: %s", r.stderr)
	}

	// The file in use is not reported, however it is named.
	writeConfig(t, shop, "lang: en\n")
	link := filepath.Join(t.TempDir(), "link")
	targets := [][]string{{"scan"}, {"scan", "."}, {"scan", shop}, {"scan", filepath.Join("..", "shop")}, {"scan", "--config", filepath.Join(shop, config.DefaultFile)}}
	if os.Symlink(shop, link) == nil {
		targets = append(targets, []string{"scan", link})
	}
	for _, args := range targets {
		r := execIn(t, t.Context(), shop, nil, append(args, "--db-path", db)...)
		if r.code != domain.ExitOK || strings.Contains(r.stderr, "not used") {
			t.Errorf("%v: exit %d, %s", args, r.code, r.stderr)
		}
	}

	// Another file was chosen.
	other := filepath.Join(t.TempDir(), "strict.yaml")
	if err := os.WriteFile(other, []byte("lang: en\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, r := range []result{
		execIn(t, t.Context(), shop, nil, "scan", "--config", other, "--db-path", db),
		execIn(t, t.Context(), shop, []string{"ANTGUARD_CONFIG=" + other}, "scan", "--db-path", db),
	} {
		if r.code != domain.ExitOK || !strings.Contains(r.stderr, "names another file") {
			t.Errorf("other file: exit %d, %s", r.code, r.stderr)
		}
	}
}

// TestCIYes: CI=yes makes a stale database fail the scan like CI=true.
func TestCIYes(t *testing.T) {
	db := newTestDB(t, time.Now().Add(-48*time.Hour), testEcosystems)
	dir := temprepo.New(t, npmLock("7.6.0"), temprepo.Options{})
	for value, want := range map[string]domain.ExitCode{"": domain.ExitOK, "true": domain.ExitIncomplete, "yes": domain.ExitIncomplete} {
		if r := execIn(t, t.Context(), dir, []string{"CI=" + value}, "scan", "--db-path", db); r.code != want {
			t.Errorf("CI=%s: exit %d, want %d", value, r.code, want)
		}
	}
}

// TestMaxAgeWording: only a limit above the built-in one is a relaxation.
func TestMaxAgeWording(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	dir := temprepo.New(t, npmLock("7.6.0"), temprepo.Options{})
	for age, want := range map[string]string{
		"12h": "(limit set with db.max_age 12h)", "24h": "(limit set with db.max_age 24h)", "25h": "(limit relaxed with db.max_age 25h)",
	} {
		if r := execIn(t, t.Context(), dir, []string{"ANTGUARD_DB_MAX_AGE=" + age}, "scan", "--db-path", db); !strings.Contains(r.stdout, want) {
			t.Errorf("%s: report lacks %q:\n%s", age, want, r.stdout)
		}
	}
}

// TestErrorsAreLocalized runs into configuration and argument errors with
// --lang id.
func TestErrorsAreLocalized(t *testing.T) {
	const invalid = "konfigurasi tidak valid: "
	for _, tt := range []struct {
		name, yaml string
		environ    []string
		args       []string
		want       string
	}{
		{"unknown flag", "", nil, []string{"version", "--bogus"}, "flag tidak valid: --bogus tidak dikenal"},
		{"unknown shorthand", "", nil, []string{"version", "-z"}, "flag singkat 'z' di -z tidak dikenal"},
		{"flag without a value", "", nil, []string{"version", "--output"}, "--output butuh nilai"},
		{"shorthand without a value", "", nil, []string{"version", "-o"}, "'o' di -o butuh nilai"},
		{"switch", "", nil, []string{"version", "--ci=maybe"}, `"maybe" untuk --ci (harus true atau false)`},
		{"package version", "", nil, []string{"why", "a@"}, `tidak ada versi setelah "@"`},
		{"package name", "", nil, []string{"why", "@"}, "tidak ada nama paket"},
		{"package type", "", nil, []string{"why", "pkg:foo/x"}, `tipe Package URL "foo" tidak didukung`},
		{"package URL", "", nil, []string{"why", "pkg:npm"}, "bukan Package URL seperti"},
		{"package length", "", nil, []string{"why", strings.Repeat("a", maxPackageQuery+1)}, "lebih panjang dari 4096 byte"},
		{"missing file", "", nil, []string{"version", "--config", "none.yaml"}, invalid + "none.yaml: file tidak ada"},
		{"directory", "", nil, []string{"version", "--config", "."}, "bukan file biasa"},
		{"YAML", "lang: [\n", nil, []string{"version"}, "YAML tidak valid"},
		{"no mapping", "- a\n", nil, []string{"version"}, "file harus berisi pengaturan"},
		{"type", "ci: maybe\n", nil, []string{"version"}, "ci harus true atau false"},
		{"variable", "", []string{"ANTGUARD_CI=yes"}, []string{"version"}, invalid + "ANTGUARD_CI: ci harus true atau false"},
		{"log level", "log_level: loud\n", nil, []string{"version"}, `log_level "loud" tidak valid`},
		{"database mode", "db: {mode: x}\n", nil, []string{"version"}, `db.mode "x" tidak valid`},
		{"air-gapped", "", nil, []string{"version", "--airgapped"}, "mewajibkan db.max_age"},
		{"database age", "db: {max_age: 0s}\n", nil, []string{"version"}, `db.max_age tidak valid: "0s" harus lebih besar dari nol`},
		{"cooldown", "minimum_release_age: 3\n", nil, []string{"version"}, "3 tidak punya satuan"},
		{"scope", "scope: {exclude: [{path: /a, expires: soon}]}\n", nil, []string{"version"},
			"scope.exclude[0]: path \"/a\" harus relatif terhadap direktori yang di-scan\nscope.exclude[0]: reason wajib diisi\nscope.exclude[0]: expires \"soon\" bukan tanggal"},
		{"registries", "registries: {npm: [\"http://a.example\"], x: [a]}\n", nil, []string{"version"},
			"registries.npm[0] harus memakai https\nregistries: ekosistem \"x\" tidak dikenal"},
		{"mirrors", "public_mirror: {}\n", nil, []string{"version"}, `key "public_mirror" tidak dikenal`},
		{"internal packages", "internal_packages: {npm: [\"*\"]}\n", nil, []string{"version"}, `internal_packages.npm[0]: "*" cocok dengan semua paket`},
		{"policy", "policy: {fail_severty: x}\n", nil, []string{"scan"}, `policy tidak valid: key "policy.fail_severty" tidak dikenal`},
		{"exception term", "policy: {exceptions: [{rule: release-cooldown, package: \"pkg:npm/a@1.0.0\", reason: x, expires: 2999-01-01}]}\n",
			nil, []string{"scan"}, "lebih dari 90 hari dari sekarang"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.yaml != "" {
				writeConfig(t, dir, tt.yaml)
			}
			r := execIn(t, t.Context(), dir, tt.environ, append([]string{"--lang", "id"}, tt.args...)...)
			want := domain.ExitUsage
			if tt.args[0] == "scan" {
				want = domain.ExitIncomplete
			}
			if r.code != want || !strings.Contains(r.stderr, tt.want) {
				t.Errorf("exit %d, stderr lacks %q:\n%s", r.code, tt.want, r.stderr)
			}
		})
	}
}
