// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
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

// TestMisnamedConfigurationFile: .antguard.yml has no effect and is named
// once, in the directory where antguard runs and in a scanned one.
func TestMisnamedConfigurationFile(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	files := map[string]string{"shop/" + config.MisnamedFile: "log_level: hunter2\n"}
	for name, content := range npmLock("7.6.0") {
		files["shop/"+name] = content
	}
	dir := temprepo.New(t, files, temprepo.Options{})
	shop := filepath.Join(dir, "shop")
	check := func(name, workdir string, args []string, want configWarning, texts ...string) {
		t.Helper()
		r := execIn(t, t.Context(), workdir, nil, append(args, "--db-path", db, "--output", "json")...)
		rep := decodeScan(t, r)
		if r.code != domain.ExitOK || !slices.Equal(rep.ConfigWarnings, []configWarning{want}) {
			t.Errorf("%s: exit %d, warnings %+v", name, r.code, rep.ConfigWarnings)
		}
		for _, s := range texts {
			if strings.Count(r.stderr, s) != 1 {
				t.Errorf("%s: stderr lacks %q:\n%s", name, s, r.stderr)
			}
		}
		if strings.Contains(r.stdout+r.stderr, "hunter2") {
			t.Errorf("%s shows the value", name)
		}
	}
	wrongName := configWarning{Code: "wrong_file_name", File: config.MisnamedFile, Suggestion: config.DefaultFile}
	check("alone", shop, []string{"scan"}, wrongName, ".antguard.yml is ignored: antguard reads only .antguard.yaml. To use the file")
	check("alone, id", shop, []string{"scan", "--lang", "id"}, wrongName, ".antguard.yml diabaikan: antguard hanya membaca .antguard.yaml. Untuk")
	check("scanned", dir, []string{"scan", "shop"}, configWarning{Code: "unused_file", File: "shop/.antguard.yml"}, "exists but is not used")

	writeConfig(t, shop, "lang: en\n")
	check("both", shop, []string{"scan"}, wrongName, "which exists too")
	check("both, id", shop, []string{"scan", "--lang", "id"}, wrongName, "yang juga ada")

	// Naming the file uses it, whatever its name.
	if err := os.Remove(filepath.Join(shop, config.DefaultFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(shop, config.MisnamedFile), []byte("lang: id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := execIn(t, t.Context(), shop, nil, "scan", "--config", filepath.Join(shop, config.MisnamedFile), "--db-path", db)
	if r.code != domain.ExitOK || strings.Contains(r.stderr, "antguard.yml") {
		t.Errorf("--config: exit %d\n%s", r.code, r.stderr)
	}
}

// TestInvalidVariableIsNamed: the message names the variable in both
// languages, not the file next to it, and hides the value.
func TestInvalidVariableIsNamed(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "log_level: warn\n")
	for _, tt := range []struct{ env, lang, want string }{
		{"ANTGUARD_DB_MAX_AGE", "en", "ANTGUARD_DB_MAX_AGE: invalid db.max_age: (value not shown) is not a duration"},
		{"ANTGUARD_DB_MAX_AGE", "id", "ANTGUARD_DB_MAX_AGE: db.max_age tidak valid: (nilai tidak ditampilkan)"},
		{"ANTGUARD_LOG_LEVEL", "en", "ANTGUARD_LOG_LEVEL: invalid log_level (value not shown)"},
		{"ANTGUARD_LANG", "", "unsupported language in ANTGUARD_LANG"},
	} {
		args := []string{"version"}
		if tt.lang != "" {
			args = append(args, "--lang", tt.lang)
		}
		r := execIn(t, t.Context(), dir, []string{tt.env + "=hunter2"}, args...)
		if r.code != domain.ExitUsage || !strings.Contains(r.stderr, tt.want) ||
			strings.Contains(r.stderr, "hunter2") || strings.Contains(r.stderr, config.DefaultFile) {
			t.Errorf("%s %s: exit %d, stderr lacks %q:\n%s", tt.env, tt.lang, r.code, tt.want, r.stderr)
		}
	}
}
