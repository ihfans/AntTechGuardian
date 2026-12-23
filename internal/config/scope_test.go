// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestScopeAcknowledgeUnsupported(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, DefaultFile, `
scope:
  acknowledge_unsupported:
    - path: legacy/Gemfile.lock
      reason: "  Ruby is not supported yet  "
      expires: 2027-03-15
    - path: tools/composer.lock
      reason: PHP is not supported yet
      expires: "2027-02-01"
    - path: " spaced/pom.xml "
      reason: Maven is not supported yet
      expires: 2027-01-10T12:30:00+07:00
`)
	cfg, err := Load(Source{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	want := []Acknowledgement{
		{Path: "legacy/Gemfile.lock", Reason: "Ruby is not supported yet", Expires: time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)},
		{Path: "tools/composer.lock", Reason: "PHP is not supported yet", Expires: time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)},
		{Path: "spaced/pom.xml", Reason: "Maven is not supported yet", Expires: time.Date(2027, 1, 10, 5, 30, 0, 0, time.UTC)},
	}
	got := cfg.Scope.AcknowledgeUnsupported
	if len(got) != len(want) {
		t.Fatalf("got %d acknowledgements, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].Path != want[i].Path || got[i].Reason != want[i].Reason || !got[i].Expires.Equal(want[i].Expires) {
			t.Errorf("entry %d = %+v, want %+v", i, got[i], want[i])
		}
		if got[i].Expires.Location() != time.UTC {
			t.Errorf("entry %d: expires not in UTC: %v", i, got[i].Expires)
		}
	}
}

func TestScopeAcknowledgeUnsupportedInvalid(t *testing.T) {
	entry := func(path, reason, expires string) string {
		s := "scope:\n  acknowledge_unsupported:\n    - path: " + path + "\n"
		if reason != "" {
			s += "      reason: " + reason + "\n"
		}
		if expires != "" {
			s += "      expires: " + expires + "\n"
		}
		return s
	}
	tests := []struct {
		name, file, wantErr string
	}{
		{"missing reason", entry("a/Gemfile.lock", "", "2027-03-15"), "reason is required"},
		{"blank reason", entry("a/Gemfile.lock", `"   "`, "2027-03-15"), "reason is required"},
		{"control characters in reason", entry("a/Gemfile.lock", `"ok\u001b[31m"`, "2027-03-15"), "control characters"},
		{"long reason", entry("a/Gemfile.lock", strings.Repeat("x", maxReasonLen+1), "2027-03-15"), "longer than"},
		{"missing expires", entry("a/Gemfile.lock", "later", ""), "expires is required"},
		{"bad date", entry("a/Gemfile.lock", "later", "2027-13-40"), "not a date"},
		{"number as date", entry("a/Gemfile.lock", "later", "20270315"), "not a date"},
		{"missing path", "scope:\n  acknowledge_unsupported:\n    - reason: later\n      expires: 2027-03-15\n", "path is required"},
		{"absolute path", entry("/etc/Gemfile.lock", "later", "2027-03-15"), "relative"},
		{"drive path", entry(`"C:/x/Gemfile.lock"`, "later", "2027-03-15"), "relative"},
		{"backslashes", entry(`'legacy\Gemfile.lock'`, "later", "2027-03-15"), "forward slashes"},
		{"parent directory", entry("../Gemfile.lock", "later", "2027-03-15"), "not a clean path"},
		{"unclean path", entry("./Gemfile.lock", "later", "2027-03-15"), "not a clean path"},
		{"trailing slash", entry("legacy/", "later", "2027-03-15"), "not a clean path"},
		{"dot", entry(`"."`, "later", "2027-03-15"), "not a clean path"},
		{"pattern", entry(`"legacy/*.lock"`, "later", "2027-03-15"), "patterns are not supported"},
		{
			"duplicate path",
			entry("a/Gemfile.lock", "later", "2027-03-15") + "    - path: a/Gemfile.lock\n      reason: again\n      expires: 2027-03-15\n",
			"already acknowledged in entry 0",
		},
		{"not a list", "scope:\n  acknowledge_unsupported: legacy/Gemfile.lock\n", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, DefaultFile, tt.file)
			_, err := Load(Source{Dir: dir})
			var cerr *Error
			if !errors.As(err, &cerr) {
				t.Fatalf("err = %v, want *config.Error", err)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestScopeNotFromEnvironment checks that coverage gaps can only be
// accepted in the configuration file, where they are reviewed.
func TestScopeNotFromEnvironment(t *testing.T) {
	cfg, err := Load(Source{
		Dir:     t.TempDir(),
		Environ: []string{"ANTGUARD_SCOPE=x", "ANTGUARD_SCOPE_ACKNOWLEDGE_UNSUPPORTED=Gemfile.lock"},
	})
	if err == nil && len(cfg.Scope.AcknowledgeUnsupported) != 0 {
		t.Fatalf("scope set outside the configuration file: %+v", cfg.Scope)
	}
}
