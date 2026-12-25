// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaults(t *testing.T) {
	cfg, err := Load(Source{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, Defaults()) {
		t.Fatalf("cfg = %+v, want defaults %+v", cfg, Defaults())
	}
}

func TestPrecedence(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, DefaultFile, "lang: id\nlog_level: info\nci: false\nno_color: false\nscope:\n  future: ignored\n")

	tests := []struct {
		name    string
		environ []string
		flags   map[string]any
		want    Config
	}{
		{
			name: "file over defaults",
			want: Config{Lang: "id", LogLevel: LogInfo},
		},
		{
			name:    "conventional env over file",
			environ: []string{"CI=true", "NO_COLOR=1"},
			want:    Config{Lang: "id", LogLevel: LogInfo, CI: true, NoColor: true},
		},
		{
			name:    "ANTGUARD env over conventional env and file",
			environ: []string{"CI=true", "ANTGUARD_CI=false", "ANTGUARD_LANG=en", "ANTGUARD_LOG_LEVEL=debug"},
			want:    Config{Lang: "en", LogLevel: LogDebug, CI: false},
		},
		{
			name:    "flags over everything",
			environ: []string{"ANTGUARD_LANG=en", "ANTGUARD_LOG_LEVEL=debug", "ANTGUARD_NO_COLOR=false"},
			flags:   map[string]any{KeyLang: "id", KeyLogLevel: LogError, KeyNoColor: true, KeyCI: true},
			want:    Config{Lang: "id", LogLevel: LogError, NoColor: true, CI: true},
		},
		{
			name:    "unknown ANTGUARD variables change nothing",
			environ: []string{"ANTGUARD_SOMETHING=1", "ANTGUARD_=x"},
			want:    Config{Lang: "id", LogLevel: LogInfo},
		},
		{
			name:    "CI with non-boolean value is ignored",
			environ: []string{"CI=woodpecker"},
			want:    Config{Lang: "id", LogLevel: LogInfo},
		},
		{
			name:    "empty NO_COLOR does not disable color",
			environ: []string{"NO_COLOR="},
			want:    Config{Lang: "id", LogLevel: LogInfo},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := Load(Source{Dir: dir, Environ: tt.environ, Flags: tt.flags})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Warnings = nil // See TestIgnoredKeys and TestIgnoredVariables.
			tt.want.File = filepath.Join(dir, DefaultFile)
			tt.want.DB = Defaults().DB
			tt.want.MinimumReleaseAge = Defaults().MinimumReleaseAge
			tt.want.Policy = Defaults().Policy
			if !reflect.DeepEqual(cfg, tt.want) {
				t.Errorf("cfg = %+v\nwant  %+v", cfg, tt.want)
			}
		})
	}
}

func TestExplicitFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, DefaultFile, "lang: id\n")
	other := writeFile(t, t.TempDir(), "custom.yaml", "lang: en\n")

	cfg, err := Load(Source{Dir: dir, File: other})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Lang != "en" || cfg.File != other {
		t.Errorf("explicit file not used: %+v", cfg)
	}

	cfg, err = Load(Source{Dir: dir, Environ: []string{EnvConfig + "=" + other}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Lang != "en" || cfg.File != other {
		t.Errorf("ANTGUARD_CONFIG not used: %+v", cfg)
	}

	// The flag wins over the environment variable.
	cfg, err = Load(Source{Dir: dir, File: filepath.Join(dir, DefaultFile), Environ: []string{EnvConfig + "=" + other}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Lang != "id" {
		t.Errorf("--config should win over ANTGUARD_CONFIG: %+v", cfg)
	}
}

func TestErrors(t *testing.T) {
	dir := t.TempDir()
	bad := writeFile(t, dir, "bad.yaml", "lang: [unterminated\n")
	wrongType := writeFile(t, dir, "type.yaml", "ci: maybe\n")
	big := writeFile(t, dir, "big.yaml", "# "+strings.Repeat("x", maxFileSize)+"\n")

	tests := []struct {
		name string
		src  Source
		want string
	}{
		{"missing explicit file", Source{File: filepath.Join(dir, "nope.yaml")}, "nope.yaml"},
		{"missing file from env", Source{Environ: []string{EnvConfig + "=" + filepath.Join(dir, "nope.yaml")}}, "nope.yaml"},
		{"invalid yaml", Source{File: bad}, "bad.yaml"},
		{"wrong type", Source{File: wrongType}, "type.yaml"},
		{"too large", Source{File: big}, "larger than"},
		{"directory", Source{File: dir}, "not a regular file"},
		{"invalid log level", Source{Environ: []string{"ANTGUARD_LOG_LEVEL=loud"}}, "invalid log_level"},
		{"invalid env bool", Source{Environ: []string{"ANTGUARD_CI=perhaps"}}, "ci"},
		{"invalid db mode", Source{Environ: []string{"ANTGUARD_DB_MODE=offline"}}, "invalid db.mode"},
		{"invalid max age", Source{Environ: []string{"ANTGUARD_DB_MAX_AGE=soon"}}, "invalid db.max_age"},
		{"negative max age", Source{Flags: map[string]any{KeyDBMaxAge: "-1h"}}, "invalid db.max_age"},
		{"zero max age", Source{Flags: map[string]any{KeyDBMaxAge: "0s"}}, "greater than zero"},
		{"huge max age", Source{Flags: map[string]any{KeyDBMaxAge: "400d"}}, "366 days"},
		{"airgapped without max age", Source{Flags: map[string]any{KeyDBMode: DBModeAirgapped}}, "requires an explicit db.max_age"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(tt.src)
			if err == nil {
				t.Fatal("expected an error")
			}
			var cerr *Error
			if !errors.As(err, &cerr) {
				t.Fatalf("error %T is not *config.Error", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not mention %q", err, tt.want)
			}
		})
	}
}

func TestDBSettings(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, DefaultFile, "db:\n  mode: airgapped\n  max_age: 7d\n")
	cfg, err := Load(Source{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DB.Airgapped() || cfg.DB.MaxAge != 7*24*time.Hour || cfg.DB.MaxAgeText != "7d" {
		t.Errorf("file: %+v", cfg.DB)
	}

	// Environment over file, flags over environment.
	cfg, err = Load(Source{Dir: dir, Environ: []string{"ANTGUARD_DB_MODE=online", "ANTGUARD_DB_MAX_AGE=36h"}})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DB.Airgapped() || cfg.DB.MaxAge != 36*time.Hour {
		t.Errorf("env: %+v", cfg.DB)
	}
	cfg, err = Load(Source{Dir: dir, Environ: []string{"ANTGUARD_DB_MODE=online"}, Flags: map[string]any{KeyDBMode: DBModeAirgapped}})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DB.Airgapped() || cfg.DB.MaxAge != 7*24*time.Hour {
		t.Errorf("flags: %+v", cfg.DB)
	}
}

func TestParseAge(t *testing.T) {
	good := map[string]time.Duration{
		"7d":      7 * 24 * time.Hour,
		"36h":     36 * time.Hour,
		"1d12h":   36 * time.Hour,
		"90m":     90 * time.Minute,
		"366d":    366 * 24 * time.Hour,
		"0d1h":    time.Hour,
		"2d30m0s": 48*time.Hour + 30*time.Minute,
	}
	for in, want := range good {
		if got, err := ParseAge(in); err != nil || got != want {
			t.Errorf("ParseAge(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "d", "0d", "0s", "-1d", "1.5d", "7days", "1d-1h", "99999d", "367d", "x"} {
		if got, err := ParseAge(in); err == nil {
			t.Errorf("ParseAge(%q) = %v, want an error", in, got)
		}
	}
}
