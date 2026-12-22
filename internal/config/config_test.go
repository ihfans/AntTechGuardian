// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if cfg != Defaults() {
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
			name:    "unknown ANTGUARD variables are ignored",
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
			tt.want.File = filepath.Join(dir, DefaultFile)
			if cfg != tt.want {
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
