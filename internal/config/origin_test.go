// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestErrorNamesOrigin: an invalid value is blamed on the variable, the file
// or neither, whichever it comes from.
func TestErrorNamesOrigin(t *testing.T) {
	const secret = "hunter2"
	valid := "ci: false\nlog_level: warn\nminimum_release_age: 3d\ndb: {mode: online, max_age: 7d}\n"
	for _, tt := range []struct {
		name, yaml string
		environ    []string
		flags      map[string]any
		want       []string
		inFile     bool
	}{
		{"log level", valid, []string{"ANTGUARD_LOG_LEVEL=" + secret}, nil, []string{"ANTGUARD_LOG_LEVEL: invalid log_level"}, false},
		{"mode", valid, []string{"ANTGUARD_DB_MODE=" + secret}, nil, []string{"ANTGUARD_DB_MODE: invalid db.mode"}, false},
		{"age", valid, []string{"ANTGUARD_DB_MAX_AGE=" + secret}, nil, []string{"ANTGUARD_DB_MAX_AGE: invalid db.max_age"}, false},
		{"cooldown", valid, []string{"ANTGUARD_MINIMUM_RELEASE_AGE=" + secret}, nil, []string{"ANTGUARD_MINIMUM_RELEASE_AGE: invalid minimum_release_age"}, false},
		{"switch", valid, []string{"ANTGUARD_CI=" + secret}, nil, []string{"ANTGUARD_CI: ci must be true or false"}, false},
		{"color", valid, []string{"ANTGUARD_NO_COLOR=" + secret}, nil, []string{"ANTGUARD_NO_COLOR: no_color must be"}, false},
		{"lookup", valid, []string{"ANTGUARD_REGISTRY_LOOKUP=" + secret}, nil, []string{"ANTGUARD_REGISTRY_LOOKUP"}, false},
		{"no file", "", []string{"ANTGUARD_DB_MODE=" + secret}, nil, []string{"ANTGUARD_DB_MODE: "}, false},
		{"air-gapped by variable", "lang: en\n", []string{"ANTGUARD_DB_MODE=airgapped"}, nil, []string{"ANTGUARD_DB_MODE: db.mode airgapped requires"}, false},
		{"air-gapped by flag", "lang: en\n", []string{"ANTGUARD_DB_MODE=online"}, map[string]any{KeyDBMode: DBModeAirgapped}, []string{"db.mode airgapped requires"}, false},
		{"flag over variable", valid, []string{"ANTGUARD_LOG_LEVEL=" + secret}, map[string]any{KeyLogLevel: "loud"}, []string{`invalid log_level "loud"`}, false},
		{"file", "log_level: loud\n", []string{"ANTGUARD_CI=true"}, nil, []string{`invalid log_level "loud"`}, true},
		{"file and variable", "no_color: maybe\n", []string{"ANTGUARD_CI=" + secret}, nil, []string{"no_color must be", "ANTGUARD_CI: ci must be"}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.yaml != "" {
				writeFile(t, dir, DefaultFile, tt.yaml)
			}
			_, err := Load(Source{Dir: dir, Environ: tt.environ, Flags: tt.flags})
			if err == nil {
				t.Fatal("expected an error")
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error lacks %q: %v", want, err)
				}
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error shows the value: %v", err)
			}
			if got := strings.Contains(err.Error(), DefaultFile); got != tt.inFile {
				t.Errorf("names the file: %v, want %v: %v", got, tt.inFile, err)
			}
		})
	}
}

func TestMisnamedFile(t *testing.T) {
	dir := t.TempDir()
	count := func(src Source) int {
		t.Helper()
		cfg, err := Load(src)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, w := range cfg.Warnings {
			if w.Code == WarnFileName && w.File == filepath.Join(dir, MisnamedFile) && w.Suggestion == DefaultFile {
				n++
			}
		}
		return n
	}
	if n := count(Source{Dir: dir}); n != 0 {
		t.Errorf("no file: %d warnings", n)
	}
	// The content is not read, so an invalid one does no harm.
	writeFile(t, dir, MisnamedFile, "log_level: [\n")
	if n := count(Source{Dir: dir}); n != 1 {
		t.Errorf("alone: %d warnings", n)
	}
	writeFile(t, dir, DefaultFile, "lang: en\n")
	if n := count(Source{Dir: dir}); n != 1 {
		t.Errorf("both: %d warnings", n)
	}
	other := filepath.Join(dir, DefaultFile)
	if n := count(Source{Dir: dir, File: other}) + count(Source{Dir: dir, Environ: []string{EnvConfig + "=" + other}}); n != 0 {
		t.Errorf("file chosen: %d warnings", n)
	}
	if err := os.Remove(filepath.Join(dir, MisnamedFile)); err != nil {
		t.Fatal(err)
	}
	if os.Symlink(DefaultFile, filepath.Join(dir, MisnamedFile)) == nil {
		if n := count(Source{Dir: dir}); n != 0 {
			t.Errorf("link to the file in use: %d warnings", n)
		}
	}
	if err := os.RemoveAll(filepath.Join(dir, MisnamedFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, MisnamedFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if n := count(Source{Dir: dir}); n != 0 {
		t.Errorf("directory: %d warnings", n)
	}
}
