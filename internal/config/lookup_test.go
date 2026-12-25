// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"slices"
	"testing"
)

// TestRegistryLookupNotFromFile: the file is part of the scanned project and
// must not turn on network access, however the key is written.
func TestRegistryLookupNotFromFile(t *testing.T) {
	for _, key := range []string{"registry_lookup", "Registry_Lookup", "REGISTRY_LOOKUP"} {
		file := writeFile(t, t.TempDir(), "c.yaml", key+": true\n")
		cfg, err := Load(Source{File: file})
		if err != nil {
			t.Fatal(err)
		}
		want := []Warning{{Code: WarnNotFromFile, File: file, Name: key, Suggestion: "ANTGUARD_REGISTRY_LOOKUP"}}
		if cfg.RegistryLookup || !slices.Equal(cfg.Warnings, want) {
			t.Errorf("%s: on %v, warnings %+v", key, cfg.RegistryLookup, cfg.Warnings)
		}
		// Nor can it turn off or change what the user said.
		cfg, err = Load(Source{File: file, Environ: []string{"ANTGUARD_REGISTRY_LOOKUP=false"}})
		if err != nil || cfg.RegistryLookup {
			t.Errorf("%s: on %v, %v", key, cfg.RegistryLookup, err)
		}
	}
}

func TestRegistryLookup(t *testing.T) {
	flag := func(on bool) map[string]any { return map[string]any{KeyRegistryLookup: on} }
	for _, tt := range []struct {
		environ []string
		flags   map[string]any
		want    bool
		fails   bool
	}{
		{want: false},
		{environ: []string{"ANTGUARD_REGISTRY_LOOKUP="}, want: false},
		{environ: []string{"ANTGUARD_REGISTRY_LOOKUP=1"}, want: true},
		{environ: []string{"ANTGUARD_REGISTRY_LOOKUP=true"}, flags: flag(false), want: false},
		{environ: []string{"ANTGUARD_REGISTRY_LOOKUP=false"}, flags: flag(true), want: true},
		{environ: []string{"ANTGUARD_REGISTRY_LOOKUP=npm"}, fails: true},
	} {
		cfg, err := Load(Source{Environ: tt.environ, Flags: tt.flags})
		if (err != nil) != tt.fails || cfg.RegistryLookup != tt.want || len(cfg.Warnings) > 0 {
			t.Errorf("%v %v: on %v, %v, %+v", tt.environ, tt.flags, cfg.RegistryLookup, err, cfg.Warnings)
		}
	}
}
