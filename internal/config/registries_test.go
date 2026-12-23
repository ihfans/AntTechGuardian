// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func loadYAML(t *testing.T, text string) (Config, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(Source{File: file})
}

func TestRegistries(t *testing.T) {
	cfg, err := loadYAML(t, `
registries:
  npm:
    - https://registry.npmjs.org/
    - https://npm.example.com/repository/npm/
  cargo: [https://index.crates.io/]
`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.Registries.ByEcosystem()
	if err != nil {
		t.Fatal(err)
	}
	if n := got[domain.EcosystemNPM]; len(n) != 2 || n[1].String() != "https://npm.example.com/repository/npm" {
		t.Errorf("npm = %v", n)
	}
	if len(got[domain.EcosystemCratesIO]) != 1 {
		t.Errorf("cargo = %v", got)
	}
	if _, ok := got[domain.EcosystemPyPI]; ok {
		t.Error("pypi must keep its default")
	}
}

func TestRegistriesInvalid(t *testing.T) {
	for text, want := range map[string]string{
		"registries: {npm: []}":                                  "registries.npm is empty",
		"registries: {npm: ~}":                                   "registries.npm is empty",
		"registries: {ruby: [https://rubygems.org/]}":            "unknown ecosystem \"ruby\"",
		"registries: {npm: ['http://npm.example.com/']}":         "registries.npm[0] must use https",
		"registries: {npm: ['https://u:s3cret@example.com/']}":   "registries.npm[0] must not contain credentials",
		"registries: {pypi: ['https://example.com/a?t=s3cret']}": "must not have a query",
		"registries: {pypi: [npm.example.com]}":                  "is not an absolute URL",
		"registries: [https://example.com/]":                     "registries",
	} {
		_, err := loadYAML(t, text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", text, err, want)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: error shows credentials", text)
		}
	}
}
