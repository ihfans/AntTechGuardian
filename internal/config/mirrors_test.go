// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestPublicMirrors(t *testing.T) {
	cfg, err := loadYAML(t, `public_mirrors:
  npm: ["https://repo.example.com/npm-public", "https://files.example.com:8443/npm/"]
  cargo: ["https://cargo.example.com/"]
`)
	if err != nil {
		t.Fatal(err)
	}
	m, err := cfg.PublicMirrors.ByEcosystem()
	if err != nil {
		t.Fatal(err)
	}
	if len(m[domain.EcosystemNPM]) != 2 || len(m[domain.EcosystemCratesIO]) != 1 || len(m[domain.EcosystemPyPI]) != 0 {
		t.Errorf("mirrors = %+v", m)
	}
	// A mirror is not an allowed registry.
	if len(cfg.Registries) != 0 {
		t.Errorf("registries = %+v", cfg.Registries)
	}
}

func TestPublicMirrorsInvalid(t *testing.T) {
	for text, want := range map[string]string{
		"public_mirrors:":                                                               "public_mirrors is empty",
		"public_mirrors: {}":                                                            "public_mirrors is empty",
		"public_mirrors: {npm: []}":                                                     "public_mirrors.npm is empty",
		"public_mirrors: {npm: ~}":                                                      "public_mirrors.npm is empty",
		"public_mirrors: {ruby: [https://rubygems.org/]}":                               `unknown ecosystem "ruby"`,
		"public_mirrors: {npm: ['http://npm.example.com/']}":                            "public_mirrors.npm[0] must use https",
		"public_mirrors: {npm: ['https://u:s3cret@example.com/']}":                      "public_mirrors.npm[0] must not contain credentials",
		"public_mirrors: {npm: ['https://example.com/a?t=s3cret']}":                     "must not have a query",
		"public_mirrors: {npm: [npm.example.com]}":                                      "is not an absolute URL",
		"public_mirrors: {npm: ['https://a.example.com/', 'https://a.example.com/x/']}": "public_mirrors.npm[1] overlaps",
		"public_mirrors: {pypi: ['https://test.pypi.org/simple/']}":                     "holds other packages",
		"public_mirrors: {cargo: ['https://github.com/']}":                              "covers more than the public registry",
		"public_mirrors: [https://example.com/]":                                        "public_mirrors",
		"public_mirror: {npm: ['https://npm.example.com/']}":                            `unknown key "public_mirror"`,
		"mirrors: {npm: ['https://npm.example.com/']}":                                  `unknown key "mirrors"`,
	} {
		_, err := loadYAML(t, text)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want %q", text, err, want)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: error shows credentials", text)
		}
	}
}
