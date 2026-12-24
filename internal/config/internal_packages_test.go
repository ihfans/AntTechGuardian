// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestInternalPackages(t *testing.T) {
	cfg, err := loadYAML(t, `
internal_packages:
  npm: ["@acme", "acme-*"]
  pypi: [Acme_Utils]
  cargo:
    - acme_core
`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cfg.InternalPackages.Patterns()
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(got); s != "[acme-core @acme/* acme-* acme-utils]" {
		t.Errorf("patterns = %s", s)
	}
	if cfg, err := loadYAML(t, "lang: en\n"); err != nil || cfg.InternalPackages != nil {
		t.Errorf("without the section: %v, %v", cfg.InternalPackages, err)
	}
}

func TestInternalPackagesInvalid(t *testing.T) {
	for text, want := range map[string]string{
		"internal_packages:":                                            "internal_packages is empty",
		"internal_packages: {}":                                         "internal_packages is empty",
		"internal_packages: {npm: []}":                                  "internal_packages.npm is empty",
		"internal_packages: {npm: ~}":                                   "internal_packages.npm is empty",
		"internal_packages: ['@acme']":                                  "internal_packages",
		"internal_packages: {npm: ['*']}":                               "internal_packages.npm[0]: \"*\" matches every package",
		"internal_packages: {npm: ['@acme', 'acme*']}":                  "internal_packages.npm[1]: \"acme*\" is too broad",
		"internal_packages: {npm: [@acme]}":                             "yaml",
		"internal_packages: {npm: ['@acme', '@acme/*']}":                "is the same as internal_packages.npm[0]",
		"internal_packages: {pypi: [a-utils, A.Utils]}":                 "is the same as internal_packages.pypi[0]",
		"internal_packages: {go: [example.com/acme]}":                   "GOPRIVATE",
		"internal_packages: {ruby: [acme]}":                             "unknown ecosystem \"ruby\"",
		"internal_packages: {npm: [{name: acme}]}":                      "internal_packages",
		"internal_package: {npm: ['@acme']}":                            "did you mean internal_packages",
		"internal-packages: {npm: ['@acme']}":                           "did you mean internal_packages",
		"internal_packages: {npm: [" + strings.Repeat("a,", 501) + "]}": "more than the limit of 500",
	} {
		if _, err := loadYAML(t, text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.60s: error %v, want %q", text, err, want)
		}
	}
}
