// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "testing"

func TestPackageNameKey(t *testing.T) {
	tests := []struct {
		eco        Ecosystem
		name, want string
	}{
		{EcosystemPyPI, "Django", "django"},
		{EcosystemPyPI, "zope.interface", "zope-interface"},
		{EcosystemPyPI, "Zope__Interface", "zope-interface"},
		{EcosystemPyPI, "a-_.-b", "a-b"},
		{EcosystemPyPI, "_leading.", "-leading-"},
		{EcosystemPyPI, "Ünïcode", "Ünïcode"},
		{EcosystemPyPI, "", ""},
		{EcosystemNPM, "JSONStream", "JSONStream"},
		{EcosystemGo, "github.com/BurntSushi/toml", "github.com/BurntSushi/toml"},
		{EcosystemCratesIO, "serde_json", "serde_json"},
		{EcosystemGitHubActions, "Azure/setup-kubectl", "azure/setup-kubectl"},
		{EcosystemGitHubActions, "super-linter/Super-Linter/Slim", "super-linter/super-linter"},
		{EcosystemGitHubActions, "https://github.com/pytorch/pytorch/.github/actions/filter-test-configs", "pytorch/pytorch"},
		{EcosystemGitHubActions, "HTTPS://GitHub.com/Owner/Repo/", "owner/repo"},
		{EcosystemGitHubActions, "a_b/c.d", "a_b/c.d"},
		{EcosystemGitHubActions, "owner", "owner"},
		{EcosystemGitHubActions, "", ""},
	}
	for _, tt := range tests {
		if got := PackageNameKey(tt.eco, tt.name); got != tt.want {
			t.Errorf("PackageNameKey(%s, %q) = %q, want %q", tt.eco, tt.name, got, tt.want)
		}
	}
}

func TestActionPath(t *testing.T) {
	for name, want := range map[string]string{
		"actions/checkout":               "",
		"actions/checkout/":              "",
		"super-linter/super-linter/slim": "slim",
		"https://github.com/pytorch/pytorch/.github/actions/filter-test-configs": ".github/actions/filter-test-configs",
		"Owner/Repo/A/b/": "A/b",
		"owner":           "",
		"":                "",
	} {
		if got := ActionPath(name); got != want {
			t.Errorf("ActionPath(%q) = %q, want %q", name, got, want)
		}
	}
}
