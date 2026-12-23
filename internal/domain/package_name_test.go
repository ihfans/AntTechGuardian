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
	}
	for _, tt := range tests {
		if got := PackageNameKey(tt.eco, tt.name); got != tt.want {
			t.Errorf("PackageNameKey(%s, %q) = %q, want %q", tt.eco, tt.name, got, tt.want)
		}
	}
}
