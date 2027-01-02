// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// The sources of PDM are registries that the project names.
func TestScanPDMSources(t *testing.T) {
	const project = "[project]\nname = \"app\"\nversion = \"1\"\ndependencies = [\"antguard-corp-a\"]\n"
	const source = "[[tool.pdm.source]]\nname = \"corp\"\nurl = \"https://user:SECRET@corp.example.invalid/simple?token=SECRET\"\n"
	const internal = "internal_packages:\n  pypi: [\"antguard-corp-*\"]\n"
	const registries = internal + "registries:\n  pypi: [\"https://corp.example.invalid/simple\"]\n"
	for name, tt := range map[string]struct {
		files map[string]string
		rules string
	}{
		"not configured": {map[string]string{"pyproject.toml": project + source}, "AG-LOCK-005"},
		"no check of the certificate": {
			map[string]string{"pyproject.toml": project + source + "verify_ssl = false\n"}, "AG-LOCK-003 AG-LOCK-005",
		},
		"next to PyPI": {map[string]string{"pyproject.toml": project + source, ".antguard.yaml": registries}, "AG-DEPCONF-002"},
		"selected": {
			map[string]string{"pyproject.toml": project + source + "include_packages = [\"antguard-corp-*\"]\n", ".antguard.yaml": registries}, "",
		},
		"left out": {
			map[string]string{"pyproject.toml": project + source + "exclude_packages = [\"antguard-corp-*\"]\n", ".antguard.yaml": registries}, "AG-DEPCONF-001",
		},
		"instead of PyPI": {
			map[string]string{"pyproject.toml": project + strings.Replace(source, "\"corp\"", "\"pypi\"", 1), ".antguard.yaml": registries}, "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := temprepo.New(t, tt.files, temprepo.Options{})
			r := scanIn(t, dir, "scan", "--output", "json")
			var rules []string
			for _, f := range decodeScan(t, r).Findings {
				rules = append(rules, f.RuleID)
			}
			slices.Sort(rules)
			if got := strings.Join(slices.Compact(rules), " "); got != tt.rules {
				t.Errorf("got %q, want %q\n%s", got, tt.rules, r.stderr)
			}
			if text := scanIn(t, dir, "scan"); strings.Contains(r.stdout+r.stderr+text.stdout+text.stderr, "SECRET") {
				t.Error("a credential is shown")
			}
		})
	}
}
