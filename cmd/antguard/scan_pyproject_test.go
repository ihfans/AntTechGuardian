// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// What a pyproject.toml declares and no other file records must be visible
// in both report formats: the scan would look clean otherwise.
func TestScanPyprojectGaps(t *testing.T) {
	for name, tt := range map[string]struct {
		files map[string]string
		want  string
	}{
		"not in the lockfile": {map[string]string{
			"pyproject.toml": "[project]\nname = \"app\"\ndependencies = [\"antguard-fixture-missing>=2\"]\n",
			"uv.lock":        "version = 1\nrequires-python = \">=3.12\"\n",
		}, "antguard-fixture-missing"},
		"dynamic": {map[string]string{
			"pyproject.toml":       "[build-system]\nbuild-backend = \"hatchling.build\"\n[project]\nname = \"app\"\ndynamic = [\"dependencies\"]\n",
			"requirements-dev.txt": "antguard-fixture-test==1\n",
		}, "project.dependencies (dynamic)"},
	} {
		dir := temprepo.New(t, tt.files, temprepo.Options{})
		for _, output := range []string{"text", "json"} {
			if r := scanIn(t, dir, "scan", "--output", output); !strings.Contains(r.stdout, tt.want) {
				t.Errorf("%s, %s: %q is not in the report:\n%s", name, output, tt.want, r.stdout)
			}
		}
	}
}
