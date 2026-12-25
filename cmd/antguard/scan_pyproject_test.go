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
		"build requirement next to a lockfile": {map[string]string{
			"pyproject.toml": "[build-system]\nrequires = [\"antguard-fixture-backend~=1.0\"]\n",
			"uv.lock":        "version = 1\n\n[[package]]\nname = \"antguard-fixture-backend\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
		}, "~=1.0"},
		"conda packages": {map[string]string{
			"pyproject.toml": "[tool.pixi.dependencies]\nantguard-fixture-conda = \"==1.0\"\n",
		}, "tool.pixi.dependencies (conda): antguard-fixture-conda"},
		"setup.py next to a file": {map[string]string{
			"setup.py":         "from setuptools import setup\nsetup(install_requires=read())\n",
			"requirements.txt": "antguard-fixture-test==1\n",
		}, "install_requires (set by code)"},
		"setup.py alone": {map[string]string{
			"setup.py": "from setuptools import setup\nsetup(install_requires=read())\n",
		}, "setup.py:2: the dependencies are set by code"},
		"setup.py that calls a helper": {map[string]string{
			"setup.py": "from build_helper import main\nmain()\n",
		}, "setup.py:2: setup through main(): other code may set the dependencies"},
	} {
		dir := temprepo.New(t, tt.files, temprepo.Options{})
		for _, output := range []string{"text", "json"} {
			if r := scanIn(t, dir, "scan", "--output", output); !strings.Contains(r.stdout, tt.want) {
				t.Errorf("%s, %s: %q is not in the report:\n%s", name, output, tt.want, r.stdout)
			}
		}
	}
}
