// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

func TestSetupCfg(t *testing.T) {
	const opts = "[options]\ninstall_requires =\n    a==1.0\n    b>=2\n"
	cases := map[string]manifestCase{
		"list":             {one(setupCfg, opts), "a= b"},
		"CRLF":             {one(setupCfg, strings.ReplaceAll(opts, "\n", "\r\n")), "a= b"},
		"dashes":           {one(setupCfg, strings.Replace(opts, "install_requires", "Install-Requires", 1)), "a= b"},
		"colon":            {one(setupCfg, "[options]\ninstall_requires: a\n"), "a"},
		"one line":         {one(setupCfg, "[options]\ninstall_requires = a==1; b\n"), "a= b"},
		"marker":           {one(setupCfg, "[options]\ninstall_requires =\n  a==1; python_version < '3.9'\n"), "a="},
		"marker, one line": {one(setupCfg, "[options]\ninstall_requires = a; python_version < '3.9'\n"), "error: line 2"},
		"comments":         {one(setupCfg, "[options]\ninstall_requires =\n  # no\n  a\n; no\n\n  b\n"), "a b"},
		"extras":           {one(setupCfg, "[options.extras_require]\nx = a\ny =\n  b==1\n"), "a b="},
		"setup and tests":  {one(setupCfg, "[options]\nsetup_requires = a\ntests_require = b\n", uvLock, lockOf("a", "b")), "a b"},
		"default section":  {one(setupCfg, "[DEFAULT]\ninstall_requires = a\n[options]\n"), "a"},
		"file":             {one(setupCfg, "[options]\ninstall_requires = file: base.list, more.list\n", "base.list", "a==1\n", "more.list", "b\n"), "a= b"},
		"file missing":     {one(setupCfg, "[options]\ninstall_requires = file: base.list\n"), "error: base.list"},
		"file outside":     {one(setupCfg, "[options]\ninstall_requires = file: ../base.list\n"), "error: leaves the scan root"},
		"file read anyway": {one(setupCfg, "[options]\ninstall_requires = file: requirements.txt\n", "requirements.txt", "a==1\n"), ""},
		"locked":           {one(setupCfg, opts, uvLock, lockOf("a")), "b"},
		"empty lock":       {one(setupCfg, opts, uvLock, "version = 1\n"), "a= b"},
		"itself":           {one(setupCfg, "[metadata]\nname = app\n[options.extras_require]\nall = app[x]\nx = a\n"), "a"},
		"tools only":       {one(setupCfg, "[flake8]\nmax-line-length = 100\n[egg_info]\ntag_build =\n"), ""},
		"empty":            {one(setupCfg, ""), ""},
		"empty option":     {one(setupCfg, "[options]\ninstall_requires =\n"), ""},
		"extras as option": {one(setupCfg, "[options]\nextras_require = a\n"), "error: extras_require must be a section"},
		"no section":       {one(setupCfg, "install_requires = a\n"), "error: line 1"},
		"bad line":         {one(setupCfg, "[options]\ninstall_requires\n  a\n"), "error: line 2"},
		"bad requirement":  {one(setupCfg, "[options]\ninstall_requires =\n  a\n  -x\n"), "error: line 4"},
	}
	checkManifests(t, setupCfg, cases)
}

// TestDynamicWithSetupCfg: a dynamic field of [project] can come from the
// setup.cfg, which is reported on its own.
func TestDynamicWithSetupCfg(t *testing.T) {
	const project = "[project]\nname = \"app\"\ndynamic = [\"dependencies\"]\n"
	const gap = "project.dependencies (dynamic):path"
	checkManifests(t, pyproject, map[string]manifestCase{
		"declares":    {one(pyproject, project, setupCfg, "[options]\ninstall_requires = a\n"), gap},
		"only extras": {one(pyproject, project, setupCfg, "[options.extras_require]\nx = a\n"), "error: project.dependencies is dynamic"},
		"tools only":  {one(pyproject, project, setupCfg, "[flake8]\nx = 1\n"), "error: project.dependencies is dynamic"},
		"broken":      {one(pyproject, project, setupCfg, "x\n"), "error: project.dependencies is dynamic"},
		"extras": {one(pyproject, strings.Replace(project, "dependencies", "optional-dependencies", 1), setupCfg, "[options.extras_require]\nx = a\n"),
			"project.optional-dependencies (dynamic):path"},
	})
}

func TestSetupPy(t *testing.T) {
	const code = "from setuptools import setup\nsetup(\n    name='app',\n    install_requires=['a'],\n)\n"
	const entry = "install_requires (set by code):path"
	const gap = "error: setup.py:4: the dependencies are set by code"
	checkManifests(t, setupPy, map[string]manifestCase{
		"shim":           {one(setupPy, "from setuptools import setup\nsetup()\n"), ""},
		"no names":       {one(setupPy, "from setuptools import setup\nsetup(name='app', package_data={'a': ['b']})\n"), ""},
		"empty lists":    {one(setupPy, "setup(install_requires=[], extras_require={}, tests_require=None)\n"), ""},
		"comment":        {one(setupPy, "# install_requires=['a']\nsetup()\n"), ""},
		"alone":          {one(setupPy, code), gap},
		"CRLF":           {one(setupPy, strings.ReplaceAll(code, "\n", "\r\n")), gap},
		"in a text":      {one(setupPy, "x = '''\n# '''; setup(install_requires=r)\n"), "error: set by code"},
		"computed":       {one(setupPy, "setup(install_requires=[] + read())\n"), "error: set by code"},
		"dictionary":     {one(setupPy, "a = {'install_requires': r}\nsetup(**a)\n"), "error: setup.py:1"},
		"unpacked":       {one(setupPy, "import conf\nsetup(name='a)', **conf.args())\n"), "error: setup.py:2"},
		"other **":       {one(setupPy, "x = dict(**y)\nsetup(name=str(2 ** 3))\n"), ""},
		"requirements":   {one(setupPy, code, "requirements.txt", "a==1\n"), entry},
		"Pipfile":        {one(setupPy, code, pipfile, "[packages]\na = \"*\"\n"), entry},
		"lock":           {one(setupPy, code, uvLock, lockOf("a")), entry},
		"empty lock":     {one(setupPy, code, uvLock, "version = 1\n"), entry},
		"setup.cfg":      {one(setupPy, code, setupCfg, "[options]\ninstall_requires = a\n"), entry},
		"setup.cfg none": {one(setupPy, code, setupCfg, "[flake8]\nx = 1\n"), gap},
		"project":        {one(setupPy, code, pyproject, "[project]\nname = \"app\"\ndependencies = [\"a\"]\n"), entry},
		"dynamic":        {one(setupPy, code, pyproject, "[project]\nname = \"app\"\ndynamic = [\"dependencies\"]\n"), gap},
		"build only":     {one(setupPy, code, pyproject, "[build-system]\nrequires = [\"setuptools\"]\n[tool.black]\n"), gap},
		"broken project": {one(setupPy, code, pyproject, "[project\n"), gap},
		"poetry":         {one(setupPy, code, pyproject, "[tool.poetry.dependencies]\na = \"*\"\n"), entry},
	})
}

func FuzzSetupCfg(f *testing.F) {
	addSeeds(f, "setup.cfg")
	fuzzseed.AddBytes(f, "[options]\ninstall_requires = file: b.txt\n", "[options]\r\ninstall_requires =\r\n  a==1 # x\r\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, setupCfg, data, "b.txt", []byte("a==1\nb>=2\n"))
		fuzzFile(t, pyproject, []byte("[project]\ndynamic = [\"dependencies\"]\n"), setupCfg, data)
	})
}

func FuzzSetupPy(f *testing.F) {
	addSeeds(f, "setup.py")
	fuzzseed.AddBytes(f, "setup(name='''a)''', **x)\n", "setup(\"\\\"\", # )\n install_requires=[])\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, setupPy, data, "", nil)
		fuzzFile(t, setupPy, data, "requirements.txt", []byte("a==1\n"))
	})
}
