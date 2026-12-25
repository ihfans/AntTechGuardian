// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"strings"
	"testing"
	"testing/fstest"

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

// moduleCode is a module about setup files, like the one in PDM.
const moduleCode = `# a module
"""Reads install_requires of a setup.py."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
)

if TYPE_CHECKING:
    from .other import Thing

DEFAULT = "0.0.0"
_NAME = re.compile(r"[a-z]\\w*")


@dataclass
class Setup:
    """The setup file."""

    install_requires: list[str] = field(default_factory=list)
    extras_require: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    def read(cls, file: Path) -> Setup:
        call = find(ast.parse(file.read_text()).body, "setup", 'setuptools')
        return Setup(install_requires=call["install_requires"], **call.rest)


class Reader(ast.NodeVisitor):
    async def visit(self, node: Any, name=("x", {1: 2})) -> str: return f"extra == '{node!r:>{self.n}}'"
`

// TestSetupPyModule: a module that only has the name setup.py declares
// nothing.
func TestSetupPyModule(t *testing.T) {
	const pkg = "__init__.py"
	cases := map[string]string{
		"module":         moduleCode,
		"CRLF":           strings.ReplaceAll(moduleCode, "\n", "\r\n"),
		"tabs":           strings.ReplaceAll(moduleCode, "    ", "\t"),
		"no newline":     "class A:\n  install_requires = None",
		"coding":         "# -*- coding: utf-8 -*-\nclass A:\n  install_requires = None\n",
		"continued line": "X = 1 + \\\n  2\nclass A:\n  install_requires = None\n",
		"only functions": "from app.db import run\ndef f(r):\n    run(install_requires=r)\n",
		"module call":    "import logging as l\nlog = l.getLogger(__name__)\ndef f(r):\n    g(install_requires=r)\n",
	}
	for name, code := range cases {
		t.Run(name, func(t *testing.T) {
			if line, _ := setupPyDeclares([]byte(code)); line == 0 {
				t.Fatal("the code has no dependency names, so the case tests nothing")
			}
			checkManifests(t, setupPy, map[string]manifestCase{
				"in a package":      {one(setupPy, code, pkg, ""), ""},
				"next to a lock":    {one(setupPy, code, pkg, "", uvLock, lockOf("a")), ""},
				"without a package": {one(setupPy, code), "error: set by code"},
			})
		})
	}
	checkManifests(t, setupPy, map[string]manifestCase{
		"relative import": {one(setupPy, "from .db import run\n"+cases["only functions"]), ""},
	})
}

// TestSetupPyNotAModule: code that can lead to a call of setup, or that is
// not understood with certainty, stays a gap, also inside a package.
func TestSetupPyNotAModule(t *testing.T) {
	const module = "class A:\n    install_requires = None\n"
	cases := map[string]string{
		"setup":                  "from setuptools import setup\nsetup(install_requires=['a'])\n",
		"attribute":              "import setuptools\nsetuptools.setup(install_requires=['a'])\n",
		"distutils":              "from distutils.core import setup\nsetup(install_requires=['a'])\n",
		"alias":                  "from setuptools import setup as s\ns(install_requires=['a'])\n",
		"alias of the module":    "import setuptools as st\nst.setup(install_requires=['a'])\n",
		"alias by assignment":    "import setuptools\nrun = setuptools.setup\nrun(install_requires=['a'])\n",
		"numpy":                  "def f():\n    from numpy.distutils.core import setup as s\n    s(install_requires=['a'])\nf()\n",
		"in a function":          "from setuptools import setup\ndef main():\n    setup(install_requires=['a'])\nmain()\n",
		"function never called":  "from setuptools import setup\ndef main():\n    setup(install_requires=['a'])\n",
		"under __main__":         "from setuptools import setup\nif __name__ == '__main__':\n    setup(install_requires=['a'])\n",
		"helper":                 "from build_helpers import run\nrun(install_requires=['a'])\n",
		"helper with setup":      "from build_helpers import setup\ndef f():\n    setup(install_requires=['a'])\n",
		"helper in a function":   "from build_helpers import run\ndef main():\n    run(install_requires=['a'])\nmain()\n",
		"helper under __main__":  "from build_helpers import run\ndef main():\n    run(install_requires=['a'])\nif __name__ == '__main__':\n    main()\n",
		"helper on one line":     "from build_helpers import run\ndef main(): run(install_requires=['a'])\nif __name__ == '__main__': main()\n",
		"helper as a member":     "import build_helpers as h\ndef main():\n    h.run(install_requires=['a'])\nh.start(main)\n",
		"helper as a decorator":  "from build_helpers import run\n@run\ndef main():\n    return dict(install_requires=['a'])\n",
		"helper reads the names": "install_requires = ['a']\nimport build_helpers\n",
		"helper gets a class":    "from build_helpers import Project\nclass P(Project):\n    install_requires = ['a']\n",
		"helper imports all":     "from build_helpers import *\n" + module,
		"imports all, one line":  "if True: from build_helpers import *\n" + module,
		"helper hides a name":    "from build_helpers import run as field\ndef f():\n    g(install_requires=1)\nx = field(f)\n",
		"name assigned":          "from dataclasses import field\nfield = run\nx = field()\n" + module,
		"name imported twice":    "from re import compile\nfrom h import compile\ncompile('x')\n" + module,
		"built-in redefined":     "def dict(x):\n    run(install_requires=x)\ndict(1)\n",
		"default value":          "from h import run\ndef f(x=run()):\n    g(install_requires=x)\n",
		"class body":             "from h import run\nclass A:\n    install_requires = run()\n",
		"result called":          "from h import runs\nruns[0](1)\n" + module,
		"formatted text":         "from h import run\nx = f'{run()}'\n" + module,
		"exec":                   "exec(open('real.py').read())\n" + module,
		"exec statement":         "exec 'run()'\n" + module,
		"with":                   "from h import run\nwith run:\n    pass\n" + module,
		"after a semicolon":      "import h; h.run()\n" + module,
		"options in a text":      "import h\nARGS = {'install_requires': ['a']}\n",
		"options imported":       "from h import install_requires\n",
		"mixed indentation":      "class A:\n    install_requires = None\nclass B:\n\tx = 1\n",
		"open text":              module + "x = 'a\n",
		"open bracket":           module + "x = (1\n",
		"wrong bracket":          module + "x = (1]\n",
		"other letters":          module + "\uff53etup()\n",
		"other encoding":         "# coding: utf-7\n" + module,
		"not UTF-8":              module + "x = '\xff'\n",
		"nested quotes":          module + "def f(d):\n    return f\"{d[\"a\"]}\"\n",
	}
	for name, code := range cases {
		t.Run(name, func(t *testing.T) {
			if ordinaryModule(fstest.MapFS{"__init__.py": {}}, setupPy, []byte(code)) {
				t.Error("taken for an ordinary module")
			}
			if line, _ := setupPyDeclares([]byte(code)); line != 0 {
				mustFail(t, one(setupPy, code, "__init__.py", ""), setupPy, "set by code")
			} else {
				t.Error("the code has no dependency names, so the case tests nothing")
			}
		})
	}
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
	fuzzseed.AddBytes(f, "setup(name='''a)''', **x)\n", "setup(\"\\\"\", # )\n install_requires=[])\n", moduleCode,
		"from b import main\nmain()\n", "import b as s\nf = s.setup\nf()\n", "from .b import *; exec(x)\n", "raise SystemExit(__import__('b').c())\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, setupPy, data, "", nil)
		fuzzFile(t, setupPy, data, "__init__.py", nil)
		fuzzFile(t, setupPy, []byte("import b\nb.main()\n"), "b.py", data)
		fuzzFile(t, setupPy, data, "requirements.txt", []byte("a==1\n"))
	})
}
