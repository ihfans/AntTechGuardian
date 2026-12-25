// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

// TestSetupPyElsewhere: a setup.py that leaves the call of setup to other
// code is a gap, also inside a package.
func TestSetupPyElsewhere(t *testing.T) {
	const helper = "from setuptools import setup\ndef main():\n    setup(install_requires=['a'])\n"
	cases := map[string]struct {
		code  string
		files []string
		want  string
	}{
		"helper":                  {"from build_helper import main\nmain()\n", nil, "2: setup through main()"},
		"helper in the scan":      {"from build_helper import main\nmain()\n", []string{"build_helper.py", helper}, "2: setup through main()"},
		"helper package":          {"from tools.build import main\nmain()\n", []string{"tools/__init__.py", "", "tools/build.py", helper}, "2: setup through main()"},
		"helper below src":        {"from tools import main\nmain()\n", []string{"src/tools/__init__.py", helper}, "2: setup through main()"},
		"helper of a helper":      {"import a\na.go()\n", []string{"a.py", "from b import main as go\n", "b.py", helper}, "2: setup through a.go()"},
		"result of a helper":      {"import b\ndist = b.main()\n", []string{"b.py", helper}, "2: setup through b.main()"},
		"method of a result":      {"import b\np = b.Project()\np.run()\n", []string{"b.py", helper}, "2: setup through b.Project()"},
		"relative":                {"from .b import main\nmain()\n", []string{"b.py", helper}, "2: setup through main()"},
		"setup of a helper":       {"from build_helper import setup\nsetup(name='a')\n", nil, "2: setup through setup()"},
		"object of a helper":      {"from build_helper import s\ns.setup()\n", nil, "2: setup through s.setup()"},
		"all of a helper":         {"from build_helper import *\nmain()\n", nil, "2: setup through main()"},
		"setup from all":          {"from build_helper import *\nsetup()\n", nil, "2: setup through setup()"},
		"under __main__":          {"import h\nif __name__ == '__main__':\n    h.main()\n", nil, "3: setup through h.main()"},
		"one line":                {"import h; h.main()\n", nil, "1: setup through h.main()"},
		"in a function":           {"import h\ndef main():\n    return h.run()\nif __name__ == '__main__':\n    raise SystemExit(main())\n", nil, "3: setup through h.run()"},
		"sys.exit":                {"import sys\nfrom h import main\nsys.exit(main())\n", nil, "3: setup through main()"},
		"in a method":             {"import h\nclass P:\n    def run(self):\n        h.run()\np = P()\np.run()\n", nil, "4: setup through h.run()"},
		"only an import":          {"'''Text.'''\nimport build_helper\n", nil, "2: setup through import build_helper"},
		"runpy.run_path":          {"import runpy\nrunpy.run_path('real.py')\n", nil, "2: setup through runpy.run_path"},
		"runpy.run_path imported": {"from runpy import run_path as r\nx = r('real.py')\n", nil, "2: setup through r"},
		"runpy.run_module":        {"import runpy\nrunpy.run_module('real')\n", nil, "2: setup through runpy.run_module"},
		"exec":                    {"with open('real.py') as f:\n    exec(f.read())\n", nil, "2: setup through exec"},
		"exec statement":          {"exec open('real.py').read()\n", nil, "1: setup through exec"},
		"execfile":                {"execfile('real.py')\n", nil, "1: setup through execfile"},
		"__import__":              {"__import__('real').main()\n", nil, "1: setup through __import__()"},
		"import_module":           {"import importlib\nimportlib.import_module('real')\n", nil, "2: setup through importlib.import_module()"},
		"alias":                   {"import setuptools as s\nf = s.setup\nf(name='a')\n", nil, "2: setup through f"},
		"alias of the function":   {"from setuptools import setup\nrun = setup\nrun(name='a')\n", nil, "2: setup through run"},
		"passed on":               {"import functools\nfrom setuptools import setup\nfunctools.partial(setup, name='a')()\n", nil, "3: setup through setup"},
		"decorator":               {"from setuptools import setup\n@setup\nclass A: pass\n", nil, "2: setup through setup"},
		"CRLF":                    {"from build_helper import main\r\n\r\nmain()\r\n", nil, "3: setup through main()"},
		"continued lines":         {"X = '''\n\n'''\nfrom h import (\n    main,\n)\nmain()\n", nil, "7: setup through main()"},
		"not certain":             {"from h import main\nx = '\nmain()\n", nil, "3: setup through main()"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if line, _ := setupPyDeclares([]byte(c.code)); line != 0 {
				t.Fatal("the code has dependency names, so the case tests nothing")
			}
			files := append([]string{setupPy, c.code}, c.files...)
			mustFail(t, one(files[0], files[1], files[2:]...), setupPy, "setup.py:"+c.want+": other code may set")
			files = append(files, "__init__.py", "")
			mustFail(t, one(files[0], files[1], files[2:]...), setupPy, "setup.py:"+c.want)
			entry := strings.SplitN(c.want, ": ", 2)[1] + " (set by code):path"
			checkManifests(t, setupPy, map[string]manifestCase{
				"requirements": {one(files[0], files[1], append(files[2:], "requirements.txt", "a==1\n")...), entry},
			})
		})
	}
}

// TestSetupPyNothingElsewhere: a call of setup that can be read, and modules
// and scripts that only have the name setup.py, are no gap.
func TestSetupPyNothingElsewhere(t *testing.T) {
	cases := map[string]struct {
		code  string
		files []string
	}{
		"empty":                {"", nil},
		"renamed import":       {"from setuptools import setup as s\ns(name='a')\n", nil},
		"renamed module":       {"import setuptools as s\ns.setup(name='a')\n", nil},
		"distutils":            {"from distutils import core\ncore.setup(name='a')\n", nil},
		"fallback":             {"try:\n    from setuptools import setup\nexcept ImportError:\n    from distutils.core import setup\nsetup(name='a')\n", nil},
		"wrapper":              {"from skbuild import setup\nsetup(name='a')\n", nil},
		"one-line shim":        {"__import__('setuptools').setup()\n", nil},
		"helper before setup":  {"import versions\nfrom setuptools import setup\nversions.write()\nexec(open('v.py').read())\nsetup(name='a')\n", nil},
		"sphinx extension":     {"import logging\nlog = logging.getLogger(__name__)\ndef setup(app):\n    app.add('x')\n", nil},
		"own function":         {"def setup():\n    print('x')\nsetup()\n", nil},
		"own package":          {"from app.registry import register\nregister('x')\n", []string{"app/registry.py", "def register(x): pass\n"}},
		"relative":             {"from .registry import register\nregister('x')\n", nil},
		"relative in the scan": {"from .registry import register\nregister('x')\n", []string{"registry.py", "import distutils.version\ndef setup(): pass\n"}},
		"result":               {"import structlog2\nlog = structlog2.get_logger()\n", nil},
		"decorated":            {"from web import app\n@app.route('/setup')\ndef page():\n    return app.render('x')\n", nil},
		"subclass":             {"from orm import Model\nclass Setup(Model):\n    def save(self):\n        self.db.save()\n", nil},
		"function not called":  {"import h\ndef main():\n    h.main()\n", nil},
		"error":                {"import h\nif not h.ok:\n    raise h.Error('x')\n", nil},
		"standard library":     {"import subprocess, sys\nsubprocess.check_call([sys.executable, '-V'])\nsys.exit(0)\n", nil},
		"command line":         {"import click\n@click.command()\ndef main():\n    click.echo('x')\nif __name__ == '__main__':\n    main()\n", nil},
		"imports only":         {"from app.impl import a, b\n", nil},
		"import of a library":  {"import requests\n", nil},
		"library by name":      {"__import__('pkg_resources').declare_namespace(__name__)\n", nil},
		"text":                 {"'''runpy.run_path(x)\nfrom h import main\nmain()\n'''\n", nil},
		"not certain":          {"def f(d):\n    return f\"{d[\"a\"]}\"\n", nil},
		"not certain, setup":   {"from setuptools import setup\nx = f\"{d[\"a\"]}\"\nsetup(name='a')\n", nil},
	}
	for name, c := range cases {
		checkManifests(t, setupPy, map[string]manifestCase{
			name:                    {one(setupPy, c.code, c.files...), ""},
			name + ", in a package": {one(setupPy, c.code, append([]string{"__init__.py", ""}, c.files...)...), ""},
		})
	}
}

// TestSetupPyElsewhereIsBounded: neither large files nor many modules make
// the search slow.
func TestSetupPyElsewhereIsBounded(t *testing.T) {
	const n = 5000
	repeat := func(format string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(strings.ReplaceAll(format, "#", fmt.Sprint(i)))
		}
		return b.String()
	}
	files := fstest.MapFS{}
	for i := range 2000 {
		files[fmt.Sprintf("m%d.py", i)] = &fstest.MapFile{Data: []byte(fmt.Sprintf("import m%d, m%d\n", (2*i+1)%2000, (2*i+2)%2000))}
	}
	for name, code := range map[string]string{
		"imports":     repeat("from m# import a\na()\n"),
		"modules":     repeat("import m#\nm#.a()\n"),
		"functions":   repeat("def f#(): g#()\ndef g#(): f#()\nf#()\n"),
		"assignments": repeat("import m#\na = m#\nb = a\nb = m#()\nb.x()\n"),
		"semicolons":  repeat("a();"),
		"brackets":    strings.Repeat("(", n) + strings.Repeat(")", n),
	} {
		start := time.Now()
		setupElsewhere(files, setupPy, []byte(code))
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s: %v", name, d)
		} else {
			t.Logf("%s: %v", name, d)
		}
	}
}
