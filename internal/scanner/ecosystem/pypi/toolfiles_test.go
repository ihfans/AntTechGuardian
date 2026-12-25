// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

func TestToxINI(t *testing.T) {
	const env = "[testenv]\ndeps =\n"
	checkManifests(t, toxINI, map[string]manifestCase{
		"list":            {one(toxINI, env+"  a==1\n  b>=2  # why\n  # c\n"), "a= b"},
		"CRLF":            {one(toxINI, "[testenv]\r\ndeps =\r\n  a==1\r\n  b\r\n"), "a= b"},
		"one line":        {one(toxINI, "[testenv:x]\ndeps = a==1\n"), "a="},
		"factors":         {one(toxINI, env+"  py{310,311}-x,!lint: a==1\n  py312:\n  y: b @ https://h.example/b.whl\n"), "a= b:url"},
		"continued":       {one(toxINI, env+"  a\\\n  ==1\n"), "a="},
		"requires":        {one(toxINI, "[tox]\nrequires = a\n[testenv]\n"), "a"},
		"reference":       {one(toxINI, "[base]\ndeps = a\n"+env+"  {[base]deps}\n"), "a"},
		"other reference": {one(toxINI, env+"  {[x]y}\n"), "{[x]y}:path"},
		"variable":        {one(toxINI, env+"  a=={env:A}\n  {posargs}\n"), "a {posargs}:path"},
		"project":         {one(toxINI, env+"  .\n  -e .\n  -e{toxinidir}\n"), ""},
		"path":            {one(toxINI, env+"  -e ./lib\n  .[x]\n"), "./lib:path"},
		"escaped":         {one(toxINI, env+"  git+https://h.example/a.git\\#egg=a\n"), "a:vcs"},
		"scanned file":    {one(toxINI, env+"  -r requirements.txt\n", "requirements.txt", "a==1\n"), ""},
		"other file":      {one(toxINI, env+"  -r{toxinidir}/x.list\n  --requirement=y.list\n", "x.list", "a==1\n", "y.list", "b\n"), "a= b"},
		"missing file":    {one(toxINI, env+"  -r x.list\n"), "-r x.list:path"},
		"outside":         {one(toxINI, env+"  -r ../x.list\n"), "-r ../x.list:path"},
		"broken file":     {one(toxINI, env+"  -r x.list\n", "x.list", "a b c\n"), "error: x.list:1"},
		"constraints":     {one(toxINI, env+"  -c c.list\n  a\n", "c.list", "a==1\n"), "a"},
		"index":           {one(toxINI, env+"  --pre\n  --index-url https://h.example/simple\n  a\n"), "a"},
		"unreadable line": {one(toxINI, env+"  a b c\n"), "a b c:path"},
		"other tools":     {one(toxINI, "[flake8]\nx = 1\n[pytest]\naddopts\n"), ""},
		"broken":          {one(toxINI, "[testenv]\ndeps\n  a\n"), "error: tox.ini: line 2"},
		"empty":           {one(toxINI, ""), ""},
	})
	// No credentials in what is kept as a text.
	for _, r := range mustParse(t, one(toxINI, env+"  -r https://u:secret@h.example/x\n  x https://u:secret@h.example/{y}\n"), toxINI).Requirements {
		if strings.Contains(r.Source+r.Specifier, "secret") {
			t.Errorf("requirement %+v", r)
		}
	}
	for _, r := range mustParse(t, one(toxINI, env+"\n  a\n"), toxINI).Requirements {
		if r.Location.Line != 4 || r.Scope != domain.ScopeDev {
			t.Errorf("requirement %+v, want line 4 and scope dev", r)
		}
	}
	checkManifests(t, setupCfg, map[string]manifestCase{
		"tox":     {one(setupCfg, "[tox:tox]\nrequires = a\n[testenv]\ndeps = b\n"), "a b"},
		"not tox": {one(setupCfg, "[testenv]\ndeps = b\n"), ""},
	})
}

func TestToxTOML(t *testing.T) {
	cases := map[string]string{
		"requires = [\"a==1\"]\n": "a=",
		"[env_run_base]\ndeps = [\"a\", \"-r x.list\"]\n[env.x]\ndeps = \"b\\nc\"\n":                "a b c d=",
		"[env.x]\ndeps = [{ replace = \"ref\", of = [\"env\", \"y\", \"deps\"], extend = true }]\n": "",
		"[env.x]\ndeps = [{ replace = \"if\", then = [\"a\"], else = [\"b\"] }]\n":                  "a b",
		"[env.x]\ndeps = [{ replace = \"posargs\", extend = true }]\n":                              "deps (replace = \"posargs\"):path",
		"[env.x]\ndeps = [1]\n": "error: entry of type",
		"legacy_tox_ini = \"\"\"\n[testenv]\ndeps =\n  a\n\"\"\"\n[env.x]\ndescription = \"nothing\"\n": "a",
		"[\n": "error: toml",
	}
	for in, want := range cases {
		files := one(toxTOML, in, "x.list", "d==1\n")
		checkManifests(t, toxTOML, map[string]manifestCase{in: {files, want}})
		if strings.HasPrefix(want, "error") {
			continue
		}
		project := "[tool.tox]\n" + strings.ReplaceAll(in, "[env", "[tool.tox.env")
		checkManifests(t, pyproject, map[string]manifestCase{in: {one(pyproject, project, "x.list", "d==1\n"), want}})
	}
}

func TestToolFiles(t *testing.T) {
	checkManifests(t, hatchTOML, map[string]manifestCase{
		"environments": {one(hatchTOML, "[env]\nrequires = [\"a\"]\n[envs.x]\ndependencies = [\"b==1\"]\n[build.targets.wheel]\ndependencies = [\"c\"]\n"), "a b= c"},
		"itself":       {one(hatchTOML, "[envs.x]\ndependencies = [\"app[x]\"]\n", pyproject, "[project]\nname = \"app\"\n"), ""},
		"wrong type":   {one(hatchTOML, "envs = 1\n"), "error: hatch.toml: envs is not a table"},
	})
	checkManifests(t, uvTOML, map[string]manifestCase{
		"build":      {one(uvTOML, "[extra-build-dependencies]\nx = [\"a==1\", { requirement = \"b\", match-runtime = true }]\n"), "a= b"},
		"settings":   {one(uvTOML, "[[index]]\nurl = \"https://h.example/simple\"\n"), ""},
		"wrong type": {one(uvTOML, "[extra-build-dependencies]\nx = 1\n"), "error: extra-build-dependencies.x is not a list"},
	})
	checkManifests(t, pyproject, map[string]manifestCase{
		"uv":                {one(pyproject, "[tool.uv.extra-build-dependencies]\nx = [\"a==1\"]\n", uvLock, lockOf("a")), "a="},
		"files in hatch":    {one(pyproject, hatchDynamic, hatchTOML, "[metadata.hooks.requirements_txt]\nfiles = [\"base.list\"]\n", "base.list", "a==1\n"), "a="},
		"no files in hatch": {one(pyproject, hatchDynamic, hatchTOML, "[envs.x]\n"), "error: project.dependencies is dynamic"},
	})
	const pixi = "[dependencies]\npython = \"*\"\n[pypi-dependencies]\na = \"*\"\nb = \"==1.0\"\n"
	checkManifests(t, pixiTOML, map[string]manifestCase{
		"alone":      {one(pixiTOML, pixi), "a b= dependencies (conda): python:path"},
		"locked":     {one(pixiTOML, pixi, pixiLock, pixiLockOf("a", "b")), ""},
		"stale lock": {one(pixiTOML, pixi+"c = \"*\"\n", pixiLock, pixiLockOf("a", "b")), "c"},
		"old lock":   {one(pixiTOML, pixi, pixiLock, "version: 1\n"), "a b= dependencies (conda): python:path"},
	})
	checkManifests(t, pyproject, map[string]manifestCase{
		"locked": {one(pyproject, "[project]\ndependencies = [\"b\"]\n[tool.pixi.pypi-dependencies]\na = \"*\"\n", pixiLock, pixiLockOf("a", "b")), ""},
	})
}

const hatchDynamic = "[build-system]\nrequires = []\nbuild-backend = \"hatchling.build\"\n[project]\nname = \"app\"\ndynamic = [\"dependencies\"]\n"

// pixiLockOf returns a lockfile with python from conda and other packages
// from PyPI.
func pixiLockOf(names ...string) string {
	var b strings.Builder
	b.WriteString("version: 6\npackages:\n- conda: https://h.example/noarch/python-3.12-h_0.conda\n")
	for _, n := range names {
		b.WriteString("- pypi: https://files.pythonhosted.org/" + n + ".whl\n  name: " + n + "\n  version: 1.0\n")
	}
	return b.String()
}

func TestPixiLock(t *testing.T) {
	const sum = "  sha256: aa\n"
	for name, tt := range map[string]struct{ in, want, declared string }{
		"version 5": {"version: 5\npackages:\n- kind: pypi\n  name: a\n  version: '1'\n  url: https://files.pythonhosted.org/a.whl\n" + sum +
			"- kind: conda\n  name: z\n  version: 1\n  url: https://h.example/z-1-0.conda\n", "pkg:pypi/a@1", "packages (conda): z:path"},
		"version 7 index": {"version: 7\npackages:\n- pypi: https://files.pythonhosted.org/a.whl\n  name: a\n  version: 1.10\n  index: https://h.example/simple\n",
			"pkg:pypi/a@1.10?repository_url=https:%2F%2Fh.example%2Fsimple", ""},
		"index of the environments": {"version: 6\nenvironments:\n  x:\n    indexes: [https://pypi.org/simple, https://h.example/simple]\npackages:\n- pypi: https://h.example/f/a.whl\n  name: a\n  version: 1\n- pypi: https://files.pythonhosted.org/b.whl\n  name: b\n  version: 1\n",
			"pkg:pypi/a@1?repository_url=https:%2F%2Fh.example%2Fsimple pkg:pypi/b@1", ""},
		"direct URL":     {"version: 6\npackages:\n- pypi: direct+https://u:p@h.example/a.whl\n  name: a\n  version: 1\n", "pkg:pypi/a@1?download_url=https:%2F%2Fh.example%2Fa.whl", ""},
		"wheel on disk":  {"version: 6\npackages:\n- pypi: ./a-1.whl\n  name: a\n  version: 1\n", "", "a:path"},
		"no version":     {"version: 7\npackages:\n- pypi: ./\n  name: a\n", "", "a:path"},
		"conda source":   {"version: 7\npackages:\n- conda_source: z[87dc] @ sub/z\n", "", "packages (conda): z:path"},
		"empty":          {"version: 6\nenvironments: {}\npackages: []\n", "", ""},
		"too old":        {"version: 3\npackage: []\n", "error: unsupported version 3", ""},
		"too new":        {"version: 8\n", "error: unsupported version 8", ""},
		"no version key": {"packages: []\n", "error: unsupported version 0", ""},
		"unknown entry":  {"version: 7\npackages:\n- npm: x\n", "error: line 3: neither", ""},
		"unknown kind":   {"version: 5\npackages:\n- kind: npm\n", "error: unknown kind", ""},
		"wrong name":     {"version: 6\npackages:\n- pypi: https://h.example/a\n  name: -a\n  version: 1\n", "error: invalid name", ""},
		"not YAML":       {"\t", "error: pixi.lock", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if want, bad := strings.CutPrefix(tt.want, "error: "); bad {
				mustFail(t, one(pixiLock, tt.in), pixiLock, want)
				return
			}
			res := mustParse(t, one(pixiLock, tt.in), pixiLock)
			if got := keys(res); got != tt.want {
				t.Errorf("packages %q, want %q", got, tt.want)
			}
			if got := declared(res); got != tt.declared {
				t.Errorf("declared %q, want %q", got, tt.declared)
			}
		})
	}
}

func TestNoxfile(t *testing.T) {
	const entry = "session.install (set by code):path"
	checkManifests(t, noxfile, map[string]manifestCase{
		"install":  {one(noxfile, "def t(session):\n    session.install('a')\n"), entry},
		"helper":   {one(noxfile, "session.conda_install('a')\n"), entry},
		"command":  {one(noxfile, "session.run('pip', \"install\", 'a')\n"), entry},
		"comment":  {one(noxfile, "# session.install('a')\nsession.run('x')\n"), ""},
		"no calls": {one(noxfile, "import nox\n"), ""},
	})
}

func TestAnyText(t *testing.T) {
	const prose = "Install the package and start it.\nIt needs a recent system.\n"
	for name, tt := range map[string]struct {
		path, text string
		want       bool
	}{
		"pin":                {"install/prod.txt", "a==1\nb\n", true},
		"pin, CRLF":          {"install/prod.txt", "a==1\r\n", true},
		"hashes":             {"prod.txt", "a \\\n  --hash=sha256:00\n", true},
		"include":            {"prod.txt", "-r base.txt\n", true},
		"repository":         {"prod.txt", "git+https://h.example/a\n", true},
		"broken line":        {"prod.txt", "a==1\nb==2\nc = = 3\n", true},
		"range":              {"prod.txt", "a>=1\nb\n", true},
		"UTF-16":             {"prod.txt", "\xff\xfea\x00=\x00=\x001\x00\n\x00", true},
		"names, known list":  {"deps/prod.txt", "a\nb\n", true},
		"names, known name":  {"test-deps.txt", "a\nb\n", true},
		"input":              {"deps/prod.in", "a\n", true},
		"names":              {"words.txt", "a\nb\n", false},
		"names of apt":       {"deps/apt.txt", "a\nb\n", false},
		"file below a list":  {"deps/zlib/words.txt", "a\nb\n", false},
		"prose":              {"deps/notes.txt", prose, false},
		"prose with a pin":   {"notes.txt", prose + "a==1\n", false},
		"prose with a range": {"notes.txt", "python >= 3.8\nThis is what it needs.\n", false},
		"man page":           {"help.txt", "-r recursive\n-c config\n-f force\n", false},
		"apt pins":           {"packages.txt", "nginx=1.18.0-1\n", false},
		"labels":             {"labels.txt", "0 0.5 0.5 0.1 0.1\n", false},
		"binary":             {"a.txt", "a==1\n\x00", false},
		"empty":              {"deps/a.txt", "", false},
		"template":           {"a.in", "@PREFIX@/bin\n", false},
		"constraints":        {"deps/constraints.txt", "a==1\n", false},
		"metadata":           {"a.egg-info/requires.txt", "a==1\n", false},
		"installed":          {"venv/site-packages/a/vendor.txt", "a==1\n", false},
	} {
		_, err := parseMap(t, one(tt.path, tt.text, "base.txt", "a\n", "install/base.txt", "a\n"), tt.path)
		if got := !errors.Is(err, domain.ErrNotDependencyFile); got != tt.want {
			t.Errorf("%s: read = %v (err %v), want %v", name, got, err, tt.want)
		}
	}
	// The start of a large file decides, but what follows still counts.
	long := strings.Repeat("a==1\n", textHead)
	mustFail(t, one("prod.txt", long+"b c\n"), "prod.txt", "prod.txt:")
	if _, err := parseMap(t, one("prod.txt", strings.Repeat("some words\n", textHead)+long), "prod.txt"); !errors.Is(err, domain.ErrNotDependencyFile) {
		t.Errorf("err = %v", err)
	}
}

func TestInputs(t *testing.T) {
	const in = "a\nb==1.0\nc @ https://h.example/c.zip\n-e ./lib\n"
	const all = "./lib:path a b= c:url"
	checkManifests(t, "requirements.in", map[string]manifestCase{
		"alone":            {one("requirements.in", in), all},
		"compiled":         {one("requirements.in", in, "requirements.txt", "a==2\nb==1.0\nc @ https://h.example/c.zip\n-e file:lib\n"), ""},
		"lock":             {one("requirements.in", in, "requirements.lock", "a==2\nb==1.0\nc==1\n"), "./lib:path"},
		"stale":            {one("requirements.in", in, "requirements.txt", "a==2\n"), "./lib:path b= c:url"},
		"named in header":  {one("requirements.in", in, "requirements-all.txt", "# uv pip compile requirements.in -o x\na==2\nb==3\n"), "./lib:path c:url"},
		"other file":       {one("requirements.in", in, "requirements-dev.txt", "a==2\nb==3\nc==1\n"), "./lib:path b= c:url"},
		"other name":       {one("requirements.in", in, "requirements-dev.txt", "# via -r dev-requirements.in\nb==3\n"), all},
		"broken":           {one("requirements.in", in, "requirements.txt", "a==2 b\n"), all},
		"unreadable":       {one("requirements.in", "-c https://h.example/c.txt\na\n"), "error: is a URL"},
		"unreadable, lock": {one("requirements.in", "-c https://h.example/c.txt\na\n", "requirements.txt", "a==2\n"), ""},
	})
	checkManifests(t, "requirements/in/prod.in", map[string]manifestCase{
		"one level up": {one("requirements/in/prod.in", "a\nb\n", "requirements/prod.txt", "a==1\n"), "b"},
	})
	checkManifests(t, "app/requirements.in", map[string]manifestCase{
		"other project": {one("app/requirements.in", "a\n", "requirements.txt", "a==1\n"), "a"},
	})
}

// TestInputsManyFiles checks that an input does not read every file of a
// large directory, which would take quadratic time.
func TestInputsManyFiles(t *testing.T) {
	files := []string{"requirements/dev.txt", "a==1\n"}
	for i := range maxNearby {
		files = append(files, fmt.Sprintf("requirements/x%d.txt", i), "b==1\n")
	}
	checkManifests(t, "requirements/dev.in", map[string]manifestCase{
		"only its own file": {one("requirements/dev.in", "a\nb\n", files...), "b"},
		"at the limit":      {one("requirements/dev.in", "a\nb\n", files[:2*maxNearby]...), ""},
	})
}

func FuzzPixiLock(f *testing.F) {
	addSeeds(f, "pixi.lock")
	fuzzseed.AddBytes(f, "version: 7\npackages:\n- conda_source: z[1] @ z\n", "version: 5\npackages:\n- kind: pypi\n  name: a\n  version: 1\n  path: ./a\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, pixiLock, data, pixiTOML, []byte("[pypi-dependencies]\na = \"*\"\n"))
		fuzzFile(t, pixiTOML, []byte("[dependencies]\nz = \"*\"\n[pypi-dependencies]\na = \"*\"\n"), pixiLock, data)
	})
}

func FuzzTox(f *testing.F) {
	addSeeds(f, "tox.ini", "tox.toml")
	fuzzseed.AddBytes(f, "[testenv]\ndeps =\n  py: -r{toxinidir}/b.list\n  a\\\n", "[env.x]\ndeps = [{ replace = \"if\", then = [\"a\"] }]\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, toxINI, data, "b.list", data)
		fuzzFile(t, toxTOML, data, "b.list", data)
	})
}

func FuzzToolFiles(f *testing.F) {
	addSeeds(f, "hatch.toml", "uv.toml", "pixi.toml", "noxfile.py")
	fuzzseed.AddBytes(f, "[envs.a]\ntemplate = \"b\"\nenv-vars = { PIP_INDEX_URL = \"https://{env:U}@h/x y=z\" }\n",
		"[pypi-options]\nextra-index-urls = [\"https://h/x\"]\n[pypi-dependencies]\na = { index = \"https://h/y\" }\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, name := range []string{hatchTOML, uvTOML, pixiTOML, noxfile} {
			fuzzFile(t, name, data, "", nil)
		}
		fuzzFile(t, pyproject, []byte(hatchDynamic), hatchTOML, data)
	})
}

func FuzzAnyText(f *testing.F) {
	addSeeds(f, "*.txt", "*.in")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, "prod.txt", data, "prod.in", data)
		fuzzFile(t, "prod.in", data, "prod.txt", data)
	})
}
