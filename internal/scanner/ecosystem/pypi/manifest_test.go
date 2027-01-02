// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

// declared lists the requirements of a result, resolved ones with "=".
func declared(res *domain.ParseResult) string {
	var out []string
	for _, r := range res.Requirements {
		s := r.Name
		if s == "" {
			s = r.Source
		}
		if r.Kind != domain.RequirementRegistry {
			s += ":" + string(r.Kind)
		}
		if r.Resolved() {
			s += "="
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// lockOf returns the package entries that all lockfile formats share.
func lockOf(names ...string) string {
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "[[package]]\nname = %q\nversion = \"1\"\n\n", n)
	}
	return b.String()
}

func TestPyprojectSiblings(t *testing.T) {
	const project = "[project]\nname = \"app\"\ndependencies = [\"a>=1\", \"b\", \"c==1.0\"]\n"
	tests := map[string]struct {
		files map[string]string
		want  string
	}{
		"alone":               {nil, "a b c="},
		"poetry.lock":         {map[string]string{"poetry.lock": lockOf("A", "b", "c")}, ""},
		"uv.lock":             {map[string]string{"uv.lock": lockOf("a", "b", "c")}, ""},
		"pdm.lock":            {map[string]string{"pdm.lock": lockOf("a", "b", "c")}, ""},
		"two locks":           {map[string]string{"uv.lock": lockOf("a"), "poetry.lock": lockOf("b")}, "c="},
		"empty uv.lock":       {map[string]string{"uv.lock": "version = 1\nrequires-python = \">=3.10\"\n"}, "a b c="},
		"empty poetry.lock":   {map[string]string{"poetry.lock": "package = []\n"}, "a b c="},
		"empty pdm.lock":      {map[string]string{"pdm.lock": ""}, "a b c="},
		"stale lock":          {map[string]string{"uv.lock": lockOf("b", "other")}, "a c="},
		"lock and file":       {map[string]string{"uv.lock": lockOf("b"), "requirements.txt": "a==1.5\n"}, "c="},
		"unreadable lock":     {map[string]string{"uv.lock": "x"}, "a b c="},
		"requirements":        {map[string]string{"requirements.txt": "A==1.5\nc==1.0\n"}, "b c="},
		"other pin":           {map[string]string{"requirements.txt": "c==2.0\n"}, "a b c="},
		"broken file":         {map[string]string{"requirements.txt": "-r https://h.example/x\na==1\n"}, "a b c="},
		"Pipfile":             {map[string]string{"Pipfile": "[packages]\nb = \"*\"\n"}, "a c="},
		"Pipfile.lock":        {map[string]string{"Pipfile.lock": `{"_meta":{"pipfile-spec":6},"default":{"a":{"version":"==1.1"}}}`}, "b c="},
		"other directory":     {map[string]string{"docs/requirements.txt": "a==1.5\n"}, "a b c="},
		"lock below":          {map[string]string{"sub/uv.lock": lockOf("a", "b", "c")}, "a b c="},
		"input file":          {map[string]string{"requirements.in": "a\n"}, "b c="},
		"unrelated file":      {map[string]string{"requirements.yml": "a==1.5\n"}, "a b c="},
		"setup.py is not run": {map[string]string{"setup.py": "raise SystemExit(1)\n"}, "a b c="},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"pyproject.toml": project}
			for k, v := range tt.files {
				files[k] = v
			}
			if got := declared(mustParse(t, files, "pyproject.toml")); got != tt.want {
				t.Errorf("declared %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPyprojectWorkspace: a lockfile above the project covers it only when
// it names its directory.
func TestPyprojectWorkspace(t *testing.T) {
	const project = "[project]\nname = \"a\"\ndependencies = [\"x>=1\"]\n"
	for name, tt := range map[string]struct {
		file, lock string
		covered    bool
	}{
		"uv editable":      {"uv.lock", "version = 1\n\n[[package]]\nname = \"a\"\nsource = { editable = \"packages/a\" }\n", true},
		"uv virtual":       {"uv.lock", "[[package]]\nname = \"a\"\nsource = { virtual = \"packages/a\" }\n", true},
		"uv other member":  {"uv.lock", "version = 1\n[[package]]\nname = \"a\"\nsource = { editable = \"packages/a-b\" }\n", false},
		"uv registry":      {"uv.lock", "version = 1\n[[package]]\nname = \"a\"\nsource = { registry = \"packages/a\" }\n", false},
		"poetry directory": {"poetry.lock", "[[package]]\nname = \"a\"\n\n[package.source]\ntype = \"directory\"\nurl = \"packages/a\"\n", true},
		"poetry url":       {"poetry.lock", "[[package]]\nname = \"a\"\n\n[package.source]\ntype = \"url\"\nurl = \"packages/a\"\n", false},
		"pdm path":         {"pdm.lock", "[metadata]\n\n[[package]]\nname = \"a\"\npath = \"./packages/a\"\n", true},
		"comment":          {"uv.lock", "version = 1\n[[package]]\nname = \"x\"\n# editable = \"packages/a\"\n", false},
		"broken":           {"uv.lock", "version = 1\n[[package]]\npackages/a\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			tt.lock += "\n" + lockOf("x")
			res := mustParse(t, map[string]string{"packages/a/pyproject.toml": project, tt.file: tt.lock}, "packages/a/pyproject.toml")
			if got := len(res.Requirements) == 0; got != tt.covered {
				t.Errorf("covered = %v, want %v", got, tt.covered)
			}
			// The same lockfile deeper in the tree.
			res = mustParse(t, map[string]string{"r/packages/a/pyproject.toml": project, "r/" + tt.file: tt.lock}, "r/packages/a/pyproject.toml")
			if got := len(res.Requirements) == 0; got != tt.covered {
				t.Errorf("nested: covered = %v, want %v", got, tt.covered)
			}
			// What the lockfile does not record is reported in any case.
			res = mustParse(t, map[string]string{
				"packages/a/pyproject.toml": strings.Replace(project, "x>=1", "y==1", 1), tt.file: tt.lock,
			}, "packages/a/pyproject.toml")
			if got := declared(res); got != "y=" {
				t.Errorf("not locked: declared %q", got)
			}
		})
	}
}

func TestPyprojectSources(t *testing.T) {
	const head = "[project]\nname = \"app\"\ndependencies = [\"a==1.0\"]\n"
	for in, want := range map[string]string{
		"[tool.uv.sources]\na = { index = \"internal\" }\n":                                        "a=",
		"[tool.uv.sources]\nA = { path = \"../a\" }\n":                                             "a:path",
		"[tool.uv.sources]\na = { url = \"https://h.example/a.whl\" }\n":                           "a:url",
		"[tool.uv.sources]\na = { git = \"https://h.example/a\", marker = \"os_name == 'nt'\" }\n": "a:vcs a=",
		"[tool.uv.sources]\na = [{ git = \"https://h.example/a\" }, { index = \"i\" }]\n":          "a:vcs a=",
		"[tool.uv.sources]\nb = { path = \"../b\" }\n":                                             "a=",
		"[tool.poetry.dependencies]\na = { git = \"https://h.example/a\" }\npython = \"^3.10\"\n":  "a:vcs",
		"[tool.poetry.dependencies]\na = { source = \"internal\" }\nb = \"^1\"\n":                  "a= b",
		"[tool.pdm.dev-dependencies]\ndev = [\"-e file:///${PROJECT_ROOT}/b#egg=b\", \"d==1\"]\n":  "a= b:path d=",
		"[project.optional-dependencies]\nx = [\"app[y]\", \"d>1\"]\n":                             "a= d",
		"[tool.hatch.envs.default]\ndependencies = [\"h\"]\n":                                      "a= h",
	} {
		if got := declared(mustParse(t, map[string]string{"pyproject.toml": head + in}, "pyproject.toml")); got != want {
			t.Errorf("%s: declared %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"[project]\ndependencies = \"a\"\n":    "incompatible types",
		"[project]\ndependencies = [\"-x\"]\n": "invalid distribution name",
		"[project\n":                           "pyproject.toml",
		"[dependency-groups]\na = [1]\n":       "entry of type",
		"[tool.uv.sources]\na = 1\n":           "tool.uv.sources",
		"[tool.poetry.dependencies]\na = 1\n":  "value of type",
		"[tool.poetry.dependencies]\na = \"https://u:secret@h.example/a.whl\"\n": "invalid version constraint",
	} {
		mustFail(t, map[string]string{"pyproject.toml": in}, "pyproject.toml", want)
	}
	// A broken file is an error next to a lockfile as well.
	mustFail(t, map[string]string{"pyproject.toml": "[project\n", "uv.lock": "version = 1\n"}, "pyproject.toml", "pyproject.toml")
}

func TestPyprojectDynamic(t *testing.T) {
	const head = "[project]\nname = \"app\"\ndynamic = [\"dependencies\"]\n"
	const gap, extrasGap = "project.dependencies (dynamic):path", "project.optional-dependencies (dynamic):path"
	extras := strings.Replace(head, "dependencies", "optional-dependencies", 1)
	setuptools := func(v string) string {
		return head + "[tool.setuptools.dynamic]\ndependencies = { file = " + v + " }\n"
	}
	for name, tt := range map[string]struct {
		project string
		files   map[string]string
		want    string // "error: ..." for a failure
	}{
		"code":           {head, nil, "error: project.dependencies is dynamic"},
		"requirements":   {head, map[string]string{"requirements.txt": "a==1\n"}, gap},
		"other file":     {head, map[string]string{"requirements-dev.txt": "a==1\n"}, gap},
		"Pipfile":        {head, map[string]string{"Pipfile": ""}, gap},
		"empty lock":     {head, map[string]string{"uv.lock": "version = 1\n"}, gap},
		"uv.lock":        {head, map[string]string{"uv.lock": "[[package]]\nname = \"app\"\nsource = { editable = \".\" }\n"}, ""},
		"other project":  {head, map[string]string{"uv.lock": "[[package]]\nname = \"b\"\nsource = { editable = \"b\" }\n"}, gap},
		"poetry.lock":    {head, map[string]string{"poetry.lock": lockOf("a")}, gap},
		"pdm.lock":       {head, map[string]string{"pdm.lock": "[metadata]\ngroups = [\"default\"]\n\n" + lockOf("a")}, ""},
		"pdm.lock dev":   {head, map[string]string{"pdm.lock": "[metadata]\ngroups = [\"dev\"]\n\n" + lockOf("a")}, gap},
		"pdm extras":     {extras, map[string]string{"pdm.lock": "[metadata]\ngroups = [\"default\"]\n\n" + lockOf("a")}, extrasGap},
		"poetry no list": {head + "[tool.poetry]\nname = \"app\"\n", nil, gap},
		"poetry unused":  {"[build-system]\nbuild-backend = \"hatchling.build\"\n" + head + "[tool.poetry.dependencies]\na = \"^1\"\n", nil, "a " + gap},
		"file and lock":  {setuptools(`"base.list"`), map[string]string{"base.list": "a==1\nb\n", "uv.lock": lockOf("a")}, "b"},
		"gone, own list": {setuptools(`"base.list"`), map[string]string{"requirements.txt": "a==1\n"}, gap},
		"poetry":         {head + "[tool.poetry.dependencies]\na = \"^1\"\n", nil, "a"},
		"file":           {setuptools(`"reqs/base.list"`), map[string]string{"reqs/base.list": "a==1\n-r more.list\n", "reqs/more.list": "b\n"}, "a= b"},
		"files":          {setuptools(`["base.list", "requirements.txt"]`), map[string]string{"base.list": "a==1\n", "requirements.txt": "b\n"}, "a="},
		"missing file":   {setuptools(`"base.list"`), nil, "error: base.list"},
		"missing own":    {setuptools(`"requirements.txt"`), nil, "error: requirements.txt"},
		"outside":        {setuptools(`"../base.list"`), nil, "error: leaves the scan root"},
		"bad type":       {setuptools("1"), nil, "error: file has type"},
		"version only":   {strings.Replace(head, "dependencies", "version", 1), nil, ""},
		"extras":         {strings.Replace(head, "dependencies", "optional-dependencies", 1), nil, "error: project.optional-dependencies is dynamic"},
		"extras by file": {strings.Replace(head, "dependencies", "optional-dependencies", 1) + "[tool.setuptools.dynamic.optional-dependencies]\nx = { file = [\"x.list\"] }\n", map[string]string{"x.list": "a==1\n"}, "a="},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"pyproject.toml": tt.project}
			for k, v := range tt.files {
				files[k] = v
			}
			if want, bad := strings.CutPrefix(tt.want, "error: "); bad {
				mustFail(t, files, "pyproject.toml", want)
				return
			}
			if got := declared(mustParse(t, files, "pyproject.toml")); got != tt.want {
				t.Errorf("declared %q, want %q", got, tt.want)
			}
		})
	}
}

// TestPyprojectScopes: a package that several tables declare has the most
// important scope.
func TestPyprojectScopes(t *testing.T) {
	res := mustParse(t, map[string]string{"pyproject.toml": `[project]
dependencies = ["a==1"]
[project.optional-dependencies]
x = ["b==1", "a==1"]
[dependency-groups]
dev = ["a==1", "b==1", "c==1"]
`}, "pyproject.toml")
	for name, want := range map[string]domain.Scope{"a": domain.ScopeProd, "b": domain.ScopeOptional, "c": domain.ScopeDev} {
		p, ok := res.Graph.Package("pkg:pypi/" + name + "@1")
		if !ok || p.Scope != want || p.Relationship != domain.RelationshipDirect {
			t.Errorf("%s: %+v, want scope %s", name, p, want)
		}
	}
}

func FuzzManifest(f *testing.F) {
	addSeeds(f, "pyproject.toml")
	fuzzseed.AddBytes(f, "[project]\ndependencies = [\"a\"]\n[[tool.pdm.source]]\nname = \"pypi\"\nurl = \"https://x.invalid\"\ninclude_packages = [\"a*\", \"[\"]\n")
	fuzzseed.AddBytes(f,
		"[tool.uv.sources]\na = [{ git = \"https://u:p@h/x\", rev = \"1\" }]\n[project]\ndependencies = [\"a==1\"]\n",
		"[project]\ndynamic = [\"dependencies\"]\n[tool.setuptools.dynamic]\ndependencies = { file = \"b.txt\" }\n",
		"[[tool.uv.index]]\nname = \"x\"\nurl = \"https://u:p@h/x\"\n[tool.uv.sources]\na = { index = \"x\", marker = \"y\" }\n[project]\ndependencies = [\"a==1\"]\n",
		"[[tool.poetry.source]]\nname = \"x\"\nurl = \"https://h/x\"\n[tool.poetry.dependencies]\na = { version = \"1\", source = \"x\" }\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, pyproject, data, "b.txt", []byte("a==1\nb>=2\n"))
		// As a lockfile above the project, any input is safe to read.
		rec := &lockRecord{names: map[string]bool{}, conditional: map[string]bool{}}
		rec.read(data, ".", "packages/a")
		_ = neverApplies(markerClauses(string(data)), supportedPythons(string(data)))
	})
}

func BenchmarkPyprojectInWorkspace(b *testing.B) {
	var lock strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&lock, "[[package]]\nname = \"p%d\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n", i)
	}
	lock.WriteString("[[package]]\nname = \"a\"\nsource = { editable = \"packages/a\" }\n")
	data := []byte(lock.String())
	for b.Loop() {
		rec := &lockRecord{names: map[string]bool{}, conditional: map[string]bool{}}
		if rec.read(data, ".", "packages/a"); len(rec.names) != 5001 {
			b.Fatal("not covered")
		}
	}
}

// TestPyprojectNotLocked: a declaration that a lockfile leaves out is only
// dropped when no supported Python version needs it.
func TestPyprojectNotLocked(t *testing.T) {
	const poetryLockText = "[metadata]\nlock-version = \"2.1\"\n"
	for name, tt := range map[string]struct {
		python, dep string
		want        string
	}{
		"old python":         {">=3.10", "a==1; python_version < '3.8'", ""},
		"old full version":   {"~=3.10", "a==1; python_full_version <= '3.9.7'", ""},
		"exact old":          {"^3.10", "a==1; python_version == '2.7'", ""},
		"new python":         {">=3.8,<3.12", "a==1; python_version >= '3.12'", ""},
		"with another":       {">=3.10", "a==1; sys_platform == 'win32' and python_version < '3'", ""},
		"supported":          {">=3.8", "a==1; python_version < '3.9'", "a="},
		"same minor":         {">=3.10.5", "a==1; python_full_version < '3.10.7'", "a="},
		"future":             {">=3.10", "a==1; python_version >= '4'", "a="},
		"no lower bound":     {"", "a==1; python_version < '3'", "a="},
		"alternative python": {">=3.10 || 2.7.*", "a==1; python_version < '3'", "a="},
		"or":                 {">=3.10", "a==1; python_version < '3' or os_name == 'nt'", "a="},
		"and in a string":    {">=3.10", "a==1; os_name == \"x and python_version < '3' and y\"", "a="},
		"platform":           {">=3.10", "a>1; sys_platform == 'win32'", "a"},
		"not equal":          {">=3.10", "a==1; python_version != '3.10'", "a="},
		"no marker":          {">=3.10", "a==1", "a="},
		"impossible python":  {">=99", "a==1; python_version < '3'", "a="},
	} {
		t.Run(name, func(t *testing.T) {
			project := fmt.Sprintf("[project]\nrequires-python = %q\ndependencies = [%q]\n", tt.python, tt.dep)
			got := declared(mustParse(t, map[string]string{"pyproject.toml": project, "poetry.lock": poetryLockText}, "pyproject.toml"))
			if got != tt.want {
				t.Errorf("declared %q, want %q", got, tt.want)
			}
			// Without a lockfile the declaration is always reported.
			if got := declared(mustParse(t, map[string]string{"pyproject.toml": project}, "pyproject.toml")); got == "" {
				t.Error("not reported without a lockfile")
			}
		})
	}

	const poetry = `[tool.poetry.dependencies]
python = "^3.10"
a = { version = "1", python = "<3.8" }
b = { version = "1", python = ">=3.11" }
c = [{ version = "1", python = "<3" }, { version = "2", python = ">=3" }]
`
	if got := declared(mustParse(t, map[string]string{"pyproject.toml": poetry, "poetry.lock": poetryLockText}, "pyproject.toml")); got != "b= c=" {
		t.Errorf("poetry: declared %q", got)
	}
}

// TestPyprojectUVMetadata: uv records declarations that it did not lock
// because their marker never applies. The lockfile has the form uv writes.
func TestPyprojectUVMetadata(t *testing.T) {
	const project = `[project]
name = "app"
dependencies = ["a; sys_platform == 'win32'", "b==1; sys_platform == 'win32'", "c==1", "m", "app[x]", "App==9"]
[project.optional-dependencies]
x = ["d==1; python_version < '3'"]
[dependency-groups]
dev = ["e==1; python_version < '3'"]
[tool.uv.sources]
m = { workspace = true }
`
	const lock = `version = 1

[[package]]
name = "app"
source = { virtual = "." }
dependencies = [
    { name = "m" },
]

[package.metadata]
requires-dist = [
    { name = "a", marker = "sys_platform == 'win32'" },
    { name = "c" },
    { name = "d", marker = "python_full_version < '3' and extra == 'x'" },
]

[package.metadata.requires-dev]
dev = [{ name = "e", marker = "python_full_version < '3'" }]

[[package]]
name = "m"
source = { editable = "packages/m" }
`
	files := map[string]string{"pyproject.toml": project, "uv.lock": lock}
	if got := declared(mustParse(t, files, "pyproject.toml")); got != "b= c=" {
		t.Errorf("declared %q", got)
	}
	// The name of the project itself with a version is a dependency.
	files["uv.lock"] = "version = 1\n"
	if got := declared(mustParse(t, files, "pyproject.toml")); got != "App= a b= c= d= e= m:path" {
		t.Errorf("empty lock: declared %q", got)
	}
}

func TestLockedNames(t *testing.T) {
	for in, want := range map[string]string{
		"[[package]]\r\nname = \"a\"\r\n\r\n[[package]]\r\nname='b' # c\r\n":         "a b",
		"[[package]]\nversion = \"1\"\n[package.source]\nname = \"a\"\n":             "",
		"# [[package]]\nname = \"a\"\n":                                              "",
		"[[package]]\nname = \"a\"\nx = \"\"\"\n[[package]]\nname = \"b\"\n\"\"\"\n": "a",
		"[[package]]\n\"name\" = \"a\"\n":                                            "",
	} {
		rec := &lockRecord{names: map[string]bool{}, conditional: map[string]bool{}}
		rec.read([]byte(in), ".", ".")
		if got := strings.Join(sortedKeys(rec.names), " "); got != want {
			t.Errorf("%q: names %q, want %q", in, got, want)
		}
	}
}
