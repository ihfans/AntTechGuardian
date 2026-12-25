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

func TestPyprojectSiblings(t *testing.T) {
	const project = "[project]\nname = \"app\"\ndependencies = [\"a>=1\", \"b\", \"c==1.0\"]\n"
	tests := map[string]struct {
		files map[string]string
		want  string
	}{
		"alone":               {nil, "a b c="},
		"poetry.lock":         {map[string]string{"poetry.lock": "x"}, ""},
		"uv.lock":             {map[string]string{"uv.lock": "x"}, ""},
		"pdm.lock":            {map[string]string{"pdm.lock": "x"}, ""},
		"requirements":        {map[string]string{"requirements.txt": "A==1.5\nc==1.0\n"}, "b c="},
		"other pin":           {map[string]string{"requirements.txt": "c==2.0\n"}, "a b c="},
		"broken file":         {map[string]string{"requirements.txt": "-r https://h.example/x\na==1\n"}, "a b c="},
		"Pipfile":             {map[string]string{"Pipfile": "[packages]\nb = \"*\"\n"}, "a c="},
		"Pipfile.lock":        {map[string]string{"Pipfile.lock": `{"_meta":{"pipfile-spec":6},"default":{"a":{"version":"==1.1"}}}`}, "b c="},
		"other directory":     {map[string]string{"docs/requirements.txt": "a==1.5\n"}, "a b c="},
		"lock below":          {map[string]string{"sub/uv.lock": "x"}, "a b c="},
		"unrelated file":      {map[string]string{"requirements.in": "a==1.5\n"}, "a b c="},
		"setup.py is ignored": {map[string]string{"setup.py": "raise SystemExit(1)\n"}, "a b c="},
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
		"uv editable":      {"uv.lock", "version = 1\n\n[[package]]\nname = \"a\"\nsource = { editable = \"packages/a\" }\n\n[[package]]\nname = \"x\"\n", true},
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
			res := mustParse(t, map[string]string{"packages/a/pyproject.toml": project, tt.file: tt.lock}, "packages/a/pyproject.toml")
			if got := len(res.Requirements) == 0; got != tt.covered {
				t.Errorf("covered = %v, want %v", got, tt.covered)
			}
			// The same lockfile deeper in the tree.
			res = mustParse(t, map[string]string{"r/packages/a/pyproject.toml": project, "r/" + tt.file: tt.lock}, "r/packages/a/pyproject.toml")
			if got := len(res.Requirements) == 0; got != tt.covered {
				t.Errorf("nested: covered = %v, want %v", got, tt.covered)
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
		"[tool.hatch.envs.default]\ndependencies = [\"h\"]\n":                                      "a=",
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
	setuptools := func(v string) string {
		return head + "[tool.setuptools.dynamic]\ndependencies = { file = " + v + " }\n"
	}
	for name, tt := range map[string]struct {
		project string
		files   map[string]string
		want    string // "error: ..." for a failure
	}{
		"code":           {head, nil, "error: project.dependencies is dynamic"},
		"requirements":   {head, map[string]string{"requirements.txt": "a==1\n"}, ""},
		"lockfile":       {head, map[string]string{"uv.lock": ""}, ""},
		"poetry":         {head + "[tool.poetry.dependencies]\na = \"^1\"\n", nil, "a"},
		"file":           {setuptools(`"reqs/base.in"`), map[string]string{"reqs/base.in": "a==1\n-r more.in\n", "reqs/more.in": "b\n"}, "a= b"},
		"files":          {setuptools(`["base.txt", "requirements.txt"]`), map[string]string{"base.txt": "a==1\n", "requirements.txt": "b\n"}, "a="},
		"missing file":   {setuptools(`"base.txt"`), nil, "error: base.txt"},
		"missing own":    {setuptools(`"requirements.txt"`), nil, "error: requirements.txt"},
		"outside":        {setuptools(`"../base.txt"`), nil, "error: leaves the scan root"},
		"bad type":       {setuptools("1"), nil, "error: file has type"},
		"version only":   {strings.Replace(head, "dependencies", "version", 1), nil, ""},
		"extras":         {strings.Replace(head, "dependencies", "optional-dependencies", 1), nil, "error: project.optional-dependencies is dynamic"},
		"extras by file": {strings.Replace(head, "dependencies", "optional-dependencies", 1) + "[tool.setuptools.dynamic.optional-dependencies]\nx = { file = [\"x.txt\"] }\n", map[string]string{"x.txt": "a==1\n"}, "a="},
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
	fuzzseed.AddBytes(f,
		"[tool.uv.sources]\na = [{ git = \"https://u:p@h/x\", rev = \"1\" }]\n[project]\ndependencies = [\"a==1\"]\n",
		"[project]\ndynamic = [\"dependencies\"]\n[tool.setuptools.dynamic]\ndependencies = { file = \"b.txt\" }\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzFile(t, pyproject, data, "b.txt", []byte("a==1\nb>=2\n"))
		// As a lockfile above the project, any input is safe to read.
		_ = lockListsDir(data, ".", "packages/a")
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
		if !lockListsDir(data, ".", "packages/a") {
			b.Fatal("not covered")
		}
	}
}
