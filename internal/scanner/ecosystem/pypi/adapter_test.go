// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func parseMap(t *testing.T, files map[string]string, p string) (*domain.ParseResult, error) {
	t.Helper()
	res, err := Adapter{}.Parse(context.Background(), mapFS(files), p)
	checkResult(t, res, err)
	return res, err
}

func mapFS(files map[string]string) fstest.MapFS {
	fsys := fstest.MapFS{}
	for k, v := range files {
		fsys[k] = &fstest.MapFile{Data: []byte(v)}
	}
	return fsys
}

func mustParse(t *testing.T, files map[string]string, p string) *domain.ParseResult {
	t.Helper()
	res, err := parseMap(t, files, p)
	if err != nil {
		t.Fatalf("parse %s: %v", p, err)
	}
	return res
}

func mustFail(t *testing.T, files map[string]string, p, want string) {
	t.Helper()
	_, err := parseMap(t, files, p)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("parse %s: err = %v, want it to contain %q", p, err, want)
	}
}

func keys(res *domain.ParseResult) string { return strings.Join(res.Graph.Keys(), " ") }

func TestHandles(t *testing.T) {
	for p, want := range map[string]bool{
		"requirements.txt": true, "a/requirements-dev.txt": true, "requirements_test.txt": true,
		"poetry.lock": true, "x/uv.lock": true, "Pipfile": true, "Pipfile.lock": true, "pdm.lock": true,
		"requirements.in": true, "dev-requirements.txt": true, "requirements/prod.txt": true, "prod.txt": true, "constraints.txt": true, "deps/prod.in": true, "CMakeLists.txt": false, "MANIFEST.in": false, "prod.lock": false, "tox.ini": true, "noxfile.py": true, "pixi.lock": true, "a/hatch.toml": true, "pixi.toml": true, "uv.toml": true, "tox.toml": true, "requirements.lock": true, "requirements/yarn.lock": false, "pyproject.toml": true,
		"pipfile.lock": false, "requirements.txt.bak": false, "setup.py": true, "a/setup.cfg": true,
		"pylock.toml": true, "a/pylock.dev.toml": true, "Pylock.toml": false, "pylock.txt": true,
	} {
		if got := (Adapter{}).Handles(p); got != want {
			t.Errorf("Handles(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestNormalization(t *testing.T) {
	if got := purl("Zope.Interface__x", "5.4", nil); got != "pkg:pypi/zope-interface-x@5.4" {
		t.Errorf("purl = %s", got)
	}
	if got := normalizeVersion("1.0-BETA.1"); got != "1.0b1" {
		t.Errorf("normalizeVersion = %s", got)
	}
	if got := normalizeVersion("2024.custom"); got != "2024.custom" {
		t.Errorf("legacy version changed: %s", got)
	}
	for in, want := range map[string]string{
		"https://user:pass@h.example/x?token=1#egg=a": "https://h.example/x#egg=a",
		"git+https://tok@h.example/r.git@v1":          "git+https://h.example/r.git@v1",
		"https://https://user:pass@h.example/x":       "https://https:/...@h.example/x",
		"a==https://h.example/x?token=1#egg=a":        "a==https://h.example/x#egg=a",
		"./local/path":                                "./local/path",
		"https://h.example/simple":                    "https://h.example/simple",
	} {
		if got := stripCredentials(in); got != want {
			t.Errorf("stripCredentials(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPEP508(t *testing.T) {
	r, err := parsePEP508(`Requests [Socks , http2] (>=2.8.1, ==2.8.*) ; python_version < "2.7"`)
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "Requests" || strings.Join(r.Extras, ",") != "Socks,http2" || r.Specifier != ">=2.8.1, ==2.8.*" || r.Marker != `python_version < "2.7"` {
		t.Errorf("parsed %+v", r)
	}
	r, err = parsePEP508("pip @ https://example.invalid/pip.zip ; os_name == 'nt'")
	if err != nil || r.URL != "https://example.invalid/pip.zip" || r.Marker != "os_name == 'nt'" {
		t.Errorf("url form: %+v %v", r, err)
	}
	for _, bad := range []string{"", "-bad", "a[", "a >=x", "a ==1 extra", "a ;", "a @", "a @ u extra", "a (>=1"} {
		if _, err := parsePEP508(bad); err == nil {
			t.Errorf("parsePEP508(%q) succeeded", bad)
		}
	}
	for spec, want := range map[string]string{"==1.0": "1.0", "== 1.0.0, >=1": "1.0.0", "===foo": "foo", "==1.*": "", ">=1": "", "==1,==2": "", "==1.0,<1": ""} {
		r, err := parsePEP508("a" + spec)
		if err != nil {
			t.Fatalf("%s: %v", spec, err)
		}
		got, _ := pinnedVersion(r.Set)
		if got != want {
			t.Errorf("pinnedVersion(%s) = %q, want %q", spec, got, want)
		}
	}
}

func TestJoinLines(t *testing.T) {
	got := joinLines("a==1 \\\n  --hash=sha256:00\nb \\\n# comment ends it\nc\\")
	want := []logicalLine{{1, "a==1   --hash=sha256:00"}, {3, "b  # comment ends it"}, {5, "c"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestRequirementsIncludes(t *testing.T) {
	files := map[string]string{
		"requirements.txt":       "-rsub/requirements-a.txt\n--requirement=sub/b.txt\n--constraint c.txt\nz\nzz>=2\n",
		"sub/requirements-a.txt": "-r ../requirements.txt\na==1.0\n",
		"sub/b.txt":              "b==2.0 # trailing comment\n",
		"c.txt":                  "z==3.0\nzz==1.0\nnot-required==9\n",
	}
	res := mustParse(t, files, "requirements.txt")
	if got := keys(res); got != "pkg:pypi/a@1.0 pkg:pypi/b@2.0 pkg:pypi/z@3.0" {
		t.Errorf("packages = %s", got)
	}
	// zz>=2 is not pinned by the constraint zz==1.0, which it excludes.
	unresolved := 0
	for _, r := range res.Requirements {
		if !r.Resolved() {
			unresolved++
			if r.Name != "zz" {
				t.Errorf("unexpected unresolved %+v", r)
			}
		}
	}
	if unresolved != 1 {
		t.Errorf("unresolved = %d", unresolved)
	}
	p, _ := res.Graph.Package("pkg:pypi/b@2.0")
	if p.Locations[0] != (domain.Location{Path: "sub/b.txt", Line: 1}) || p.Relationship != domain.RelationshipDirect {
		t.Errorf("b = %+v", p)
	}
}

func TestRequirementsErrors(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"missing include":  {"-r nope.txt\n", "nope.txt"},
		"url include":      {"-r https://example.invalid/r.txt\n", "never fetched"},
		"absolute include": {"-r /etc/r.txt\n", "not a relative path"},
		"escape include":   {"-r ../../r.txt\n", "leaves the scan root"},
		"env include":      {"-r ${DIR}/r.txt\n", "environment variable"},
		"unknown option":   {"--frobnicate\n", "unsupported option"},
		"bad hash":         {"a==1 --hash=sha256:xyz\n", "invalid hash"},
		"hash alone":       {"--hash=sha256:00\n", "must follow a requirement"},
		"bad specifier":    {"a>=one\n", "invalid version specifier"},
		"missing value":    {"-r\n", "needs a value"},
		"flag with value":  {"--pre=1\n", "takes no value"},
	} {
		t.Run(name, func(t *testing.T) {
			mustFail(t, map[string]string{"d/requirements.txt": tc.body}, "d/requirements.txt", tc.want)
		})
	}
}

func TestRequirementsIncludeLimits(t *testing.T) {
	files := map[string]string{}
	for i := range maxIncludeDepth + 2 {
		files["r"+string(rune('a'+i))+".txt"] = "-r r" + string(rune('a'+i+1)) + ".txt\n"
	}
	files["requirements.txt"] = "-r ra.txt\n"
	mustFail(t, files, "requirements.txt", "nested deeper")
}

func TestRequirementsVia(t *testing.T) {
	body := `flask==3.0.0
    # via -r requirements.in
jinja2==3.1.2
    # via flask
markupsafe==2.1.3
    # via
    #   jinja2
    #   werkzeug
werkzeug==3.0.0  # via flask
myproj-dep==1.0
    # via my-project (pyproject.toml)
`
	res := mustParse(t, map[string]string{"requirements.txt": body}, "requirements.txt")
	if got := strings.Join(res.Graph.Roots(), " "); got != "pkg:pypi/flask@3.0.0 pkg:pypi/myproj-dep@1.0" {
		t.Errorf("roots = %s", got)
	}
	if got := strings.Join(res.Graph.Dependents("pkg:pypi/markupsafe@2.1.3"), " "); got != "pkg:pypi/jinja2@3.1.2 pkg:pypi/werkzeug@3.0.0" {
		t.Errorf("markupsafe dependents = %s", got)
	}
	if p, _ := res.Graph.Package("pkg:pypi/jinja2@3.1.2"); p.Relationship != domain.RelationshipTransitive {
		t.Errorf("jinja2 = %s", p.Relationship)
	}
}

func TestRequirementsDirectReferences(t *testing.T) {
	body := "-e git+ssh://git@example.invalid/o/r.git@abc#egg=Thing[x]\n" +
		"-e .[dev]\n" +
		"other @ file:///tmp/other.whl\n" +
		"https://example.invalid/pkg-1.0.zip#egg=pkg ; python_version>'3'\n"
	res := mustParse(t, map[string]string{"requirements.txt": body}, "requirements.txt")
	if res.Graph.Len() != 0 || len(res.Requirements) != 4 {
		t.Fatalf("got %d packages, requirements %+v", res.Graph.Len(), res.Requirements)
	}
	r := res.Requirements
	if r[0].Name != "Thing" || r[0].Kind != domain.RequirementVCS || !r[0].Editable || strings.Contains(r[0].Source, "ssh://git@") || strings.Join(r[0].Extras, ",") != "x" {
		t.Errorf("vcs = %+v", r[0])
	}
	if r[1].Kind != domain.RequirementPath || r[1].Source != "." || strings.Join(r[1].Extras, ",") != "dev" {
		t.Errorf("path = %+v", r[1])
	}
	if r[2].Name != "other" || r[2].Kind != domain.RequirementPath {
		t.Errorf("file url = %+v", r[2])
	}
	if r[3].Name != "pkg" || r[3].Kind != domain.RequirementURL || r[3].Marker != "python_version>'3'" {
		t.Errorf("url = %+v", r[3])
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fsys := fstest.MapFS{"requirements.txt": {Data: []byte("a==1\n")}}
	if _, err := (Adapter{}).Parse(ctx, fsys, "requirements.txt"); err == nil {
		t.Error("parse with a cancelled context succeeded")
	}
}

const poetryHead = "[metadata]\nlock-version = \"2.1\"\n\n"

func TestPoetry(t *testing.T) {
	lock := poetryHead + `[[package]]
name = "a"
version = "1.0"
groups = ["main"]

[package.dependencies]
b = [
    {version = ">=2", markers = "python_version >= '3.10'"},
    {version = "<2", markers = "python_version < '3.10'"},
]

[[package]]
name = "b"
version = "1.5"
groups = ["main"]

[[package]]
name = "b"
version = "2.5"
groups = ["main"]
`
	// Without a pyproject.toml, the relationship stays unknown.
	res := mustParse(t, map[string]string{"poetry.lock": lock}, "poetry.lock")
	if len(res.Graph.Roots()) != 0 {
		t.Errorf("roots without pyproject: %v", res.Graph.Roots())
	}
	if p, _ := res.Graph.Package("pkg:pypi/a@1.0"); p.Relationship != domain.RelationshipUnknown || p.Scope != domain.ScopeProd {
		t.Errorf("a = %+v", p)
	}
	if got := strings.Join(res.Graph.Dependencies("pkg:pypi/a@1.0"), " "); got != "pkg:pypi/b@1.5 pkg:pypi/b@2.5" {
		t.Errorf("a deps = %s", got)
	}
	mustFail(t, map[string]string{"poetry.lock": "[metadata]\nlock-version = \"3.0\"\n"}, "poetry.lock", "unsupported lock-version")
	mustFail(t, map[string]string{"poetry.lock": "[[package]]\nname = \"a\"\nversion = \"1\"\n"}, "poetry.lock", "unsupported lock-version")
	mustFail(t, map[string]string{"poetry.lock": poetryHead + "[[package]]\nname = \"a\"\n"}, "poetry.lock", "no version")
	mustFail(t, map[string]string{"poetry.lock": poetryHead + "[[package]]\nname = \"a\"\nversion = \"1\"\n[package.source]\ntype = \"svn\"\n"}, "poetry.lock", "unknown source type")
	mustFail(t, map[string]string{"poetry.lock": "[[package]\n"}, "poetry.lock", "poetry.lock")
	mustFail(t, map[string]string{"poetry.lock": lock, "pyproject.toml": "[project]\ndependencies = [\"-x\"]\n"}, "poetry.lock", "invalid distribution name")
}

func TestUVErrors(t *testing.T) {
	base := "version = 1\n[[package]]\nname = \"app\"\nversion = \"0.1\"\nsource = { virtual = \".\" }\n"
	mustFail(t, map[string]string{"uv.lock": base + "dependencies = [{ name = \"missing\" }]\n"}, "uv.lock", "not in the lockfile")
	two := "[[package]]\nname = \"x\"\nversion = \"1\"\nsource = { registry = \"https://pypi.org/simple\" }\n" +
		"[[package]]\nname = \"x\"\nversion = \"2\"\nsource = { registry = \"https://pypi.org/simple\" }\n"
	mustFail(t, map[string]string{"uv.lock": base + "dependencies = [{ name = \"x\" }]\n" + two}, "uv.lock", "matches 2 packages")
	mustFail(t, map[string]string{"uv.lock": "version = 1\n[[package]]\nname = \"x\"\nversion = \"1\"\n"}, "uv.lock", "no source")
	mustFail(t, map[string]string{"uv.lock": "requires-python = \">=3\"\n"}, "uv.lock", "unsupported lockfile version 0")
	res := mustParse(t, map[string]string{"uv.lock": base + "dependencies = [{ name = \"x\", version = \"2\" }]\n" + two}, "uv.lock")
	if got := strings.Join(res.Graph.Roots(), " "); got != "pkg:pypi/x@2" {
		t.Errorf("roots = %s", got)
	}
}

func TestPDM(t *testing.T) {
	mustFail(t, map[string]string{"pdm.lock": "[metadata]\nlock_version = \"5.0\"\n"}, "pdm.lock", "unsupported lock_version")
	mustFail(t, map[string]string{"pdm.lock": "[metadata]\nlock_version = \"4.5.0\"\n[[package]]\nname = \"a\"\nversion = \"1\"\ndependencies = [\"b>=x\"]\n"}, "pdm.lock", "invalid version specifier")
	// Without a pyproject.toml, non-default groups have an unknown scope.
	res := mustParse(t, map[string]string{"pdm.lock": "[metadata]\nlock_version = \"4.5.0\"\n[[package]]\nname = \"a\"\nversion = \"1\"\ngroups = [\"test\"]\n"}, "pdm.lock")
	if p, _ := res.Graph.Package("pkg:pypi/a@1"); p.Scope != domain.ScopeUnknown || p.Relationship != domain.RelationshipUnknown {
		t.Errorf("a = %+v", p)
	}
}

func TestPipfileLockErrors(t *testing.T) {
	mustFail(t, map[string]string{"Pipfile.lock": `{"default": {}}`}, "Pipfile.lock", "missing _meta")
	mustFail(t, map[string]string{"Pipfile.lock": `{"_meta": {"pipfile-spec": 5}}`}, "Pipfile.lock", "unsupported pipfile-spec")
	mustFail(t, map[string]string{"Pipfile.lock": `{"_meta": {"pipfile-spec": 6}, "default": {"a": {"version": ">=1"}}}`}, "Pipfile.lock", "no pinned version")
	mustFail(t, map[string]string{"Pipfile.lock": `{"_meta": {"pipfile-spec": 6}} {}`}, "Pipfile.lock", "trailing data")
	mustFail(t, map[string]string{"Pipfile.lock": `{"_meta": {"pipfile-spec": 6}}`, "Pipfile": "[packages\n"}, "Pipfile.lock", "Pipfile")
	// Without a Pipfile the relationship is unknown.
	res := mustParse(t, map[string]string{"Pipfile.lock": `{"_meta": {"pipfile-spec": 6}, "default": {"a": {"version": "==1.0"}}}`}, "Pipfile.lock")
	if p, _ := res.Graph.Package("pkg:pypi/a@1.0"); p.Relationship != domain.RelationshipUnknown || p.Scope != domain.ScopeProd {
		t.Errorf("a = %+v", p)
	}
}

// TestPipfileNextToLock: only what the lockfile records is left out, so a
// stale lockfile cannot hide a declaration.
func TestPipfileNextToLock(t *testing.T) {
	const manifest = "[packages]\nDjango_X = \"==1.0\"\nb = \"==2.0\"\nc = \"*\"\n[dev-packages]\nd = \"==3.0\"\n"
	lock := `{"_meta":{"pipfile-spec":6},"default":{"django-x":{"version":"==1.0"}},"develop":{"d":{"version":"==3.0"}}}`
	res := mustParse(t, map[string]string{"Pipfile": manifest, "Pipfile.lock": lock}, "Pipfile")
	if res.Graph.Len() != 1 || len(res.Requirements) != 2 {
		t.Errorf("got %d packages and %d requirements, want b as a package and b and c as requirements", res.Graph.Len(), len(res.Requirements))
	}
	// A lockfile that records nothing hides nothing.
	res = mustParse(t, map[string]string{"Pipfile": manifest, "Pipfile.lock": "{}"}, "Pipfile")
	if res.Graph.Len() != 3 || len(res.Requirements) != 4 {
		t.Errorf("empty lockfile: got %d packages and %d requirements, want 3 and 4", res.Graph.Len(), len(res.Requirements))
	}
	mustFail(t, map[string]string{"Pipfile": "[packages]\na = \">=x\"\n"}, "Pipfile", "invalid version specifier")
	mustFail(t, map[string]string{"Pipfile": "[packages]\na = 1\n"}, "Pipfile", "value of type")
}
