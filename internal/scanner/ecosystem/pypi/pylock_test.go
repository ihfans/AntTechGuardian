// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/fuzzseed"
)

const pylockHead = "lock-version = \"1.0\"\ncreated-by = \"test\"\n"

// pylockOf returns a pylock.toml with one wheel for each name.
func pylockOf(names ...string) string {
	var b strings.Builder
	b.WriteString(pylockHead)
	if len(names) == 0 {
		b.WriteString("packages = []\n")
	}
	for _, n := range names {
		fmt.Fprintf(&b, "[[packages]]\nname = %q\nversion = \"1\"\nwheels = [{ url = \"https://h.example/%s-1.whl\", hashes = { sha256 = \"00\" } }]\n", n, n)
	}
	return b.String()
}

func TestPylockErrors(t *testing.T) {
	const pkg = pylockHead + "[[packages]]\nname = \"a\"\nversion = \"1\"\n"
	for in, want := range map[string]string{
		"":    "unsupported lock-version",
		"x":   "pylock.toml",
		"[[p": "pylock.toml",
		strings.Replace(pylockOf("a"), "1.0", "1.1", 1): "unsupported lock-version",
		strings.Replace(pylockOf("a"), "1.0", "2.0", 1): "unsupported lock-version",
		pylockHead: "required keys",
		"lock-version = \"1.0\"\npackages = []\n": "required keys",
		pkg:                   "no source",
		pkg + "wheels = []\n": "no source",
		pkg + "wheels = [{ name = \"a.whl\" }]\n":                                            "needs a url or path",
		pkg + "directory = { path = \".\" }\nwheels = [{ url = \"https://h.example/a\" }]\n": "more than one",
		pkg + "directory = {}\n":                                                             "directory needs a path",
		pkg + "vcs = { type = \"git\", url = \"https://h.example/a\" }\n":                    "commit-id",
		pkg + "vcs = { type = \"cvs\", url = \"https://h.example/a\", commit-id = \"1\" }\n": "unknown vcs type",
		strings.Replace(pkg, "\"a\"", "\"-a\"", 1) + "sdist = { path = \"a\" }\n":            "invalid name",
	} {
		mustFail(t, one(pylock, in), pylock, want)
	}
	if res := mustParse(t, one(pylock, pylockOf()), pylock); res.Graph.Len() != 0 || len(res.Requirements) != 0 {
		t.Errorf("empty lock: %+v", res)
	}
}

// TestPylockCovers: a lockfile only stands for the declarations that it
// records, and one that cannot be read for none.
func TestPylockCovers(t *testing.T) {
	const project = "[project]\nname = \"app\"\ndependencies = [\"a>=1\", \"b\"]\n"
	const dynamic = "[project]\nname = \"app\"\ndynamic = [\"dependencies\"]\n"
	const self = "[[packages]]\nname = \"app\"\ndirectory = { path = \".\", editable = true }\n"
	const gap = "project.dependencies (dynamic):path"
	checkManifests(t, pyproject, map[string]manifestCase{
		"all":             {one(pyproject, project, pylock, pylockOf("A", "b")), ""},
		"stale":           {one(pyproject, project, pylock, pylockOf("b")), "a"},
		"empty":           {one(pyproject, project, pylock, pylockOf()), "a b"},
		"broken":          {one(pyproject, project, pylock, pylockOf("a", "b")+"[[packages]]\nname = \"c\"\n"), "a b"},
		"later version":   {one(pyproject, project, pylock, strings.Replace(pylockOf("a", "b"), "1.0", "1.1", 1)), "a b"},
		"named":           {one(pyproject, project, "pylock.dev.toml", pylockOf("a", "b")), "a b"},
		"above":           {one("x/"+pyproject, project, pyproject, project, pylock, pylockOf("a", "b")), ""},
		"dynamic":         {one(pyproject, dynamic, pylock, pylockOf("a")), gap},
		"dynamic, itself": {one(pyproject, dynamic, pylock, pylockOf("a")+self), ""},
	})
	checkManifests(t, "x/"+pyproject, map[string]manifestCase{
		"lock above": {one("x/"+pyproject, project, pylock, pylockOf("a", "b")), "a b"},
	})
}

func TestPylockRelationships(t *testing.T) {
	const project = "[project]\ndependencies = [\"a\"]\n[dependency-groups]\ndev = [\"d\"]\n"
	lock := pylockOf("a", "b", "c", "d") + "dependencies = [{ name = \"b\" }]\n"
	res := mustParse(t, one(pyproject, project, pylock, lock), pylock)
	for name, want := range map[string]struct {
		rel   domain.Relationship
		scope domain.Scope
	}{
		"a": {domain.RelationshipDirect, domain.ScopeProd},
		"b": {domain.RelationshipTransitive, domain.ScopeUnknown}, // others may need it too
		"c": {domain.RelationshipUnknown, domain.ScopeUnknown},    // nothing says who needs it
		"d": {domain.RelationshipDirect, domain.ScopeDev},
	} {
		p, ok := res.Graph.Package("pkg:pypi/" + name + "@1")
		if !ok || p.Relationship != want.rel || p.Scope != want.scope {
			t.Errorf("%s: %+v, want %+v", name, p, want)
		}
	}
	// Without a project nothing is known to be direct.
	res = mustParse(t, one(pylock, lock), pylock)
	if p, _ := res.Graph.Package("pkg:pypi/a@1"); p.Relationship != domain.RelationshipUnknown {
		t.Errorf("without a project: %+v", p)
	}
}

func TestPylockIntegrity(t *testing.T) {
	const pkg = pylockHead + "[[packages]]\nname = \"a\"\nversion = \"1\"\n"
	for in, want := range map[string]string{
		pkg + "wheels = [{ url = \"https://h.example/a.whl\", hashes = { md5 = \"1\", sha256 = \"2\" } }]\n":                           "sha256:2",
		pkg + "wheels = [{ url = \"https://h.example/a.whl\", hashes = { sha256 = \"2\" } }, { url = \"https://h.example/b.whl\" }]\n": "",
		pkg + "archive = { url = \"https://u:secret@h.example/a.zip\", hashes = { sha512 = \"3\" } }\n":                                "sha512:3",
	} {
		res := mustParse(t, one(pylock, in), pylock)
		ks := res.Graph.Keys()
		if len(ks) != 1 || strings.Contains(ks[0], "secret") {
			t.Fatalf("packages %v", ks)
		}
		p, _ := res.Graph.Package(ks[0])
		if len(p.Origins) != 1 || p.Origins[0].Integrity != want {
			t.Errorf("origins %+v, want integrity %q", p.Origins, want)
		}
	}
}

func FuzzPylock(f *testing.F) {
	addSeeds(f, "pylock.toml")
	fuzzseed.AddBytes(f, pylockOf("a", "b"),
		pylockHead+"[[packages]]\nname = \"a\"\nvcs = { type = \"git\", url = \"https://u:p@h/x\", commit-id = \"1\" }\n")
	f.Fuzz(func(t *testing.T, data []byte) {
		const project = "[project]\ndependencies = [\"a\"]\n"
		fuzzFile(t, pylock, data, pyproject, []byte(project))
		fuzzFile(t, pyproject, []byte(project), pylock, data)
	})
}
