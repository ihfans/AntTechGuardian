// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

type manifestCase struct {
	files map[string]string
	want  string // "error: ..." for a failure
}

func checkManifests(t *testing.T, file string, cases map[string]manifestCase) {
	t.Helper()
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			if want, bad := strings.CutPrefix(tt.want, "error: "); bad {
				mustFail(t, tt.files, file, want)
				return
			}
			if got := declared(mustParse(t, tt.files, file)); got != tt.want {
				t.Errorf("declared %q, want %q", got, tt.want)
			}
		})
	}
}

func one(file, content string, more ...string) map[string]string {
	files := map[string]string{file: content}
	for i := 0; i+1 < len(more); i += 2 {
		files[more[i]] = more[i+1]
	}
	return files
}

// TestBuildRequires: no lockfile or requirements file of the project says
// which version a build installs.
func TestBuildRequires(t *testing.T) {
	const build = "[build-system]\nrequires = [\"b>=1\", \"c==2.0\"]\n"
	checkManifests(t, pyproject, map[string]manifestCase{
		"alone":              {one(pyproject, build), "b c="},
		"next to uv.lock":    {one(pyproject, build, uvLock, lockOf("b", "c")), "b c="},
		"next to pylock":     {one(pyproject, build, pylock, pylockOf("b", "c")), "b c="},
		"requirements":       {one(pyproject, build, "requirements.txt", "b==1.5\n"), "b c="},
		"project needs same": {one(pyproject, build+"[project]\ndependencies = [\"b\"]\n", uvLock, lockOf("b")), "b c="},
		"both unlocked":      {one(pyproject, build+"[project]\ndependencies = [\"b\"]\n"), "b b c="},
		"uv source":          {one(pyproject, build+"[tool.uv.sources]\nb = { git = \"https://h.example/b\" }\n"), "b:vcs c="},
		"poetry source":      {one(pyproject, build+"[tool.poetry.dependencies]\nb = { path = \"../b\" }\n"), "b b:path c="},
		"url":                {one(pyproject, "[build-system]\nrequires = [\"b @ https://h.example/b.whl\"]\n"), "b:url"},
		"itself":             {one(pyproject, "[build-system]\nrequires = [\"app\"]\n[project]\nname = \"App\"\n"), ""},
		"itself, a release":  {one(pyproject, "[build-system]\nrequires = [\"app==1.0\"]\n[project]\nname = \"App\"\n"), "app="},
		"none":               {one(pyproject, "[build-system]\nrequires = []\n"), ""},
		"invalid":            {one(pyproject, "[build-system]\nrequires = [\"-x\"]\n"), "error: build-system.requires"},
		"wrong type":         {one(pyproject, "[build-system]\nrequires = \"b\"\n"), "error: incompatible types"},
	})
	res := mustParse(t, one(pyproject, build), pyproject)
	for _, r := range res.Requirements {
		if r.Scope != domain.ScopeProd {
			t.Errorf("%s: scope %q", r.Name, r.Scope)
		}
	}
}

func TestHatchEnvironments(t *testing.T) {
	checkManifests(t, pyproject, map[string]manifestCase{
		"lists":            {one(pyproject, "[tool.hatch.envs.test]\ndependencies = [\"a==1\"]\nextra-dependencies = [\"b\"]\n"), "a= b"},
		"next to uv.lock":  {one(pyproject, "[tool.hatch.envs.test]\ndependencies = [\"a\"]\n", uvLock, lockOf("a")), "a"},
		"plugins":          {one(pyproject, "[tool.hatch.env]\nrequires = [\"a\"]\n"), "a"},
		"build":            {one(pyproject, "[tool.hatch.build]\ndependencies = [\"a\"]\n[tool.hatch.build.hooks.x]\ndependencies = [\"b\"]\n[tool.hatch.build.targets.wheel]\ndependencies = [\"c\"]\n[tool.hatch.build.targets.wheel.hooks.y]\ndependencies = [\"d\"]\n"), "a b c d"},
		"template version": {one(pyproject, "[tool.hatch.envs.t]\ndependencies = [\"a=={matrix:v}\"]\n"), "a"},
		"template url":     {one(pyproject, "[tool.hatch.envs.t]\ndependencies = [\"a @ {root:uri}/a\"]\n"), "a:path"},
		"template name":    {one(pyproject, "[tool.hatch.envs.t]\ndependencies = [\"{env:DEP}\"]\n"), "{env:DEP}:path"},
		"overrides": {one(pyproject, "[tool.hatch.envs.t.overrides]\nmatrix.v.dependencies = [\"a\", { value = \"b==1\", if = [\"1\"] }]\n"+
			"platform.linux.extra-dependencies = [\"c\"]\nenv.CI.set-dependencies = [\"d\"]\nname.x.scripts = [\"run\"]\n"), "a b= c d"},
		"path source":         {one(pyproject, "[tool.hatch.envs.t.sources]\na = \"../a\"\n"), "a:path"},
		"self":                {one(pyproject, "[project]\nname = \"app\"\n[tool.hatch.envs.t]\ndependencies = [\"app[x]\"]\n"), ""},
		"scripts only":        {one(pyproject, "[tool.hatch.envs.t.scripts]\ndependencies = \"pip list\"\n"), ""},
		"not a list":          {one(pyproject, "[tool.hatch.envs.t]\ndependencies = \"a\"\n"), "error: tool.hatch.envs.t.dependencies is not a list"},
		"not a text":          {one(pyproject, "[tool.hatch.envs.t]\ndependencies = [1]\n"), "error: entry of type"},
		"override, no value":  {one(pyproject, "[tool.hatch.envs.t.overrides]\nmatrix.v.dependencies = [{ if = [\"1\"] }]\n"), "error: entry of type"},
		"invalid requirement": {one(pyproject, "[tool.hatch.envs.t]\ndependencies = [\"-x\"]\n"), "error: tool.hatch.envs.t.dependencies"},
		"not a table":         {one(pyproject, "[tool]\nhatch = 1\n"), "error: tool.hatch is not a table"},
		"invalid source":      {one(pyproject, "[tool.hatch.envs.t.sources]\na = 1\n"), "error: invalid entry"},
	})
	// Credentials do not reach the result.
	res := mustParse(t, one(pyproject, "[tool.hatch.envs.t]\ndependencies = [\"{env:X} @ https://u:secret@h.example/a\"]\n"), pyproject)
	if len(res.Requirements) != 1 || strings.Contains(res.Requirements[0].Source, "secret") {
		t.Errorf("requirements %+v", res.Requirements)
	}
}

func TestHatchRequirementsFiles(t *testing.T) {
	const gap = "project.dependencies (dynamic):path"
	const head = "[build-system]\nrequires = []\nbuild-backend = \"hatchling.build\"\n[project]\nname = \"app\"\ndynamic = [\"dependencies\"]\n"
	const hook = head + "[tool.hatch.metadata.hooks.requirements_txt]\n"
	checkManifests(t, pyproject, map[string]manifestCase{
		"files":            {one(pyproject, hook+"files = [\"base.list\"]\n", "base.list", "a==1\nb\n"), "a= b"},
		"filename":         {one(pyproject, hook+"filename = \"base.list\"\n", "base.list", "a==1\n"), "a="},
		"default":          {one(pyproject, hook, "requirements.txt", "a==1\n"), ""}, // reported by that file
		"default missing":  {one(pyproject, hook), "error: requirements.txt"},
		"missing":          {one(pyproject, hook+"files = [\"base.list\"]\n"), "error: base.list"},
		"missing, own":     {one(pyproject, hook+"files = [\"base.list\"]\n", "requirements.txt", "a\n"), gap},
		"outside":          {one(pyproject, hook+"files = [\"../base.list\"]\n"), "error: leaves the scan root"},
		"wrong type":       {one(pyproject, hook+"files = [1]\n"), "error: requirements_txt.files has an entry"},
		"wrong filename":   {one(pyproject, hook+"filename = 1\n"), "error: filename is not a text"},
		"custom hook":      {one(pyproject, head+"[tool.hatch.metadata.hooks.custom]\n"), "error: project.dependencies is dynamic"},
		"custom as well":   {one(pyproject, head+"[tool.hatch.metadata.hooks.custom]\n[tool.hatch.metadata.hooks.requirements_txt]\nfiles = [\"base.list\"]\n", "base.list", "a==1\n"), "error: project.dependencies is dynamic"},
		"other backend":    {one(pyproject, strings.Replace(hook, "hatchling.build", "setuptools.build_meta", 1)+"files = [\"base.list\"]\n", "base.list", "a==1\n"), "error: project.dependencies is dynamic"},
		"setuptools table": {one(pyproject, head+"[tool.setuptools.dynamic]\ndependencies = { file = \"base.list\" }\n", "base.list", "a==1\n"), "error: project.dependencies is dynamic"},
		"extras": {one(pyproject, strings.ReplaceAll(hook, "\"dependencies\"", "\"optional-dependencies\"")+"[tool.hatch.metadata.hooks.requirements_txt.optional-dependencies]\nx = [\"x.list\"]\n",
			"x.list", "a==1\n"), "a="},
	})
}

func TestPixi(t *testing.T) {
	checkManifests(t, pyproject, map[string]manifestCase{
		"pypi": {one(pyproject, "[tool.pixi.pypi-dependencies]\na = \"==1.0\"\nb = \"*\"\nc = { version = \">=1\", extras = [\"x\"] }\nd = { path = \".\", editable = true }\ne = { git = \"https://h.example/e\" }\n"),
			"a= b c d:path e:vcs"},
		"itself":     {one(pyproject, "[project]\nname = \"app\"\n[tool.pixi.pypi-dependencies]\napp = { path = \".\", editable = true }\n"), ""},
		"uv.lock":    {one(pyproject, "[tool.pixi.pypi-dependencies]\na = \"*\"\n", uvLock, lockOf("a")), "a"},
		"feature":    {one(pyproject, "[tool.pixi.feature.x.pypi-dependencies]\na = \"*\"\n[tool.pixi.feature.x.target.linux-64.pypi-dependencies]\nb = \"*\"\n"), "a b"},
		"target":     {one(pyproject, "[tool.pixi.target.win-64.pypi-dependencies]\na = \"*\"\n"), "a"},
		"short form": {one(pyproject, "[tool.pixi.environments]\ndefault = [\"x\"]\ntest = { features = [\"x\"] }\n"), ""},
		"conda": {one(pyproject, "[tool.pixi.dependencies]\npython = \"3.12.*\"\nnumpy = \"*\"\n[tool.pixi.feature.x.dependencies]\nz = \"*\"\n"),
			"tool.pixi.dependencies (conda): numpy, python:path tool.pixi.feature.x.dependencies (conda): z:path"},
		"package": {one(pyproject, "[tool.pixi.package.build]\nbackend = { name = \"pixi-build-python\", version = \"*\" }\n[tool.pixi.package.run-dependencies]\nz = \"*\"\n"),
			"tool.pixi.package.build.backend (conda): pixi-build-python:path tool.pixi.package.run-dependencies (conda): z:path"},
		"wrong type":   {one(pyproject, "[tool.pixi.pypi-dependencies]\na = 1\n"), "error: value of type"},
		"wrong table":  {one(pyproject, "[tool.pixi]\npypi-dependencies = [\"a\"]\n"), "error: tool.pixi.pypi-dependencies is not a table"},
		"wrong name":   {one(pyproject, "[tool.pixi.pypi-dependencies]\n\"-a\" = \"*\"\n"), "error: invalid name"},
		"wrong target": {one(pyproject, "[tool.pixi.target.x]\ndependencies = 1\n"), "error: tool.pixi.target.x.dependencies is not a table"},
	})
	// A conda package never has a name that is compared with PyPI, and a
	// long list is cut with the number of the others.
	var many strings.Builder
	many.WriteString("[tool.pixi.dependencies]\n")
	for _, a := range "abcde" {
		for _, b := range "abcde" {
			many.WriteString(string(a) + string(b) + " = \"==1.0\"\n")
		}
	}
	res := mustParse(t, one(pyproject, many.String()), pyproject)
	if res.Graph.Len() != 0 || len(res.Requirements) != 1 {
		t.Fatalf("%d packages, requirements %+v", res.Graph.Len(), res.Requirements)
	}
	if r := res.Requirements[0]; r.Name != "" || !strings.HasSuffix(r.Source, "de and 5 more") {
		t.Errorf("requirement %+v", r)
	}
}

func TestRye(t *testing.T) {
	checkManifests(t, pyproject, map[string]manifestCase{
		"list":       {one(pyproject, "[tool.rye]\ndev-dependencies = [\"a==1\", \"b>=2\"]\n"), "a= b"},
		"wrong type": {one(pyproject, "[tool.rye]\ndev-dependencies = { a = \"1\" }\n"), "error: tool.rye.dev-dependencies is not a list"},
	})
}
