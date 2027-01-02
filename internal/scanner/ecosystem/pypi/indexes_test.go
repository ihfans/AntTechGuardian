// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

const (
	pubURL  = "https://pypi.org/simple"
	corpURL = "https://corp.example.invalid/simple"
	exURL   = "https://extra.example.invalid/simple"
	// corpRaw is corpURL as it stands in the files.
	corpRaw = "https://u:SECRET@corp.example.invalid/simple?token=SECRET"
)

// asked lists "name registries" of the requirements that an index has.
func asked(res *domain.ParseResult) string {
	var out []string
	for _, r := range res.Requirements {
		if r.Kind == domain.RequirementRegistry {
			regs := make([]string, len(r.Registries))
			for i, u := range r.Registries {
				regs[i] = strings.NewReplacer(pubURL, "pub", corpURL, "corp", exURL, "ex").Replace(u)
				if u == "" {
					regs[i] = "?"
				}
			}
			out = append(out, r.Name+":"+strings.Join(regs, "+"))
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// declaredRefs lists "kind line" of the registries.
func declaredRefs(res *domain.ParseResult) string {
	var out []string
	for _, r := range res.Registries {
		out = append(out, fmt.Sprintf("%s:%d", r.Kind, r.Location.Line))
	}
	return strings.Join(out, " ")
}

const conf = "package_manager_config"

func TestToolIndexes(t *testing.T) {
	const (
		project = "[project]\nname = \"app\"\ndependencies = [\"a\"]\n"
		uvCorp  = "[[tool.uv.index]]\nname = \"corp\"\nurl = \"" + corpRaw + "\"\n"
		poCorp  = "[[tool.poetry.source]]\nname = \"corp\"\nurl = \"" + corpRaw + "\"\n"
		poetry  = "[tool.poetry.dependencies]\n"
		pdmCorp = "[[tool.pdm.source]]\nname = \"corp\"\nurl = \"" + corpRaw + "\"\n"
		pdmDev  = "[tool.pdm.dev-dependencies]\nt = [\"corp_A\", \"b\", \"corp.test\"]\n"
		pixi    = "[tool.pixi.pypi-options]\n"
	)
	for name, tt := range map[string]struct {
		files      map[string]string
		want, refs string
	}{
		"none":                     {one(pyproject, project), "a:", ""},
		"uv":                       {one(pyproject, project+uvCorp), "a:corp+pub", conf + ":6"},
		"uv default":               {one(pyproject, project+uvCorp+"default = true\n"), "a:corp", conf + ":6"},
		"uv explicit":              {one(pyproject, project+uvCorp+"explicit = true\n"), "a:pub", conf + ":6"},
		"uv source":                {one(pyproject, project+uvCorp+"explicit = true\n[tool.uv.sources]\nA = {index = \"corp\"}\n"), "a:corp", conf + ":6"},
		"uv source, some systems":  {one(pyproject, project+uvCorp+"explicit = true\n[tool.uv.sources]\na = [{index = \"corp\", marker = \"x\"}]\n"), "a:corp+pub", conf + ":6"},
		"uv source not defined":    {one(pyproject, project+uvCorp+"[tool.uv.sources]\na = {index = \"x\"}\n"), "a:?", conf + ":6"},
		"uv source elsewhere":      {one(pyproject, project+uvCorp+"[tool.uv.sources]\na = {git = \"https://example.invalid/a\"}\n"), "", conf + ":6"},
		"uv older options":         {one(pyproject, project+"[tool.uv]\nindex-url = \""+corpRaw+"\"\nextra-index-url = [\""+exURL+"\"]\n"), "a:ex+corp", conf + ":6 " + conf + ":5"},
		"uv no index":              {one(pyproject, project+uvCorp+"[tool.uv]\nno-index = true\n"), "a:", conf + ":6"},
		"uv directory":             {one(pyproject, project+"[tool.uv]\nfind-links = [\"./w\", \"file:///w\", \"C:\\\\w\"]\n"), "a:", ""},
		"uv find-links":            {one(pyproject, project+"[tool.uv]\nfind-links = [\""+exURL+"\"]\n"), "a:", conf + ":5"},
		"uv pip":                   {one(pyproject, project+"[tool.uv.pip]\nextra-index-url = [\""+exURL+"\"]\n"), "a:", conf + ":5"},
		"uv insecure":              {one(pyproject, project+"[tool.uv]\nallow-insecure-host = [\"h.example.invalid\"]\n"), "a:", "trusted_host:5"},
		"uv build":                 {one(pyproject, "[build-system]\nrequires = [\"b\"]\n"+uvCorp), "b:corp+pub", conf + ":5"},
		"uv.toml wins":             {one(pyproject, project+uvCorp, uvTOML, "index-url = \""+exURL+"\"\n"), "a:ex", conf + ":6"},
		"uv.toml not readable":     {one(pyproject, project+uvCorp, uvTOML, "x"), "a:", conf + ":6"},
		"uv development":           {one(pyproject, uvCorp+"[tool.uv]\ndev-dependencies = [\"a==1\"]\n"), "a:corp+pub", conf + ":3"},
		"dependency group":         {one(pyproject, uvCorp+"[dependency-groups]\ndev = [\"a\"]\n"), "a:corp+pub", conf + ":3"},
		"wrong types":              {one(pyproject, project+"[tool.uv]\nindex = 1\nextra-index-url = [1]\nfind-links = {}\nsources = {}\n"), "a:", ""},
		"index without a URL":      {one(pyproject, project+"[[tool.uv.index]]\nname = \"x\"\n"), "a:?+pub", ""},
		"poetry":                   {one(pyproject, poCorp+poetry+"a = \"^1\"\n"), "a:corp+pub", conf + ":3"},
		"poetry default":           {one(pyproject, poCorp+"priority = \"default\"\n"+poetry+"a = \"^1\"\n"), "a:corp", conf + ":3"},
		"poetry default, older":    {one(pyproject, poCorp+"default = true\n"+poetry+"a = \"^1\"\n"), "a:corp", conf + ":3"},
		"poetry explicit":          {one(pyproject, poCorp+"priority = \"explicit\"\n"+poetry+"a = \"^1\"\nb = {version = \"1\", source = \"Corp\"}\nc = {version = \"1\", source = \"x\"}\n"), "a:pub b:corp c:?", conf + ":3"},
		"poetry PyPI by name":      {one(pyproject, poCorp+poetry+"a = {version = \"1\", source = \"pypi\"}\n"), "a:pub", conf + ":3"},
		"poetry PyPI stated":       {one(pyproject, "[[tool.poetry.source]]\nname = \"PyPI\"\npriority = \"explicit\"\n"+poCorp+poetry+"a = \"1\"\n"), "a:corp", conf + ":0 " + conf + ":6"},
		"poetry 2 required":        {one(pyproject, poCorp+"[tool.poetry]\nrequires-poetry = \">=2.0\"\n"+poetry+"a = \"1\"\n"), "a:corp", conf + ":3"},
		"poetry 1 allowed":         {one(pyproject, poCorp+"[tool.poetry]\nrequires-poetry = \">=1.8\"\n"+poetry+"a = \"1\"\n"), "a:corp+pub", conf + ":3"},
		"poetry 2 lock":            {one(pyproject, poCorp+poetry+"a = \"1\"\n", poetryLock, "# This file is automatically @generated by Poetry 2.1.1 and should not be changed by hand.\n"), "a:corp", conf + ":3"},
		"poetry 2, supplemental":   {one(pyproject, poCorp+"priority = \"supplemental\"\n[tool.poetry]\nrequires-poetry = \">=2.0\"\n"+poetry+"a = \"1\"\n"), "a:corp+pub", conf + ":3"},
		"poetry, project":          {one(pyproject, project+poCorp+"priority = \"explicit\"\n"+poetry+"a = {source = \"corp\"}\n"), "a:corp", conf + ":6"},
		"pdm":                      {one(pyproject, project+pdmCorp+pdmDev), "a:corp+pub b:corp+pub corp.test:corp+pub corp_A:corp+pub", conf + ":6"},
		"pdm replaces PyPI":        {one(pyproject, project+strings.Replace(pdmCorp, "\"corp\"", "\"pypi\"", 1)), "a:corp", conf + ":6"},
		"pdm, other spelling":      {one(pyproject, project+strings.Replace(pdmCorp, "\"corp\"", "\"PyPI\"", 1)), "a:corp+pub", conf + ":6"},
		"pdm, settings of PyPI":    {one(pyproject, project+"[[tool.pdm.source]]\nname = \"pypi\"\nexclude_packages = [\"a\"]\n"+pdmCorp), "a:corp", conf + ":0 " + conf + ":9"},
		"pdm include":              {one(pyproject, pdmCorp+"include_packages = [\"Corp_*\"]\n"+pdmDev), "b:corp+pub corp.test:corp corp_A:corp", conf + ":3"},
		"pdm exclude":              {one(pyproject, pdmCorp+"exclude_packages = [\"b\", \"corp-?\"]\n"+pdmDev), "b:pub corp.test:corp+pub corp_A:pub", conf + ":3"},
		"pdm include wins":         {one(pyproject, pdmCorp+"include_packages = [\"*\"]\nexclude_packages = [\"*\"]\n"+pdmDev), "b:corp corp.test:corp corp_A:corp", conf + ":3"},
		"pdm pattern not read":     {one(pyproject, pdmCorp+"include_packages = [\"[\"]\n"+pdmDev), "b:? corp.test:? corp_A:?", conf + ":3"},
		"pdm, nothing left":        {one(pyproject, project+"[[tool.pdm.source]]\nname = \"pypi\"\nurl = \""+exURL+"\"\nexclude_packages = [\"*\"]\n"), "a:", conf + ":6"},
		"pdm, URL of the machine":  {one(pyproject, project+"[[tool.pdm.source]]\nname = \"corp\"\n"), "a:?+pub", ""},
		"pdm links":                {one(pyproject, project+"[[tool.pdm.source]]\nname = \"l\"\nurl = \""+exURL+"\"\ntype = \"find_links\"\nverify_ssl = false\n"), "a:ex+pub", conf + ":6 trusted_host:6"},
		"pdm directory":            {one(pyproject, project+"[[tool.pdm.source]]\nname = \"l\"\nurl = \"file:///${PROJECT_ROOT}/w\"\ntype = \"find_links\"\n"), "a:file:///+pub", ""},
		"pdm build":                {one(pyproject, "[build-system]\nrequires = [\"b\"]\n"+pdmCorp), "b:corp+pub", conf + ":5"},
		"pdm build, with uv":       {one(pyproject, "[build-system]\nrequires = [\"b\"]\n"+pdmCorp+uvCorp), "b:", conf + ":5"},
		"pdm and uv":               {one(pyproject, project+pdmCorp+uvCorp+pdmDev), "a: b:corp+pub corp.test:corp+pub corp_A:corp+pub", conf + ":6"},
		"pdm, wrong types":         {one(pyproject, project+"[tool.pdm]\nsource = 1\n"), "a:", ""},
		"two tools":                {one(pyproject, project+poCorp+uvCorp), "a:", conf + ":6"},
		"rye":                      {one(pyproject, project+"[[tool.rye.sources]]\nname = \"x\"\nurl = \""+corpRaw+"\"\n[tool.rye]\ndev-dependencies = [\"b\"]\n"), "a:corp+pub b:corp+pub", conf + ":6"},
		"rye default":              {one(pyproject, project+"[[tool.rye.sources]]\nname = \"default\"\nurl = \""+corpRaw+"\"\nverify-ssl = false\n"), "a:corp", conf + ":6 trusted_host:6"},
		"pixi":                     {one(pyproject, pixi+"extra-index-urls = [\""+corpRaw+"\"]\n[tool.pixi.pypi-dependencies]\na = \"*\"\nb = {version = \"*\", index = \""+exURL+"\"}\n"), "a:corp+pub b:ex", conf + ":2 " + conf + ":5"},
		"pixi.toml":                {one(pixiTOML, "[pypi-options]\nindex-url = \""+corpRaw+"\"\nfind-links = [{url = \""+exURL+"\"}, {path = \"w\"}]\n[feature.x.pypi-dependencies]\na = \"==1\"\n"), "a:corp", conf + ":2 " + conf + ":3"},
		"pixi.toml, feature":       {one(pixiTOML, "[feature.x.pypi-options]\nextra-index-urls = [\""+corpRaw+"\"]\n[pypi-dependencies]\na = \"*\"\n"), "a:corp+pub", conf + ":2"},
		"hatch":                    {one(pyproject, "[tool.hatch.envs.default.env-vars]\nPIP_EXTRA_INDEX_URL = \""+corpRaw+"\"\n[tool.hatch.envs.t]\ndependencies = [\"a\"]\n"), "a:corp+pub", conf + ":2"},
		"hatch detached":           {one(pyproject, "[tool.hatch.envs.default.env-vars]\nPIP_INDEX_URL = \""+corpRaw+"\"\n[tool.hatch.envs.t]\ndetached = true\ndependencies = [\"a\"]\n[tool.hatch.envs.u]\ntemplate = \"t\"\ndependencies = [\"b\"]\n"), "a: b:", conf + ":2"},
		"hatch, uv":                {one(hatchTOML, "[envs.t]\ninstaller = \"uv\"\ndependencies = [\"a\"]\nenv-vars = {UV_DEFAULT_INDEX = \""+corpRaw+"\", UV_INDEX = \"x="+exURL+"\"}\n"), "a:corp+ex", conf + ":4 " + conf + ":4"},
		"hatch, other installer":   {one(hatchTOML, "[envs.t]\ndependencies = [\"a\"]\nenv-vars = {UV_DEFAULT_INDEX = \""+corpRaw+"\"}\n"), "a:", conf + ":3"},
		"hatch, from the variable": {one(hatchTOML, "[envs.t]\ndependencies = [\"a\"]\nenv-vars = {PIP_INDEX_URL = \"https://{env:U}:{env:P:SECRET}@corp.example.invalid/simple\"}\n"), "a:corp", conf + ":0"},
		"hatch, template cycle":    {one(hatchTOML, "[envs.t]\ntemplate = \"u\"\ndependencies = [\"a\"]\n[envs.u]\ntemplate = \"t\"\n"), "a:", ""},
		"hatch, project":           {one(pyproject, project, hatchTOML, "[envs.default.env-vars]\nPIP_INDEX_URL = \""+corpRaw+"\"\n"), "a:corp", ""},
		"uv.toml":                  {one(uvTOML, "[[index]]\nurl = \""+corpRaw+"\"\n[extra-build-dependencies]\nx = [\"a\"]\n"), "a:corp+pub", conf + ":2"},
		"variable host":            {one(uvTOML, "index-url = \"https://${H}/simple\"\n[extra-build-dependencies]\nx = [\"a\"]\n"), "a:$", conf + ":1"},
	} {
		t.Run(name, func(t *testing.T) {
			var file string
			for _, f := range []string{pyproject, pixiTOML, hatchTOML, uvTOML} {
				if _, ok := tt.files[f]; ok {
					file = f
					break
				}
			}
			res := mustParse(t, tt.files, file)
			if got := asked(res); got != tt.want {
				t.Errorf("asked %q, want %q", got, tt.want)
			}
			if got := declaredRefs(res); got != tt.refs {
				t.Errorf("declared %q, want %q", got, tt.refs)
			}
			if s := fmt.Sprintf("%+v", res.Requirements); strings.Contains(s, "SECRET") {
				t.Errorf("a credential is in the requirements: %s", s)
			}
		})
	}
}
