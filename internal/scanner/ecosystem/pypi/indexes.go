// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// The package indexes that the tables of uv, Poetry, PDM, Pixi, Hatch and
// Rye declare are used in two ways. Each is reported as a registry that a
// configuration file names, whatever it is for. And a dependency that no
// lockfile records gets the indexes that its tool asks for it, as
// [domain.RegistryURL] keeps them.

// pypiIndex is what these tools ask unless the project replaces it.
const pypiIndex = "https://pypi.org/simple"

// indexes are the package indexes that one tool declares.
type indexes struct {
	declared bool
	// asked holds the indexes for a dependency that names none. An empty
	// text stands for one that is not known.
	asked  []string
	byName map[string][]string // by name in lower case
	// named holds the indexes that dependencies select, by normalized name.
	named map[string][]string
	// pick returns the indexes for a dependency by its normalized name, for a
	// tool whose indexes select the packages.
	pick func(name string) []string
}

func (x *indexes) add(name, url string, everywhere bool) {
	x.declared = true
	u := domain.RegistryURL(url)
	if everywhere {
		x.asked = append(x.asked, u)
	}
	if name != "" {
		if x.byName == nil {
			x.byName = map[string][]string{}
		}
		name = strings.ToLower(name)
		x.byName[name] = append(x.byName[name], u)
	}
}

// selected returns the index with a name, or one that is not known when the
// file does not define it once.
func (x *indexes) selected(name string) []string {
	if urls := x.byName[strings.ToLower(name)]; len(urls) == 1 {
		return slices.Clone(urls)
	}
	return []string{""}
}

// choose records the indexes that the entries ts of a dependency choose with
// key. An entry for some environments only leaves the others to the rest.
func (x *indexes) choose(name, key string, ts []map[string]any) {
	var urls []string
	rest := false
	for _, t := range ts {
		s, isElsewhere := tableSource(t)
		index, _ := t[key].(string)
		switch {
		case index != "":
			urls = append(urls, x.selected(index)...)
		case !isElsewhere:
			return // from any index
		}
		rest = rest || s.conditional
	}
	if len(urls) == 0 {
		return
	}
	if rest {
		urls = append(urls, x.asked...)
	}
	if x.named == nil {
		x.named = map[string][]string{}
	}
	x.named[normalizeName(name)] = append(x.named[normalizeName(name)], urls...)
}

// of returns the indexes that are asked for a dependency, or nothing when the
// project declares none: the settings of the machine then decide.
func (x *indexes) of(name string) []string {
	if x == nil || !x.declared {
		return nil
	}
	if x.pick != nil {
		return x.pick(normalizeName(name))
	}
	if urls, ok := x.named[normalizeName(name)]; ok {
		return slices.Clone(urls)
	}
	return slices.Clone(x.asked)
}

// onlyIndexes returns the one that declares something, nil when there is
// none or more: which tool installs the project is then not known.
func onlyIndexes(all ...*indexes) *indexes {
	var out *indexes
	for _, x := range all {
		if x == nil || !x.declared {
			continue
		}
		if out != nil {
			return nil
		}
		out = x
	}
	return out
}

// indexRefs collects the declarations of one file.
type indexRefs struct {
	path string
	data []byte
	refs []domain.RegistryRef
	seen map[string]bool
}

// maxIndexLines bounds the declarations whose line is looked up.
const maxIndexLines = 1000

func (r *indexRefs) add(kind domain.RegistryKind, value string) {
	value = strings.TrimSpace(value)
	if key := string(kind) + " " + value; value == "" || r.seen[key] {
		return
	} else if r.seen == nil {
		r.seen = map[string]bool{key: true}
	} else {
		r.seen[key] = true
	}
	loc := domain.Location{Path: r.path}
	if len(r.refs) < maxIndexLines {
		for _, s := range []string{`"` + value + `"`, `'` + value + `'`, value} {
			if at := bytes.Index(r.data, []byte(s)); at >= 0 {
				loc.Line = 1 + bytes.Count(r.data[:at], []byte("\n"))
				break
			}
		}
	}
	r.refs = append(r.refs, domain.RegistryRef{Ecosystem: domain.EcosystemPyPI, Kind: kind, URL: value, Location: loc})
}

// index records the URL of an index, or of a page with links to packages.
// Directories are no registries.
func (r *indexRefs) index(url string) {
	if strings.Contains(url, ":") && !strings.HasPrefix(strings.ToLower(url), "file:") && !driveRe.MatchString(url) {
		r.add(domain.RegistryConfig, url)
	}
}

var driveRe = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

func (r *indexRefs) insecure(hosts []string) {
	for _, h := range hosts {
		r.add(domain.RegistryTrustedHost, h)
	}
}

// texts returns a text or the texts in a list. Other values are left out:
// the tool itself refuses them.
func texts(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func text(v any) string { s, _ := v.(string); return s }

func table(v any) map[string]any { t, _ := v.(map[string]any); return t }

// uvIndexes reads the indexes in the settings of uv
// (https://docs.astral.sh/uv/concepts/indexes/). An "explicit" index is only
// for the packages that name it. PyPI is asked last, unless another index is
// the default.
func uvIndexes(t map[string]any, r *indexRefs) *indexes {
	x := &indexes{}
	hasDefault := false
	list, _ := tables(t["index"])
	for _, e := range list {
		url := text(e["url"])
		r.index(url)
		x.add(text(e["name"]), url, e["explicit"] != true)
		hasDefault = hasDefault || e["default"] == true
	}
	for _, url := range texts(t["extra-index-url"]) {
		r.index(url)
		x.add("", url, true)
	}
	if url := text(t["index-url"]); url != "" {
		r.index(url)
		x.add("", url, true)
		hasDefault = true
	}
	switch {
	case t["no-index"] == true:
		x.asked = nil
	case !hasDefault:
		x.asked = append(x.asked, pypiIndex)
	}
	// The table "pip" is only for the commands of "uv pip".
	pip := table(t["pip"])
	for _, key := range []string{"index-url", "extra-index-url"} {
		for _, url := range texts(pip[key]) {
			r.index(url)
		}
	}
	for _, t := range []map[string]any{t, pip} {
		for _, url := range texts(t["find-links"]) {
			r.index(url)
		}
		r.insecure(texts(t["allow-insecure-host"]))
	}
	for name, v := range table(t["sources"]) {
		if ts, ok := tables(v); ok {
			x.choose(name, "index", ts)
		}
	}
	return x
}

var (
	poetryLock2Re = regexp.MustCompile(`^# This file is automatically @generated by Poetry (?:[2-9]|\d\d)`)
	poetryNeedsRe = regexp.MustCompile(`(?:>=|>|==|~=|\^|~)\s*(?:[2-9]|\d\d)`)
)

// poetryIndexes reads the sources of Poetry
// (https://python-poetry.org/docs/repositories/). An "explicit" source is only
// for the packages that name it. Poetry 1 asks PyPI as well unless a source
// has the priority "default"; since Poetry 2 one with the priority "primary",
// which is what a source has without one, replaces it. The file seldom says
// which release is used, so PyPI counts unless it does.
func (m *manifestParser) poetryIndexes(t map[string]any, r *indexRefs) *indexes {
	x := &indexes{}
	list, _ := tables(t["source"])
	replaced, primary := false, false
	for _, e := range list {
		name, url := text(e["name"]), text(e["url"])
		if strings.EqualFold(name, "PyPI") {
			url, replaced = pypiIndex, true // stated instead of implied
		}
		r.index(url)
		priority := strings.ToLower(text(e["priority"]))
		x.add(name, url, priority != "explicit")
		replaced = replaced || priority == "default" || e["default"] == true
		primary = primary || (priority == "" || priority == "primary") && e["secondary"] != true
	}
	if primary && !replaced {
		lock, _ := readFile(m.fsys, sibling(m.path, poetryLock))
		replaced = poetryNeedsRe.MatchString(text(t["requires-poetry"])) || poetryLock2Re.Match(lock)
	}
	if !replaced {
		x.asked = append(x.asked, pypiIndex)
	}
	if x.declared && len(x.byName["pypi"]) == 0 {
		x.add("pypi", pypiIndex, false)
	}
	for name, v := range table(t["dependencies"]) {
		if ts, ok := tables(v); ok {
			x.choose(name, "source", ts)
		}
	}
	return x
}

// pdmPatternRe matches what PDM replaces in the patterns for package names.
var pdmPatternRe = regexp.MustCompile(`[^A-Za-z0-9?*\[\]-]+`)

// pdmIndexes reads the sources of PDM
// (https://pdm-project.org/latest/usage/config/#configure-the-package-indexes).
// All are asked alike, also pages with links. PyPI is one of them unless a
// source has the name "pypi". A package that "include_packages" of a source
// matches only comes from such sources, and "exclude_packages" takes a source
// away from the packages that it matches.
func pdmIndexes(t map[string]any, r *indexRefs) *indexes {
	type source struct {
		url              string
		include, exclude []string
	}
	patterns := func(v any) []string {
		out := texts(v)
		for i, p := range out {
			out[i] = strings.ToLower(pdmPatternRe.ReplaceAllString(p, "-"))
		}
		return out
	}
	// matches reports whether a pattern matches, and known is false when one
	// is not understood.
	matches := func(list []string, name string) (match, known bool) {
		known = true
		for _, p := range list {
			ok, err := path.Match(p, name)
			match, known = match || ok, known && err == nil
		}
		return match, known || match
	}
	x := &indexes{}
	list, _ := tables(t["source"])
	sources := make([]source, 0, len(list)+1)
	replaced := false
	for _, e := range list {
		name, url := text(e["name"]), text(e["url"])
		if name == "pypi" {
			replaced = true
			if url == "" {
				url = pypiIndex // only adds settings to it
			}
		}
		r.index(url)
		if e["verify_ssl"] == false {
			r.insecure([]string{url})
		}
		// The one variable that PDM expands here.
		if rest, ok := strings.CutPrefix(url, "file:///${PROJECT_ROOT}"); ok {
			url = "file:///" + strings.TrimPrefix(rest, "/")
		}
		x.add(name, url, true)
		sources = append(sources, source{x.asked[len(x.asked)-1], patterns(e["include_packages"]), patterns(e["exclude_packages"])})
	}
	if !replaced {
		sources = append(sources, source{url: pypiIndex})
	}
	x.pick = func(name string) []string {
		var only, rest []string
		for _, s := range sources {
			in, known := matches(s.include, name)
			if in {
				only = append(only, s.url)
				continue
			}
			out, knownOut := matches(s.exclude, name)
			if !known || !knownOut {
				return []string{""}
			}
			if !out {
				rest = append(rest, s.url)
			}
		}
		if len(only) > 0 {
			return only
		}
		return rest
	}
	return x
}

// ryeIndexes reads the sources of Rye
// (https://rye.astral.sh/guide/sources/). One named "default" replaces PyPI.
func ryeIndexes(t map[string]any, r *indexRefs) *indexes {
	x := &indexes{}
	list, _ := tables(t["sources"])
	replaced := false
	for _, e := range list {
		name, url := text(e["name"]), text(e["url"])
		r.index(url)
		if e["verify-ssl"] == false {
			r.insecure([]string{url})
		}
		if text(e["type"]) != "find-links" {
			x.add(name, url, true)
			replaced = replaced || name == "default"
		}
	}
	if !replaced {
		x.asked = append(x.asked, pypiIndex)
	}
	return x
}

// pixiIndexes reads the PyPI options of Pixi
// (https://pixi.prefix.dev/latest/reference/pixi_manifest/#the-pypi-options-table)
// of the workspace and of every feature. Which features an environment
// combines is not followed, so all of them count together.
func pixiIndexes(t map[string]any, r *indexRefs) *indexes {
	x := &indexes{}
	hasDefault, none := false, false
	options := func(t map[string]any) {
		o := table(t["pypi-options"])
		if url := text(o["index-url"]); url != "" {
			r.index(url)
			x.add("", url, true)
			hasDefault = true
		}
		for _, url := range texts(o["extra-index-urls"]) {
			r.index(url)
			x.add("", url, true)
		}
		links, _ := tables(o["find-links"])
		for _, l := range links {
			r.index(text(l["url"]))
		}
		none = none || o["no-index"] == true
	}
	var packages func(t map[string]any)
	packages = func(t map[string]any) {
		for _, name := range sortedKeys(table(t["pypi-dependencies"])) {
			r.index(text(table(table(t["pypi-dependencies"])[name])["index"]))
		}
		for _, name := range sortedKeys(table(t["target"])) {
			packages(table(table(t["target"])[name]))
		}
	}
	parts := []map[string]any{t, table(t["workspace"]), table(t["project"])}
	for _, name := range sortedKeys(table(t["feature"])) {
		parts = append(parts, table(table(t["feature"])[name]))
	}
	for _, part := range parts {
		options(part)
		packages(part)
	}
	switch {
	case none:
		x.asked = nil
	case len(x.asked) > 0 && !hasDefault:
		x.asked = append(x.asked, pypiIndex)
	}
	return x
}

// hatchFieldRe matches a field that Hatch takes from the environment.
var hatchFieldRe = regexp.MustCompile(`\{env:([A-Za-z0-9_]+)[^{}]*\}`)

// hatchVariables says how the variables that Hatch sets in an environment
// name indexes for pip and uv, the two installers it has: true for those that
// replace PyPI.
var hatchVariables = map[string]map[string]bool{
	"pip": {"PIP_INDEX_URL": true, "PIP_EXTRA_INDEX_URL": false},
	"uv":  {"UV_INDEX_URL": true, "UV_DEFAULT_INDEX": true, "UV_EXTRA_INDEX_URL": false, "UV_INDEX": false},
}

// maxTemplates bounds the environments that one is based on.
const maxTemplates = 16

// hatchIndexes reads the indexes of the environments of Hatch. It has no
// setting for them: projects set the variables of the installer
// (https://hatch.pypa.io/latest/how-to/environment/package-indices/).
func hatchIndexes(t map[string]any, r *indexRefs) map[string]*indexes {
	envs := table(t["envs"])
	// merged returns the options of an environment and of those that it is
	// based on.
	merged := func(name string) (vars map[string]string, installer string) {
		vars = map[string]string{}
		for seen := map[string]bool{}; !seen[name] && len(seen) < maxTemplates; {
			seen[name] = true
			env := table(envs[name])
			for k, v := range table(env["env-vars"]) {
				if _, ok := vars[k]; !ok {
					vars[k] = hatchFieldRe.ReplaceAllString(text(v), "$${$1}")
				}
			}
			if installer == "" {
				installer = text(env["installer"])
			}
			if env["detached"] == true {
				break
			}
			if name = text(env["template"]); name == "" {
				name = "default"
			}
		}
		if installer != "uv" {
			installer = "pip"
		}
		return vars, installer
	}
	out := map[string]*indexes{}
	for _, name := range append(sortedKeys(envs), "default") {
		if out[name] != nil {
			continue
		}
		x := &indexes{}
		out[name] = x
		vars, installer := merged(name)
		hasDefault := false
		for _, tool := range sortedKeys(hatchVariables) {
			for _, key := range sortedKeys(hatchVariables[tool]) {
				for url := range strings.FieldsSeq(vars[key]) {
					if named, rest, ok := strings.Cut(url, "="); ok && !strings.ContainsAny(named, ":/") {
						url = rest // NAME=URL
					}
					r.index(url)
					if tool == installer {
						x.add("", url, true)
						hasDefault = hasDefault || hatchVariables[tool][key]
					}
				}
			}
		}
		if x.declared && !hasDefault {
			x.asked = append(x.asked, pypiIndex)
		}
		for _, key := range []string{"PIP_FIND_LINKS", "UV_FIND_LINKS"} {
			for url := range strings.FieldsSeq(strings.ReplaceAll(vars[key], ",", " ")) {
				r.index(url)
			}
		}
		for _, key := range []string{"PIP_TRUSTED_HOST", "UV_INSECURE_HOST"} {
			r.insecure(strings.Fields(vars[key]))
		}
	}
	return out
}

// toolIndexes are the indexes that the tables of one file declare.
type toolIndexes struct {
	uv, poetry, pdm, rye, pixi *indexes
	hatch                      map[string]*indexes // by environment
	project                    *indexes            // for [project] and the dependency groups
}

// readIndexes reads the indexes in the [tool] table of a pyproject.toml.
func (m *manifestParser) readIndexes(data []byte, tool map[string]any) {
	r := &indexRefs{path: m.path, data: data}
	m.tools = toolIndexes{
		uv: uvIndexes(table(tool["uv"]), r), poetry: m.poetryIndexes(table(tool["poetry"]), r),
		pdm: pdmIndexes(table(tool["pdm"]), r),
		rye: ryeIndexes(table(tool["rye"]), r), pixi: pixiIndexes(table(tool["pixi"]), r),
		hatch: hatchIndexes(table(tool["hatch"]), r),
	}
	m.regs = append(m.regs, r.refs...)
	// uv reads the uv.toml instead, but takes the sources from this file.
	if data, err := readFile(m.fsys, sibling(m.path, uvTOML)); err == nil {
		var t map[string]any
		if _, err := toml.Decode(string(data), &t); err == nil {
			t["sources"] = table(tool["uv"])["sources"]
			m.tools.uv = uvIndexes(t, &indexRefs{})
		} else {
			m.tools.uv = &indexes{declared: true} // not known
		}
	}
	hatch := hatchIndexes(table(m.withHatchTOML(tool)["hatch"]), &indexRefs{})
	m.tools.project = onlyIndexes(m.tools.uv, m.tools.poetry, m.tools.pdm, m.tools.rye, m.tools.pixi, hatch["default"])
}
