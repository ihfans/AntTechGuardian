// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// The dependencies in this file are installed into environments of their
// own: the one that builds the project, and those that Hatch, Pixi and Rye
// make. Each is resolved on its own, also when the project itself needs the
// same package. They are therefore reported whatever the lockfiles of the
// project record, except for what a pixi.lock has for the tables of Pixi.

// separate records a dependency of such an environment.
func (m *manifestParser) separate(e *reqEntry, scope domain.Scope) {
	name := normalizeName(e.req.Name)
	if name != "" && name == m.self {
		if e.req.Kind == domain.RequirementRegistry && e.req.Specifier == "" ||
			e.req.Kind == domain.RequirementPath && path.Clean(e.req.Source) == "." {
			return // the project itself, or its own extras
		}
	}
	e.separate = true
	m.place(e, scope)
	m.entries = append(m.entries, e)
}

// buildRequires adds [build-system] requires. A build runs that code, on the
// machine that makes the release, so it counts as production. uv takes its
// sources into account for it.
func (m *manifestParser) buildRequires(list []string) error {
	for _, s := range list {
		r, err := parsePEP508(s)
		if err != nil {
			return fmt.Errorf("build-system.requires: %w", err)
		}
		e := pep508Entry(r)
		e.separate = true
		m.place(e, domain.ScopeProd)
		if e.req.Kind != domain.RequirementRegistry || m.fromSources(e) {
			m.separate(e, domain.ScopeProd)
		}
	}
	return nil
}

// extraBuildRequires adds the "extra-build-dependencies" of uv: by package,
// what is installed in addition to build it
// (https://docs.astral.sh/uv/reference/settings/#extra-build-dependencies).
func (m *manifestParser) extraBuildRequires(uv map[string]any, at string) error {
	all, err := subTable(uv, at, "extra-build-dependencies")
	if err != nil {
		return err
	}
	at = join(at, "extra-build-dependencies")
	for _, name := range sortedKeys(all) {
		if err := m.list(all, at, name, domain.ScopeProd); err != nil {
			return err
		}
	}
	return nil
}

// join returns the dotted path of a table. The files that a tool has for
// itself hold its tables without a prefix.
func join(at, key string) string {
	if at == "" {
		return key
	}
	return at + "." + key
}

// toolEnvironments adds the dependencies in the tables of Hatch, Pixi and
// Rye.
func (m *manifestParser) toolEnvironments(tool map[string]any) error {
	for _, e := range []struct {
		name string
		asks *indexes
		read func(map[string]any) error
	}{
		{"hatch", nil, func(t map[string]any) error { return m.hatch("tool.hatch", t) }},
		{"pixi", m.tools.pixi, func(t map[string]any) error { return m.pixi("tool.pixi", t) }},
		{"rye", m.tools.rye, m.rye},
		{"tox", nil, m.toxTable},
		{"uv", m.tools.uv, func(t map[string]any) error { return m.extraBuildRequires(t, "tool.uv") }},
	} {
		t, err := subTable(tool, "tool", e.name)
		if err == nil {
			m.asks = e.asks
			err = e.read(t)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// subTable returns the table t[key], nil when there is none.
func subTable(t map[string]any, at, key string) (map[string]any, error) {
	v, ok := t[key]
	if !ok {
		return nil, nil
	}
	out, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a table", join(at, key))
	}
	return out, nil
}

// eachTable calls f for every table in the table t[key]. Other values are
// passed over: Pixi has short forms that hold no dependencies.
func eachTable(t map[string]any, at, key string, f func(at string, t map[string]any) error) error {
	all, err := subTable(t, at, key)
	if err != nil {
		return err
	}
	for _, name := range sortedKeys(all) {
		if sub, ok := all[name].(map[string]any); ok {
			if err := f(join(at, key)+"."+name, sub); err != nil {
				return err
			}
		}
	}
	return nil
}

// list adds the list of dependencies t[key]. Hatch also accepts tables with
// a "value" in its overrides, and uv tables with a "requirement".
func (m *manifestParser) list(t map[string]any, at, key string, scope domain.Scope) error {
	v, ok := t[key]
	if !ok {
		return nil
	}
	items, ok := v.([]any)
	if ts, isTables := v.([]map[string]any); isTables {
		ok = true
		for _, t := range ts {
			items = append(items, t)
		}
	}
	if !ok {
		return fmt.Errorf("%s is not a list", join(at, key))
	}
	for _, item := range items {
		if t, ok := item.(map[string]any); ok {
			if item = t["value"]; item == nil {
				item = t["requirement"]
			}
		}
		s, ok := item.(string)
		if !ok {
			return fmt.Errorf("%s has an entry of type %T", join(at, key), item)
		}
		e, err := templateEntry(s)
		if err != nil {
			return fmt.Errorf("%s: %w", join(at, key), err)
		}
		m.separate(e, scope)
	}
	return nil
}

// templateEntry reads a dependency specification that can hold fields such
// as "{matrix:version}" or "{root:uri}", which Hatch fills in. They are
// never replaced: such a dependency has no known version.
func templateEntry(s string) (*reqEntry, error) {
	r, err := parsePEP508(s)
	if !strings.Contains(s, "{") {
		if err != nil {
			return nil, err
		}
		return pep508Entry(r), nil
	}
	if err == nil {
		e := pep508Entry(r)
		if strings.Contains(r.Specifier, "{") {
			e.version = ""
		}
		return e, nil
	}
	if len(s) > maxSpecLength {
		return nil, err
	}
	// What the text means is open, so it is kept as it is, without
	// credentials.
	s = hideCredentials(s)
	i := 0
	for i < len(s) && isNameByte(s[i]) {
		i++
	}
	if !validName(s[:i]) {
		return &reqEntry{req: domain.Requirement{Kind: domain.RequirementPath, Source: s}}, nil
	}
	return &reqEntry{req: domain.Requirement{
		Name: s[:i], Specifier: strings.TrimSpace(s[i:]), Kind: domain.RequirementRegistry,
	}}, nil
}

// hideCredentials removes credentials from a text that is not only a URL.
func hideCredentials(s string) string {
	return strings.ReplaceAll(registryurl.RedactText(strings.TrimSpace(s)), "://...@", "://")
}

// hatchLists are the options of a Hatch environment with dependencies.
var hatchLists = []string{"dependencies", "extra-dependencies"}

// hatch adds the dependencies of [tool.hatch]: of its environments with
// their overrides, of its plugins, and of its build targets and hooks. The
// features and dependency groups an environment names are read as such.
func (m *manifestParser) hatch(at string, t map[string]any) error {
	env, err := subTable(t, at, "env")
	if err != nil {
		return err
	}
	if err := m.list(env, join(at, "env"), "requires", domain.ScopeDev); err != nil {
		return err
	}
	if err := m.hatchSources(t, at); err != nil {
		return err
	}
	err = eachTable(t, at, "envs", func(env string, t map[string]any) error {
		m.asks = m.tools.hatch[strings.TrimPrefix(env, join(at, "envs")+".")]
		return m.hatchEnv(env, t)
	})
	m.asks = nil
	if err != nil {
		return err
	}
	build, err := subTable(t, at, "build")
	if err != nil {
		return err
	}
	target := func(at string, t map[string]any) error {
		if err := m.list(t, at, "dependencies", domain.ScopeProd); err != nil {
			return err
		}
		return eachTable(t, at, "hooks", func(at string, t map[string]any) error {
			return m.list(t, at, "dependencies", domain.ScopeProd)
		})
	}
	if err := target(join(at, "build"), build); err != nil {
		return err
	}
	return eachTable(build, join(at, "build"), "targets", target)
}

func (m *manifestParser) hatchEnv(at string, t map[string]any) error {
	for _, key := range hatchLists {
		if err := m.list(t, at, key, domain.ScopeDev); err != nil {
			return err
		}
	}
	if err := m.hatchSources(t, at); err != nil {
		return err
	}
	// overrides.<source>.<condition>.<option>
	overrides, err := subTable(t, at, "overrides")
	if err != nil {
		return err
	}
	for _, source := range sortedKeys(overrides) {
		err := eachTable(overrides, at+".overrides", source, func(at string, t map[string]any) error {
			for _, key := range sortedKeys(t) {
				option := key
				if i := strings.LastIndex(key, "set-"); i >= 0 {
					option = key[i+len("set-"):]
				}
				if !slices.Contains(hatchLists, option) {
					continue
				}
				if err := m.list(t, at, key, domain.ScopeDev); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// hatchSources adds the places other than an index that Hatch installs
// packages from: a path as a text, or a table like those of uv.
func (m *manifestParser) hatchSources(t map[string]any, at string) error {
	sources, err := subTable(t, at, "sources")
	if err != nil {
		return err
	}
	for _, name := range sortedKeys(sources) {
		v := sources[name]
		if s, ok := v.(string); ok {
			v = map[string]any{"path": s, "editable": true}
		}
		t, ok := v.(map[string]any)
		if !ok || !validName(name) {
			return fmt.Errorf("%s.sources: invalid entry %q", at, name)
		}
		if s, ok := tableSource(t); ok {
			m.separate(fromSource(&reqEntry{req: domain.Requirement{Name: name}}, &s), domain.ScopeDev)
		}
	}
	return nil
}

// hatchRequirementsFiles returns the files that the hatch-requirements-txt
// plugin reads (https://github.com/repo-helper/hatch-requirements-txt).
func hatchRequirementsFiles(tool map[string]any) (dynamicFiles, error) {
	var out dynamicFiles
	t, at := tool, "tool"
	for _, key := range []string{"hatch", "metadata", "hooks"} {
		var err error
		if t, err = subTable(t, at, key); err != nil {
			return out, err
		}
		at += "." + key
	}
	// This hook runs code of the project, which can add dependencies.
	_, out.partial = t["custom"]
	hook, err := subTable(t, at, "requirements_txt")
	if err != nil || hook == nil {
		return out, err
	}
	at += ".requirements_txt"
	files := func(t map[string]any, at, key string) ([]string, error) {
		return setuptoolsFiles{File: t[key]}.pathsOf(at + "." + key)
	}
	if out.dependencies, err = files(hook, at, "files"); err != nil {
		return out, err
	}
	if name, ok := hook["filename"]; ok {
		s, ok := name.(string)
		if !ok {
			return out, fmt.Errorf("%s.filename is not a text", at)
		}
		out.dependencies = append(out.dependencies, s)
	} else if _, ok := hook["files"]; !ok {
		out.dependencies = []string{"requirements.txt"}
	}
	extras, err := subTable(hook, at, "optional-dependencies")
	if err != nil {
		return out, err
	}
	for _, g := range sortedKeys(extras) {
		list, err := files(extras, at+".optional-dependencies", g)
		if err != nil {
			return out, err
		}
		out.extras = append(out.extras, list...)
	}
	return out, nil
}

// condaTables are the tables of Pixi with conda packages.
var condaTables = []string{"dependencies", "host-dependencies", "build-dependencies", "run-dependencies", "dev"}

// pixi adds the dependencies of [tool.pixi]: of the default feature, of the
// other features and of the environments, which can declare their own. What a
// feature is for is not known, so its scope is unknown.
func (m *manifestParser) pixi(at string, t map[string]any) error {
	if err := m.pixiFeature(at, t, domain.ScopeProd); err != nil {
		return err
	}
	feature := func(at string, t map[string]any) error { return m.pixiFeature(at, t, domain.ScopeUnknown) }
	for _, key := range []string{"feature", "environments"} {
		if err := eachTable(t, at, key, feature); err != nil {
			return err
		}
	}
	// The project as a conda package.
	pkg, err := subTable(t, at, "package")
	if err != nil {
		return err
	}
	if err := feature(join(at, "package"), pkg); err != nil {
		return err
	}
	build, err := subTable(pkg, join(at, "package"), "build")
	if err != nil {
		return err
	}
	if backend, _ := build["backend"].(map[string]any); backend != nil {
		if name, _ := backend["name"].(string); name != "" {
			m.conda(join(at, "package.build.backend"), []string{name})
		}
	}
	return nil
}

// pixiFeature adds the dependencies of one feature, also those for some
// platforms only.
func (m *manifestParser) pixiFeature(at string, t map[string]any, scope domain.Scope) error {
	for _, key := range condaTables {
		packages, err := subTable(t, at, key)
		if err != nil {
			return err
		}
		if names := sortedKeys(packages); !m.pixiLock.hasConda(names) {
			m.conda(join(at, key), names)
		}
	}
	packages, err := subTable(t, at, "pypi-dependencies")
	if err != nil {
		return err
	}
	for _, name := range sortedKeys(packages) {
		if !validName(name) {
			return fmt.Errorf("%s: invalid name %q", join(at, "pypi-dependencies"), name)
		}
		if m.pixiLock.pypi[normalizeName(name)] {
			continue // the lockfile says more about it
		}
		v := packages[name]
		if s, ok := v.(string); ok {
			v = map[string]any{"version": s}
		}
		t, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: %s has a value of type %T", join(at, "pypi-dependencies"), name, v)
		}
		spec, _ := t["version"].(string)
		e, err := poetryEntry(name, spec)
		if err != nil {
			return fmt.Errorf("%s: %w", join(at, "pypi-dependencies"), err)
		}
		e.req.Marker, _ = t["env-markers"].(string)
		extras, _ := t["extras"].([]any)
		for _, x := range extras {
			if s, ok := x.(string); ok {
				e.req.Extras = append(e.req.Extras, s)
			}
		}
		if s, ok := tableSource(t); ok {
			e = fromSource(e, &s)
		} else if url := text(t["index"]); url != "" {
			e.req.Registries = []string{domain.RegistryURL(url)}
		}
		m.separate(e, scope)
	}
	return eachTable(t, at, "target", func(at string, t map[string]any) error { return m.pixiFeature(at, t, scope) })
}

// maxCondaNames bounds the names listed in one entry.
const maxCondaNames = 20

// conda records a table of conda packages. They come from conda channels:
// a PyPI package of the same name is something else, so they have no name
// that could be compared with one. The entry shows that they were not
// checked.
func (m *manifestParser) conda(at string, names []string) {
	if len(names) == 0 {
		return
	}
	m.separate(&reqEntry{req: domain.Requirement{
		Kind: domain.RequirementPath, Source: condaSource(at, names),
	}}, domain.ScopeUnknown)
}

func condaSource(at string, names []string) string {
	more := ""
	if n := len(names) - maxCondaNames; n > 0 {
		names, more = names[:maxCondaNames], fmt.Sprintf(" and %d more", n)
	}
	return at + " (conda): " + strings.Join(names, ", ") + more
}

// ryeDevLock is the lockfile of Rye with the development dependencies, in
// the format of pip.
const ryeDevLock = "requirements-dev.lock"

// rye adds the development dependencies of Rye, except for those without a
// version that its lockfile has.
func (m *manifestParser) rye(t map[string]any) error {
	n := len(m.entries)
	if err := m.list(t, "tool.rye", "dev-dependencies", domain.ScopeDev); err != nil {
		return err
	}
	if len(m.entries) == n || !exists(m.fsys, sibling(m.path, ryeDevLock)) {
		return nil
	}
	kept := m.entries[:n]
	for _, e := range m.entries[n:] {
		if e.version != "" || e.req.Kind != domain.RequirementRegistry || !m.listed[normalizeName(e.req.Name)] {
			kept = append(kept, e)
		}
	}
	m.entries = kept
	return nil
}
