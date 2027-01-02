// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"errors"
	"io/fs"
	"path"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// workspaceName is the file with the catalogs and overrides of a workspace.
const workspaceName = "pnpm-workspace.yaml"

// maxWorkspaceSize bounds the workspace file.
const maxWorkspaceSize = 1 << 20

// checkAliases compares the packages that the dependencies of the projects
// are locked to with the package.json of each project. The specifiers in the
// lockfile are copies, which are not used. For the dependencies of packages
// pnpm only records the result, so an alias among them can be confirmed by a
// rule of the project but never refuted.
func (b *builder) checkAliases() {
	type key struct {
		m    *meta
		name string
	}
	dir := path.Dir(b.file)
	rules, hooks := b.replacements(dir)
	checks := map[key]*npm.AliasCheck{}
	check := func(d dep) *npm.AliasCheck {
		t, link, err := b.resolveRef(d)
		if err != nil || link {
			return nil
		}
		m := b.doc.nodes[t].meta
		if m.res.typ == "directory" || m.res.variations != nil {
			return nil
		}
		real, _, _, err := b.identity(m)
		if err != nil {
			return nil // reported when the package is added
		}
		k := key{m, d.name}
		if checks[k] == nil {
			checks[k] = &npm.AliasCheck{Name: d.name, Real: real, Location: domain.Location{Path: b.file, Line: d.line}}
		}
		return checks[k]
	}
	for _, imp := range b.doc.importers {
		m := npm.ReadManifest(b.fsys, path.Join(dir, imp.path))
		at := path.Join(dir, imp.path, "package.json")
		for _, d := range imp.deps {
			c := check(d)
			if c == nil {
				continue
			}
			specs, line := m.Specs(d.name)
			backing := rules.Backing(d.name, specs, c.Real)
			if hooks && backing == npm.BackingRefuted {
				backing = npm.BackingUnknown
			}
			if backing == npm.BackingRefuted {
				c.Location.Line = d.line
			}
			c.Project(backing, domain.Location{Path: at, Line: line})
		}
	}
	for _, p := range b.paths {
		for _, d := range b.doc.nodes[p].deps {
			c := check(d)
			if c != nil && c.Name != c.Real && rules.Backing(d.name, nil, c.Real) == npm.BackingConfirmed {
				c.Project(npm.BackingConfirmed, domain.Location{})
			}
		}
	}
	b.aliases = map[*meta][]domain.Alias{}
	for k, c := range checks {
		if a, ok := c.Result(false, rules != nil); ok {
			b.aliases[k.m] = append(b.aliases[k.m], a)
		}
	}
	for _, as := range b.aliases {
		slices.SortFunc(as, domain.CompareAliases)
	}
}

// replacements returns the rules that apply to the lockfile in dir: those of
// its package.json, and those of the workspace it belongs to, whose root can
// be a parent directory. hooks reports that code of the project may change
// dependencies too, so that a declaration does not refute anything.
func (b *builder) replacements(dir string) (rules *npm.Replacements, hooks bool) {
	rules = npm.ReadReplacements(b.fsys, dir)
	if rules == nil {
		rules = &npm.Replacements{}
	}
	for d := dir; ; d = path.Dir(d) {
		for _, name := range []string{".pnpmfile.cjs", ".pnpmfile.mjs"} {
			hooks = hooks || exists(b.fsys, path.Join(d, name))
		}
		p := path.Join(d, workspaceName)
		if exists(b.fsys, p) {
			if !addWorkspaceRules(b.fsys, p, rules) {
				hooks = true // Its rules are not known.
			}
			return rules, hooks
		}
		if d == "." {
			return rules, hooks
		}
	}
}

func exists(fsys fs.FS, name string) bool {
	_, err := fs.Stat(fsys, name)
	return !errors.Is(err, fs.ErrNotExist)
}

// workspaceRules are the settings of a pnpm-workspace.yaml, or of a file that
// it includes, which replace dependencies.
type workspaceRules struct {
	Overrides map[string]string            `yaml:"overrides"`
	Catalog   map[string]string            `yaml:"catalog"`
	Catalogs  map[string]map[string]string `yaml:"catalogs"`
	Pnpmfile  yaml.Node                    `yaml:"pnpmfile"`
	Config    yaml.Node                    `yaml:"configDependencies"`
	Include   yaml.Node                    `yaml:"include"`
}

// addWorkspaceRules adds the overrides and catalogs of a pnpm-workspace.yaml
// and of the files it includes. It returns false if there can be others: a
// file cannot be read, pnpm refuses it, or the settings name hooks or a
// package of settings.
func addWorkspaceRules(fsys fs.FS, p string, rules *npm.Replacements) bool {
	data, err := readSettings(fsys, p)
	var ws workspaceRules
	if err != nil || len(data) > maxWorkspaceSize || yaml.Unmarshal(data, &ws) != nil {
		return false
	}
	known := ws.Pnpmfile.IsZero() && ws.Config.IsZero()
	for selector, spec := range ws.Overrides {
		rules.AddOverride(selector, spec)
	}
	rules.AddCatalog("", ws.Catalog)
	// Each catalog, and the overrides, have one owner.
	owned := map[string]bool{"overrides": ws.Overrides != nil, "catalogs.default": ws.Catalog != nil}
	for name, c := range ws.Catalogs {
		rules.AddCatalog(name, c)
		owned["catalogs."+name] = true
	}
	for _, in := range readIncludes(fsys, p, &ws.Include) {
		var f workspaceRules
		if in.file == "" || len(in.data) > maxWorkspaceSize || yaml.Unmarshal(in.data, &f) != nil {
			known = false
			continue
		}
		known = known && f.Pnpmfile.IsZero() && f.Config.IsZero() && f.Include.IsZero()
		own := func(setting string, names ...string) bool {
			ok := !owned[setting] && in.permits(append(names, setting)...)
			owned[setting] = true
			known = known && ok
			return ok
		}
		if f.Overrides != nil && own("overrides") {
			for selector, spec := range f.Overrides {
				rules.AddOverride(selector, spec)
			}
		}
		if f.Catalog != nil && own("catalogs.default", "catalog", "catalogs") {
			rules.AddCatalog("", f.Catalog)
		}
		for name, c := range f.Catalogs {
			names := []string{"catalogs"}
			if name == "default" {
				names = append(names, "catalog")
			}
			if own("catalogs."+name, names...) {
				rules.AddCatalog(name, c)
			}
		}
	}
	return known
}
