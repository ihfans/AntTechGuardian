// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"encoding/json"
	"io/fs"
	"maps"
	"net/url"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// A lockfile can install a package under the name of another one. Whoever
// changes a lockfile can use that to swap a package, so an alias needs a
// declaration outside of the lockfile. This file is shared by the adapters of
// all package managers of the ecosystem.

// Backing says what a declaration means for a package that a lockfile
// installs under a name.
type Backing int

// Backings.
const (
	// BackingUnknown: the declaration does not tell which package it means,
	// for example because it is a URL.
	BackingUnknown Backing = iota
	// BackingConfirmed: the declaration asks for this package.
	BackingConfirmed
	// BackingRefuted: the declaration asks for another package.
	BackingRefuted
)

// maxPatchDepth bounds nested "patch:" specifiers.
const maxPatchDepth = 4

// SpecBacking says whether spec, declared for name, asks for the package
// real.
func SpecBacking(name, spec, real string) Backing { return specBacking(name, spec, real, 0) }

func specBacking(name, spec, real string, depth int) Backing {
	is := func(target string) Backing {
		if target == real {
			return BackingConfirmed
		}
		return BackingRefuted
	}
	spec = strings.TrimSpace(spec)
	if rest, ok := strings.CutPrefix(spec, "npm:"); ok {
		rest, _, _ = strings.Cut(rest, "::") // parameters that Yarn adds
		if strings.LastIndexByte(rest, '@') <= 0 {
			// "npm:real", or in Yarn 2 a range or tag of the name itself.
			if rest == real {
				return BackingConfirmed
			}
			return is(name)
		}
		target, _, _, err := parseAlias("npm:" + rest)
		if err != nil {
			return BackingUnknown
		}
		return is(target)
	}
	if rest, ok := strings.CutPrefix(spec, "jsr:"); ok {
		// Packages of jsr.io have the scope @jsr in its npm registry.
		target := name
		if strings.HasPrefix(rest, "@") {
			target = rest
			if i := strings.IndexByte(rest[1:], '@'); i >= 0 {
				target = rest[:i+1]
			}
		}
		scope, base := splitName(target)
		if scope == "" || base == "" {
			return BackingUnknown
		}
		return is("@jsr/" + scope[1:] + "__" + base)
	}
	if rest, ok := strings.CutPrefix(spec, "patch:"); ok {
		// The patched package, URL-encoded, up to "#".
		inner, _, _ := strings.Cut(rest, "#")
		dec, err := url.PathUnescape(inner)
		if err != nil || dec == "" || depth >= maxPatchDepth {
			return BackingUnknown
		}
		at := strings.IndexByte(dec[1:], '@') + 1
		if at < 1 {
			return is(dec)
		}
		return specBacking(dec[:at], dec[at+1:], real, depth+1)
	}
	if strings.ContainsAny(spec, ":/$") || strings.HasPrefix(spec, ".") || spec == "-" || tarballPath(spec) {
		return BackingUnknown // a URL, a repository, a path, a catalog
	}
	return is(name) // a version, a range or a tag
}

// Replacements are the rules by which the configuration of a project replaces
// the dependencies that it or its packages declare: "overrides",
// "resolutions" and catalogs. The rules of every package manager are read
// alike, whichever wrote the lockfile: they only ever confirm an alias, and
// they are not part of the lockfile. The nil value knows no rule.
type Replacements struct {
	rules    []replacement
	catalogs map[string]map[string]string
	root     *Manifest
}

type replacement struct{ name, spec string }

// ReadReplacements reads the rules in the package.json of the directory dir.
// It returns nil when there is none or it cannot be read.
func ReadReplacements(fsys fs.FS, dir string) *Replacements {
	data, err := fs.ReadFile(fsys, path.Join(dir, manifestName))
	if err != nil {
		return nil
	}
	m, err := ParseManifest(data)
	if err != nil {
		return nil
	}
	var fields struct {
		Overrides map[string]json.RawMessage `json:"overrides"`
		PNPM      struct {
			Overrides map[string]json.RawMessage `json:"overrides"`
		} `json:"pnpm"`
		Workspaces json.RawMessage `json:"workspaces"`
		catalogFields
	}
	if json.Unmarshal(data, &fields) != nil {
		return nil
	}
	r := &Replacements{root: m}
	r.addOverrides("", fields.Overrides, 0)
	r.addOverrides("", fields.PNPM.Overrides, 0)
	for _, res := range m.Resolutions {
		r.AddOverride(res.Pattern, res.Spec)
	}
	r.addCatalogs(fields.catalogFields)
	var ws catalogFields
	if json.Unmarshal(fields.Workspaces, &ws) == nil { // not for a list
		r.addCatalogs(ws)
	}
	return r
}

type catalogFields struct {
	Catalog  map[string]string            `json:"catalog"`
	Catalogs map[string]map[string]string `json:"catalogs"`
}

func (r *Replacements) addCatalogs(f catalogFields) {
	r.AddCatalog("", f.Catalog)
	for _, name := range slices.Sorted(maps.Keys(f.Catalogs)) {
		r.AddCatalog(name, f.Catalogs[name])
	}
}

// addOverrides reads the nested objects of npm's "overrides": the key "."
// stands for the package of the object itself.
func (r *Replacements) addOverrides(parent string, m map[string]json.RawMessage, depth int) {
	if depth > maxNesting {
		return
	}
	for _, key := range slices.Sorted(maps.Keys(m)) {
		selector := key
		if key == "." {
			selector = parent
		}
		var spec string
		var nested map[string]json.RawMessage
		if json.Unmarshal(m[key], &spec) == nil {
			r.AddOverride(selector, spec)
		} else if json.Unmarshal(m[key], &nested) == nil {
			r.addOverrides(selector, nested, depth+1)
		}
	}
}

// AddOverride adds a rule. The selector ends with the name of the package
// that is replaced, and can have a range after it and parents before it:
// "name@range", "parent>name", "parent/name", "**/name".
func (r *Replacements) AddOverride(selector, spec string) {
	// A ">" separates packages unless it belongs to a range.
	for i := len(selector) - 1; i > 0; i-- {
		if selector[i] == '>' && !strings.ContainsRune(" |@", rune(selector[i-1])) {
			selector = selector[i+1:]
			break
		}
	}
	name := selector
	if at := strings.LastIndexByte(name, '@'); at > 0 && name[at-1] != '/' {
		name = name[:at]
	}
	segs := strings.Split(name, "/")
	name = segs[len(segs)-1]
	if n := len(segs); n > 1 && strings.HasPrefix(segs[n-2], "@") {
		name = segs[n-2] + "/" + name
	}
	r.rules = append(r.rules, replacement{name, spec})
}

// AddCatalog adds the entries of a catalog; the default one has no name.
func (r *Replacements) AddCatalog(name string, entries map[string]string) {
	if len(entries) == 0 {
		return
	}
	if name == "default" {
		name = ""
	}
	if r.catalogs == nil {
		r.catalogs = map[string]map[string]string{}
	}
	if r.catalogs[name] == nil {
		r.catalogs[name] = map[string]string{}
	}
	maps.Copy(r.catalogs[name], entries)
}

// expand replaces a reference to a catalog or to a dependency of the project
// ("$name") by what it stands for.
func (r *Replacements) expand(name, spec string) string {
	if ref, ok := strings.CutPrefix(spec, "$"); ok && r.root != nil {
		for _, d := range r.root.Declarations() {
			if d.Name == ref && d.Scope != domain.ScopePeer {
				spec = d.Spec
				break
			}
		}
	}
	if catalog, ok := strings.CutPrefix(spec, "catalog:"); ok {
		if catalog == "default" {
			catalog = ""
		}
		if s, ok := r.catalogs[catalog][name]; ok {
			return s
		}
	}
	return spec
}

// Backing says whether the declarations specs of name, or a rule that
// replaces them, ask for the package real. One of them is enough.
func (r *Replacements) Backing(name string, specs []string, real string) Backing {
	if r == nil {
		r = &Replacements{}
	}
	unknown := len(specs) == 0
	for _, spec := range specs {
		switch SpecBacking(name, r.expand(name, spec), real) {
		case BackingConfirmed:
			return BackingConfirmed
		case BackingUnknown:
			unknown = true
		}
	}
	for _, o := range r.rules {
		if o.name != name {
			continue
		}
		// A rule for another package may not apply to this dependency, so
		// it refutes nothing.
		switch SpecBacking(name, r.expand(name, o.spec), real) {
		case BackingConfirmed:
			return BackingConfirmed
		case BackingUnknown:
			unknown = true
		}
	}
	if unknown {
		return BackingUnknown
	}
	return BackingRefuted
}

// Specs lists the specifiers that a manifest declares for name and the line
// of the first. It returns nothing for a nil manifest.
func (m *Manifest) Specs(name string) (specs []string, line int) {
	if m == nil {
		return nil, 0
	}
	for _, group := range []struct {
		deps  map[string]string
		scope domain.Scope
	}{
		{m.Dependencies, domain.ScopeProd}, {m.DevDependencies, domain.ScopeDev},
		{m.OptionalDependencies, domain.ScopeOptional}, {m.PeerDependencies, domain.ScopePeer},
	} {
		if spec, ok := group.deps[name]; ok {
			if line == 0 {
				line = m.lines[string(group.scope)+"\x00"+name]
			}
			specs = append(specs, spec)
		}
	}
	return specs, line
}

// ReadManifest reads the package.json in dir for a comparison with a
// lockfile, or returns nil when there is none or it cannot be read.
func ReadManifest(fsys fs.FS, dir string) *Manifest {
	data, err := fs.ReadFile(fsys, path.Join(dir, manifestName))
	if err != nil {
		return nil
	}
	m, err := ParseManifest(data)
	if err != nil {
		return nil
	}
	return m
}

// AliasCheck gathers what is known about one name under which a lockfile
// installs a package.
type AliasCheck struct {
	// Name is the name it is installed under, Real that of the package.
	Name, Real string
	// Location is where the lockfile says so.
	Location domain.Location
	// Bundled is set for a package that ships inside another one: rules of
	// its publisher apply that no file of the project shows.
	Bundled bool

	first, lock asked
}

// asked is what the dependents of one kind ask for.
type asked struct {
	confirmed, unknown bool
	refuted            *domain.Location
}

func (a *asked) add(b Backing, at domain.Location) {
	switch b {
	case BackingConfirmed:
		a.confirmed = true
	case BackingRefuted:
		if a.refuted == nil {
			a.refuted = &at
		}
	default:
		a.unknown = true
	}
}

// Project adds what a manifest of the project says; at is the declaration.
func (c *AliasCheck) Project(b Backing, at domain.Location) { c.first.add(b, at) }

// Package adds what the lockfile records as declared by another package.
func (c *AliasCheck) Package(b Backing, at domain.Location) { c.lock.add(b, at) }

// Result returns the alias to report, if any.
//
// shared says that one installed copy can serve several dependents. npm and
// Bun let an alias of the project also satisfy a dependent that asks for the
// package of that name, if the version fits, so one confirmation is enough
// for them. The other package managers resolve every dependency on its own.
//
// rules says that the rules of the project are known. Without them a
// contradiction inside the lockfile can have a good reason.
func (c *AliasCheck) Result(shared, rules bool) (domain.Alias, bool) {
	out := domain.Alias{Name: c.Name, Location: c.Location}
	refuted := func(at *domain.Location) (domain.Alias, bool) {
		out.Refuted, out.Declared = true, *at
		return out, true
	}
	switch {
	case c.first.refuted != nil && (!shared || !c.first.confirmed):
		return refuted(c.first.refuted)
	case c.first.confirmed || c.Name == c.Real:
		return domain.Alias{}, false
	case c.first.unknown || !rules || c.Bundled || c.lock.confirmed || c.lock.unknown || c.lock.refuted == nil:
		return out, true // Only the lockfile says so, if anything.
	}
	return refuted(c.lock.refuted)
}
