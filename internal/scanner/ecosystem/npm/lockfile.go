// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// parseLockfile parses a package-lock.json or npm-shrinkwrap.json.
func parseLockfile(ctx context.Context, fsys fs.FS, p string, data []byte) (*domain.DependencyGraph, error) {
	d := newDoc(data)
	r := d.reader(0, int64(len(data)))
	var (
		version    int
		hasVersion bool
		packages   *reader
		deps       *reader
	)
	err := r.object("lockfile", func(key string, _ int) error {
		var err error
		switch key {
		case "lockfileVersion":
			hasVersion = true
			err = r.value(key, &version)
		case "packages":
			packages, err = r.raw(key)
		case "dependencies":
			deps, err = r.raw(key)
		default:
			var skip json.RawMessage
			err = r.value(key, &skip)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if err := r.end(); err != nil {
		return nil, err
	}
	switch {
	case !hasVersion:
		return nil, errors.New("lockfile has no lockfileVersion")
	case version == 1:
		if deps == nil {
			// A lockfile of a project without dependencies.
			return domain.NewDependencyGraph(), nil
		}
		manifest, err := siblingManifest(ctx, fsys, p)
		if err != nil {
			return nil, err
		}
		return parseV1(ctx, fsys, p, deps, manifest)
	case version == 2 || version == 3:
		if packages == nil {
			return nil, fmt.Errorf("lockfile version %d has no \"packages\" object", version)
		}
		return parseV2(ctx, fsys, p, packages)
	default:
		return nil, fmt.Errorf("lockfileVersion %d is not supported (supported: 1, 2, 3)", version)
	}
}

// entry is one value of the "packages" object of lockfile versions 2
// and 3.
type entry struct {
	Name                 string              `json:"name"`
	Version              string              `json:"version"`
	Resolved             string              `json:"resolved"`
	Integrity            string              `json:"integrity"`
	Link                 bool                `json:"link"`
	Dev                  bool                `json:"dev"`
	Optional             bool                `json:"optional"`
	DevOptional          bool                `json:"devOptional"`
	Peer                 bool                `json:"peer"`
	InBundle             bool                `json:"inBundle"`
	Dependencies         map[string]string   `json:"dependencies"`
	DevDependencies      map[string]string   `json:"devDependencies"`
	OptionalDependencies map[string]string   `json:"optionalDependencies"`
	PeerDependencies     map[string]string   `json:"peerDependencies"`
	PeerDependenciesMeta map[string]peerMeta `json:"peerDependenciesMeta"`

	line int
}

type peerMeta struct {
	Optional bool `json:"optional"`
}

// decl is one dependency declaration of a package or first-party
// directory.
type decl struct {
	name  string
	spec  string
	scope domain.Scope
	line  int // in a manifest; 0 when unknown
}

// declarations lists the dependencies declared in the given groups,
// sorted by name and then scope. A name in optionalDependencies is only
// optional, even if it is repeated in dependencies, as npm does.
func declarations(deps, optional, peer, dev map[string]string, withDev bool) []decl {
	var out []decl
	for name, spec := range deps {
		if _, ok := optional[name]; !ok {
			out = append(out, decl{name, spec, domain.ScopeProd, 0})
		}
	}
	for name, spec := range optional {
		out = append(out, decl{name, spec, domain.ScopeOptional, 0})
	}
	for name, spec := range peer {
		out = append(out, decl{name, spec, domain.ScopePeer, 0})
	}
	if withDev {
		for name, spec := range dev {
			out = append(out, decl{name, spec, domain.ScopeDev, 0})
		}
	}
	slices.SortFunc(out, func(a, b decl) int {
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}
		return strings.Compare(string(a.scope), string(b.scope))
	})
	return out
}

// v2 holds the state of one lockfile version 2 or 3 parse.
type v2 struct {
	file    string
	entries map[string]*entry
	g       *domain.DependencyGraph
	pkgs    map[string]*domain.Package // by location
	keys    map[string]string          // graph key by location
	// firstParty holds the scope of every first-party location: the root
	// ("") and every link target.
	firstParty map[string]domain.Scope
	aliases    map[string][]domain.Alias // by location
}

func parseV2(ctx context.Context, fsys fs.FS, file string, r *reader) (*domain.DependencyGraph, error) {
	s := &v2{
		file:       file,
		entries:    make(map[string]*entry),
		g:          domain.NewDependencyGraph(),
		pkgs:       make(map[string]*domain.Package),
		keys:       make(map[string]string),
		firstParty: map[string]domain.Scope{"": domain.ScopeProd},
	}
	n := 0
	err := r.object("packages", func(loc string, line int) error {
		if n++; n%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if err := checkLocation(loc); err != nil {
			return err
		}
		e := &entry{line: line}
		if err := r.value(fmt.Sprintf("packages[%q]", loc), e); err != nil {
			return err
		}
		s.entries[loc] = e
		return nil
	})
	if err != nil {
		return nil, err
	}
	if _, ok := s.entries[""]; !ok {
		return nil, errors.New(`"packages" has no entry for the project root ("")`)
	}
	locs := slices.Sorted(maps.Keys(s.entries))
	s.checkAliases(fsys, locs)
	for _, loc := range locs {
		if err := s.addLocation(loc); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, loc := range locs {
		if err := s.addEdges(loc); err != nil {
			return nil, err
		}
	}
	if err := s.addRoots(); err != nil {
		return nil, err
	}
	return s.g, nil
}

// checkLocation rejects install locations that cannot come from npm.
func checkLocation(loc string) error {
	if loc == "" {
		return nil
	}
	if strings.ContainsAny(loc, "\\\x00") || strings.HasPrefix(loc, "/") || path.Clean(loc) != loc {
		return fmt.Errorf("invalid package location %q", loc)
	}
	return nil
}

// packageName returns the package name of an install location under a
// node_modules directory, and false for other locations.
func packageName(loc string) (string, bool, error) {
	i := strings.LastIndex("/"+loc, "/node_modules/")
	if i < 0 {
		return "", false, nil
	}
	name := ("/" + loc)[i+len("/node_modules/"):]
	if err := checkName(name); err != nil {
		return "", true, fmt.Errorf("location %q: %w", loc, err)
	}
	return name, true, nil
}

// addLocation adds the package at loc, or records loc as first-party.
func (s *v2) addLocation(loc string) error {
	e := s.entries[loc]
	name, isPkg, err := packageName(loc)
	if err != nil {
		return err
	}
	if e.Link {
		if !isPkg {
			return fmt.Errorf("location %q: only node_modules entries can be links", loc)
		}
		target, err := linkTarget(loc, e.Resolved)
		if err != nil {
			return err
		}
		sc := flagScope(e.Dev, e.Optional, e.DevOptional, e.Peer)
		if cur, ok := s.firstParty[target]; !ok || rank(sc) > rank(cur) {
			s.firstParty[target] = sc
		}
		return nil
	}
	if !isPkg {
		// The root, a workspace member or another local directory: its
		// scope is known once the links to it are read.
		return nil
	}
	if e.Name != "" && e.Name != name {
		name = e.Name // an alias: report the real package
	}
	pkg, err := newPackage(name, e.Version, flagScope(e.Dev, e.Optional, e.DevOptional, e.Peer),
		domain.Location{Path: s.file, Line: e.line})
	if err != nil {
		return fmt.Errorf("location %q: %w", loc, err)
	}
	pkg.Resolved, pkg.Integrity, pkg.Bundled = e.Resolved, e.Integrity, e.InBundle
	pkg.Unresolved = !exactVersion(e.Version)
	withAliases(pkg, s.aliases[loc])
	key, err := s.g.AddPackage(pkg)
	if err != nil {
		return fmt.Errorf("location %q: %w", loc, err)
	}
	s.pkgs[loc], s.keys[loc] = pkg, key
	return nil
}

// withAliases records the aliases to report with the only origin of pkg.
func withAliases(pkg *domain.Package, aliases []domain.Alias) {
	if len(aliases) > 0 {
		pkg.Origins = []domain.Origin{{
			Location: pkg.Locations[0], Resolved: pkg.Resolved, Integrity: pkg.Integrity, Bundled: pkg.Bundled, Aliases: aliases,
		}}
	}
}

// checkAliases compares the names under which packages are installed with the
// package.json files of the project, and otherwise with what the lockfile
// records of the packages that depend on them.
func (s *v2) checkAliases(fsys fs.FS, locs []string) {
	dir := path.Dir(s.file)
	rules := ReadReplacements(fsys, dir)
	checks := map[string]*AliasCheck{}
	check := func(loc string) *AliasCheck {
		c := checks[loc]
		if c == nil {
			e := s.entries[loc]
			name, isPkg, err := packageName(loc)
			if err != nil || !isPkg || e.Link {
				return nil
			}
			c = &AliasCheck{Name: name, Real: cmp.Or(e.Name, name), Location: domain.Location{Path: s.file, Line: e.line}, Bundled: e.InBundle}
			if c.Name != c.Real && rules.Backing(c.Name, nil, c.Real) == BackingConfirmed {
				c.Project(BackingConfirmed, domain.Location{})
			}
			checks[loc] = c
		}
		return c
	}
	projects := []string{""}
	aliased := false
	for _, loc := range locs {
		e := s.entries[loc]
		if e.Link {
			if t, err := linkTarget(loc, e.Resolved); err == nil {
				projects = append(projects, t)
			}
		} else if c := check(loc); c != nil && c.Name != c.Real {
			aliased = true
		}
	}
	slices.Sort(projects)
	for _, p := range slices.Compact(projects) {
		m := ReadManifest(fsys, path.Join(dir, p))
		if m == nil {
			// The declarations are not known, only their copies.
			if e := s.entries[p]; e != nil {
				for _, d := range declarations(e.Dependencies, e.OptionalDependencies, e.PeerDependencies, e.DevDependencies, true) {
					if loc, ok := s.resolve(p, d.name); ok {
						if c := check(loc); c != nil {
							c.Project(BackingUnknown, domain.Location{})
						}
					}
				}
			}
			continue
		}
		at := path.Join(dir, p, manifestName)
		for _, d := range m.Declarations() {
			loc, ok := s.resolve(p, d.Name)
			if !ok {
				continue
			}
			if c := check(loc); c != nil {
				c.Project(rules.Backing(d.Name, []string{d.Spec}, c.Real), domain.Location{Path: at, Line: d.Line})
			}
		}
	}
	if aliased {
		for _, loc := range locs {
			e := s.entries[loc]
			if _, isPkg, err := packageName(loc); err != nil || !isPkg || e.Link {
				continue
			}
			for _, d := range declarations(e.Dependencies, e.OptionalDependencies, e.PeerDependencies, nil, false) {
				to, ok := s.resolve(loc, d.name)
				if !ok {
					continue
				}
				if c := check(to); c != nil && c.Name != c.Real {
					c.Package(SpecBacking(d.name, d.spec, c.Real), domain.Location{Path: s.file, Line: e.line})
				}
			}
		}
	}
	s.aliases = map[string][]domain.Alias{}
	for loc, c := range checks {
		if a, ok := c.Result(true, rules != nil); ok {
			s.aliases[loc] = []domain.Alias{a}
		}
	}
}

// linkTarget returns the location a link entry points at.
func linkTarget(loc, resolved string) (string, error) {
	if resolved == "" {
		return "", fmt.Errorf("link %q has no target", loc)
	}
	if strings.ContainsAny(resolved, "\\\x00") || strings.HasPrefix(resolved, "/") || strings.Contains(resolved, ":") {
		return "", fmt.Errorf("link %q has an invalid target %q", loc, resolved)
	}
	t := path.Clean(resolved)
	if t == "." {
		t = ""
	}
	return t, nil
}

// resolve finds the location that satisfies a dependency on name from
// the package or directory at from, the way Node.js resolves modules: the
// nearest node_modules directory holding name, walking up to the root.
// It returns "" and false when the lockfile has no such location.
func (s *v2) resolve(from, name string) (string, bool) {
	dir := from
	for {
		if path.Base(dir) != "node_modules" {
			cand := "node_modules/" + name
			if dir != "" {
				cand = dir + "/" + cand
			}
			if _, ok := s.entries[cand]; ok {
				return cand, true
			}
		}
		if dir == "" {
			return "", false
		}
		dir = path.Dir(dir)
		if dir == "." || dir == ".." || strings.HasSuffix(dir, "/..") {
			dir = ""
		}
	}
}

// addEdges adds the dependency edges of the package at loc.
func (s *v2) addEdges(loc string) error {
	from, ok := s.keys[loc]
	if !ok {
		return nil
	}
	e := s.entries[loc]
	for _, d := range declarations(e.Dependencies, e.OptionalDependencies, e.PeerDependencies, nil, false) {
		to, ok := s.target(loc, d.name)
		if !ok || to == from {
			// Missing (an optional dependency for another platform, an
			// unmet peer) or a first-party directory, whose own
			// dependencies are roots.
			continue
		}
		if err := s.g.AddScopedEdge(from, to, d.scope); err != nil {
			return fmt.Errorf("location %q: %w", loc, err)
		}
	}
	return nil
}

// target resolves a dependency to the graph key of a package.
func (s *v2) target(from, name string) (string, bool) {
	loc, ok := s.resolve(from, name)
	if !ok {
		return "", false
	}
	key, ok := s.keys[loc]
	return key, ok
}

// addRoots marks the dependencies of the first-party directories as the
// direct dependencies of the project.
func (s *v2) addRoots() error {
	for _, fp := range slices.Sorted(maps.Keys(s.firstParty)) {
		e, ok := s.entries[fp]
		if !ok {
			continue // a link to a directory the lockfile does not describe
		}
		base := s.firstParty[fp]
		for _, d := range declarations(e.Dependencies, e.OptionalDependencies, e.PeerDependencies, e.DevDependencies, true) {
			loc, ok := s.resolve(fp, d.name)
			if !ok {
				continue
			}
			pkg, ok := s.pkgs[loc]
			if !ok {
				continue // another first-party directory
			}
			if err := addRoot(s.g, pkg, weaker(base, d.scope)); err != nil {
				return err
			}
		}
	}
	return nil
}

// addRoot marks pkg as a direct dependency declared with scope. The
// package is added again with that scope so the graph keeps the most
// important declaration.
func addRoot(g *domain.DependencyGraph, pkg *domain.Package, scope domain.Scope) error {
	cp := *pkg
	cp.Scope = scope
	key, err := g.AddPackage(&cp)
	if err != nil {
		return err
	}
	return g.AddRoot(key)
}
