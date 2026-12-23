// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
)

type poetryFile struct {
	Package  []poetryPackage `toml:"package"`
	Metadata struct {
		LockVersion string `toml:"lock-version"`
		// Files holds the release files by package name in lock-version
		// 1.x; later versions keep them in the packages.
		Files map[string][]lockFile `toml:"files"`
	} `toml:"metadata"`
}

type poetryPackage struct {
	Name         string         `toml:"name"`
	Version      string         `toml:"version"`
	Optional     bool           `toml:"optional"`
	Category     string         `toml:"category"`
	Groups       []string       `toml:"groups"`
	Dependencies map[string]any `toml:"dependencies"`
	Files        []lockFile     `toml:"files"`
	Source       struct {
		Type              string `toml:"type"`
		URL               string `toml:"url"`
		Reference         string `toml:"reference"`
		ResolvedReference string `toml:"resolved_reference"`
	} `toml:"source"`
}

// lockNode is a package of a lockfile, shared by the TOML lockfile parsers.
type lockNode struct {
	name    string // as written
	norm    string // normalized
	version string
	// local is set for packages installed from a local file or directory,
	// which are first-party code rather than registry packages.
	local bool
	key   string // graph key, empty for local packages
	line  int
	scope domain.Scope
}

// parsePoetry parses a Poetry lockfile (lock-version 1.x and 2.x).
// Poetry does not record the project's own dependencies in the lockfile,
// so direct dependencies come from the pyproject.toml next to it.
func parsePoetry(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	var f poetryFile
	if _, err := toml.Decode(string(data), &f); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	major, _, _ := strings.Cut(f.Metadata.LockVersion, ".")
	if major != "1" && major != "2" {
		return nil, fmt.Errorf("%s: unsupported lock-version %q (supported: 1.x, 2.x)", p, f.Metadata.LockVersion)
	}
	proj, err := readPyproject(fsys, p)
	if err != nil {
		return nil, err
	}
	b := newBuilder(ctx)
	// The files of [metadata.files] belong to every version of the name.
	versions := map[string]int{}
	shared := map[string][]lockFile{}
	for _, pk := range f.Package {
		versions[normalizeName(pk.Name)]++
	}
	for _, name := range sortedKeys(f.Metadata.Files) {
		n := normalizeName(name)
		for _, lf := range f.Metadata.Files[name] {
			if versions[n] > 1 {
				lf.File = "" // of an unknown version
			}
			shared[n] = append(shared[n], lf)
		}
	}
	lines := headerLines(data, "[[package]]")
	nodes := make([]*lockNode, len(f.Package))
	byName := map[string][]*lockNode{}
	for i, pk := range f.Package {
		if !validName(pk.Name) || pk.Version == "" {
			return nil, fmt.Errorf("%s: package %d has an invalid name %q or no version", p, i+1, pk.Name)
		}
		n := &lockNode{name: pk.Name, norm: normalizeName(pk.Name), version: normalizeVersion(pk.Version), line: lineAt(lines, len(f.Package), i)}
		n.scope = poetryScope(pk)
		loc := domain.Location{Path: p, Line: n.line}
		var q map[string]string
		o := domain.Origin{Artifacts: artifacts(append(pk.Files, shared[n.norm]...))}
		switch pk.Source.Type {
		case "", "legacy":
			if pk.Source.URL != "" {
				o.Registry = pk.Source.URL
				q = map[string]string{"repository_url": stripCredentials(pk.Source.URL)}
			}
		case "git":
			ref := pk.Source.ResolvedReference
			if ref == "" {
				ref = pk.Source.Reference
			}
			q = map[string]string{"vcs_url": "git+" + stripCredentials(pk.Source.URL) + "@" + ref}
			o.VCS, o.Resolved = true, "git+"+pk.Source.URL+"#"+ref
		case "url":
			o.Resolved = pk.Source.URL
			q = map[string]string{"download_url": stripCredentials(pk.Source.URL)}
		case "file", "directory":
			n.local = true
			b.requirement(domain.Requirement{
				Name: pk.Name, Kind: domain.RequirementPath, Source: pk.Source.URL,
				Scope: n.scope, Location: loc,
			})
		default:
			return nil, fmt.Errorf("%s: package %s has an unknown source type %q", p, pk.Name, pk.Source.Type)
		}
		if !n.local {
			rel := domain.RelationshipUnknown
			if proj.found {
				rel = domain.RelationshipTransitive
			}
			key, err := b.addFrom(pk.Name, n.version, q, n.scope, rel, loc, o)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			n.key = key
		}
		nodes[i] = n
		byName[n.norm] = append(byName[n.norm], n)
	}
	// Edges.
	deps := make([][]poetryDep, len(f.Package))
	for i, pk := range f.Package {
		ds, err := poetryDeps(pk.Dependencies)
		if err != nil {
			return nil, fmt.Errorf("%s: package %s: %w", p, pk.Name, err)
		}
		deps[i] = ds
		if nodes[i].local {
			continue
		}
		for _, d := range ds {
			for _, t := range pickNodes(byName[normalizeName(d.name)], d.set) {
				if t.local {
					continue
				}
				if err := b.edge(nodes[i].key, t.key, d.scope); err != nil {
					return nil, fmt.Errorf("%s: %w", p, err)
				}
			}
		}
	}
	if proj.found {
		indexOf := map[*lockNode]int{}
		for i, n := range nodes {
			indexOf[n] = i
		}
		var visit func(n *lockNode, scope domain.Scope, seen map[*lockNode]bool) error
		visit = func(n *lockNode, scope domain.Scope, seen map[*lockNode]bool) error {
			if !n.local {
				b.setScope(n.key, scope)
				return b.root(n.key)
			}
			if seen[n] {
				return nil
			}
			seen[n] = true
			// A local package is part of the project: its dependencies
			// are direct dependencies of the project.
			for _, d := range deps[indexOf[n]] {
				for _, t := range pickNodes(byName[normalizeName(d.name)], d.set) {
					if err := visit(t, weakestScope(scope, d.scope), seen); err != nil {
						return err
					}
				}
			}
			return nil
		}
		for _, name := range sortedKeys(proj.direct) {
			for _, n := range byName[name] {
				if err := visit(n, proj.direct[name], map[*lockNode]bool{}); err != nil {
					return nil, fmt.Errorf("%s: %w", p, err)
				}
			}
		}
	}
	return b.result()
}

// poetryScope derives the scope of a package from its groups (lock-version
// 2.1) or category (older lockfiles). A package in the "main" group is a
// production dependency, or optional when it is only needed for extras.
func poetryScope(pk poetryPackage) domain.Scope {
	main := pk.Category == "main" || slices.Contains(pk.Groups, "main")
	switch {
	case main && pk.Optional:
		return domain.ScopeOptional
	case main:
		return domain.ScopeProd
	case pk.Category == "dev" || len(pk.Groups) > 0:
		return domain.ScopeDev
	case pk.Optional:
		return domain.ScopeOptional
	}
	return domain.ScopeUnknown
}

type poetryDep struct {
	name  string
	set   pep440.SpecifierSet
	scope domain.Scope
}

// poetryDeps decodes the [package.dependencies] table: each value is a
// constraint string, a table with "version", "optional", "markers", or an
// array of such tables for constraints that depend on markers.
func poetryDeps(m map[string]any) ([]poetryDep, error) {
	var out []poetryDep
	for _, name := range sortedKeys(m) {
		if !validName(name) {
			return nil, fmt.Errorf("invalid dependency name %q", name)
		}
		var items []any
		switch v := m[name].(type) {
		case []map[string]any:
			for _, t := range v {
				items = append(items, t)
			}
		case []any:
			items = v
		default:
			items = []any{v}
		}
		if len(items) == 0 {
			return nil, fmt.Errorf("dependency %q has no constraint", name)
		}
		for _, it := range items {
			d := poetryDep{name: name}
			var constraint string
			switch v := it.(type) {
			case string:
				constraint = v
			case map[string]any:
				if s, ok := v["version"].(string); ok {
					constraint = s
				}
				if v["optional"] == true {
					d.scope = domain.ScopeOptional
				}
			default:
				return nil, fmt.Errorf("dependency %q has a value of type %T", name, it)
			}
			d.set = looseSpecifier(constraint)
			out = append(out, d)
		}
	}
	return out, nil
}

// looseSpecifier parses a constraint as a PEP 440 specifier set. Poetry
// constraints such as "^1.2" are not PEP 440; they yield the empty set,
// which matches every candidate, so an edge is never dropped.
func looseSpecifier(s string) pep440.SpecifierSet {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return pep440.SpecifierSet{}
	}
	if set, err := pep440.ParseSpecifierSet(s); err == nil {
		return set
	}
	if v, err := pep440.Parse(s); err == nil {
		return pep440.MustParseSpecifierSet("==" + v.String())
	}
	return pep440.SpecifierSet{}
}

// pickNodes returns the candidates a dependency refers to: all of them when
// there is one name match, otherwise those whose version satisfies set (or
// all of them if none does, so that no edge is lost).
func pickNodes(cands []*lockNode, set pep440.SpecifierSet) []*lockNode {
	if len(cands) <= 1 {
		return cands
	}
	var out []*lockNode
	for _, c := range cands {
		if satisfies(set, c.version) {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return cands
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
