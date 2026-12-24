// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"fmt"
	"io/fs"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// uvLockVersion is the lockfile schema version this parser reads. uv
// rejects lockfiles with a greater schema version, and so does this
// parser; revisions are backwards compatible changes and are all accepted.
const uvLockVersion = 1

type uvFile struct {
	Version  int `toml:"version"`
	Revision int `toml:"revision"`
	Manifest struct {
		Members          []string                   `toml:"members"`
		Requirements     []uvRequirement            `toml:"requirements"`
		DependencyGroups map[string][]uvRequirement `toml:"dependency-groups"`
	} `toml:"manifest"`
	Package []uvPackage `toml:"package"`
}

type uvRequirement struct {
	Name string `toml:"name"`
}

type uvSource struct {
	Registry  string `toml:"registry"`
	Git       string `toml:"git"`
	URL       string `toml:"url"`
	Path      string `toml:"path"`
	Directory string `toml:"directory"`
	Editable  string `toml:"editable"`
	Virtual   string `toml:"virtual"`
}

func (s uvSource) local() bool {
	return s.Path != "" || s.Directory != "" || s.Editable != "" || s.Virtual != ""
}

func (s uvSource) localPath() string {
	for _, v := range []string{s.Editable, s.Virtual, s.Directory, s.Path} {
		if v != "" {
			return v
		}
	}
	return ""
}

type uvDep struct {
	Name    string    `toml:"name"`
	Version string    `toml:"version"`
	Source  *uvSource `toml:"source"`
	Extra   []string  `toml:"extra"`
	Marker  string    `toml:"marker"`
}

type uvPackage struct {
	Name                 string             `toml:"name"`
	Version              string             `toml:"version"`
	Source               uvSource           `toml:"source"`
	Dependencies         []uvDep            `toml:"dependencies"`
	OptionalDependencies map[string][]uvDep `toml:"optional-dependencies"`
	DevDependencies      map[string][]uvDep `toml:"dev-dependencies"`
	Sdist                *lockFile          `toml:"sdist"`
	Wheels               []lockFile         `toml:"wheels"`
}

// origin returns what the lockfile records about the source of a package.
func (pk *uvPackage) origin() domain.Origin {
	files := pk.Wheels
	if pk.Sdist != nil {
		files = append([]lockFile{*pk.Sdist}, files...)
	}
	o := domain.Origin{Registry: pk.Source.Registry, Artifacts: artifacts(files)}
	switch {
	case pk.Source.Registry != "":
	case pk.Source.Git != "":
		o.VCS, o.Resolved = true, "git+"+pk.Source.Git
	default:
		o.Resolved = pk.Source.URL
	}
	return o
}

// parseUV parses a uv lockfile (schema version 1, any revision). The
// lockfile records the workspace members (the project itself) with their
// dependencies, so direct dependencies come from the lockfile alone.
func parseUV(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	var f uvFile
	if _, err := toml.Decode(string(data), &f); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if f.Version != uvLockVersion {
		return nil, fmt.Errorf("%s: unsupported lockfile version %d (supported: %d)", p, f.Version, uvLockVersion)
	}
	b := newBuilder(ctx)
	lines := headerLines(data, "[[package]]")
	nodes := make([]*lockNode, len(f.Package))
	byName := map[string][]int{}
	members := map[string]bool{}
	for _, m := range f.Manifest.Members {
		members[normalizeName(m)] = true
	}
	hasRoots := len(members) > 0 || len(f.Manifest.Requirements) > 0 || len(f.Manifest.DependencyGroups) > 0
	for _, pk := range f.Package {
		if pk.Source.Editable == "." || pk.Source.Virtual == "." {
			hasRoots = true
		}
	}
	for i, pk := range f.Package {
		if !validName(pk.Name) {
			return nil, fmt.Errorf("%s: package %d has an invalid name %q", p, i+1, pk.Name)
		}
		n := &lockNode{name: pk.Name, norm: normalizeName(pk.Name), version: pk.Version, local: pk.Source.local(), line: lineAt(lines, len(f.Package), i)}
		if n.version != "" {
			n.version = normalizeVersion(n.version)
		}
		nodes[i] = n
		byName[n.norm] = append(byName[n.norm], i)
		loc := domain.Location{Path: p, Line: n.line}
		if n.local {
			if !isUVMember(pk, members) {
				b.requirement(domain.Requirement{
					Name: pk.Name, Kind: domain.RequirementPath, Source: pk.Source.localPath(),
					Editable: pk.Source.Editable != "", Location: loc,
				})
			}
			continue
		}
		q, err := uvQualifiers(pk.Source)
		if err != nil {
			return nil, fmt.Errorf("%s: package %s: %w", p, pk.Name, err)
		}
		rel := domain.RelationshipUnknown
		if hasRoots {
			rel = domain.RelationshipTransitive
		}
		key, err := b.addFrom(pk.Name, n.version, q, domain.ScopeUnknown, rel, loc, pk.origin())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		n.key = key
	}
	resolve := func(from string, d uvDep) (int, error) {
		cands := byName[normalizeName(d.Name)]
		var out []int
		for _, c := range cands {
			if d.Version != "" && nodes[c].version != normalizeVersion(d.Version) {
				continue
			}
			if d.Source != nil && *d.Source != f.Package[c].Source {
				continue
			}
			out = append(out, c)
		}
		switch len(out) {
		case 0:
			return 0, fmt.Errorf("%s depends on %s, which is not in the lockfile", from, d.Name)
		case 1:
			return out[0], nil
		}
		return 0, fmt.Errorf("%s depends on %s, which matches %d packages", from, d.Name, len(out))
	}
	// Extras that some dependent activates are needed like regular
	// dependencies; the others are optional.
	activated := map[int]map[string]bool{}
	for _, pk := range f.Package {
		for _, d := range allUVDeps(pk) {
			if len(d.Extra) == 0 {
				continue
			}
			t, err := resolve(pk.Name, d)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			if activated[t] == nil {
				activated[t] = map[string]bool{}
			}
			for _, e := range d.Extra {
				activated[t][normalizeName(e)] = true
			}
		}
	}
	for i, pk := range f.Package {
		if nodes[i].local {
			continue
		}
		add := func(deps []uvDep, scope domain.Scope) error {
			for _, d := range deps {
				t, err := resolve(pk.Name, d)
				if err != nil {
					return err
				}
				if nodes[t].local {
					continue
				}
				if err := b.edge(nodes[i].key, nodes[t].key, scope); err != nil {
					return err
				}
			}
			return nil
		}
		if err := add(pk.Dependencies, domain.ScopeUnknown); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		for _, extra := range sortedKeys(pk.OptionalDependencies) {
			scope := domain.ScopeOptional
			if activated[i][normalizeName(extra)] {
				scope = domain.ScopeUnknown
			}
			if err := add(pk.OptionalDependencies[extra], scope); err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
		}
		for _, g := range sortedKeys(pk.DevDependencies) {
			if err := add(pk.DevDependencies[g], domain.ScopeDev); err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
		}
	}
	// Roots: walk from the workspace members through local packages,
	// which are first-party code, to the registry packages they need.
	best := map[int]domain.Scope{}
	var visit func(i int, scope domain.Scope, member bool) error
	visit = func(i int, scope domain.Scope, member bool) error {
		if err := b.tick(); err != nil {
			return err
		}
		n := nodes[i]
		if !n.local {
			b.setScope(n.key, scope)
			return b.root(n.key)
		}
		if cur, ok := best[i]; ok && scopeRank(cur) >= scopeRank(scope) {
			return nil
		}
		best[i] = scope
		pk := f.Package[i]
		walk := func(deps []uvDep, s domain.Scope) error {
			for _, d := range deps {
				t, err := resolve(pk.Name, d)
				if err != nil {
					return err
				}
				if err := visit(t, weakestScope(scope, s), false); err != nil {
					return err
				}
			}
			return nil
		}
		if err := walk(pk.Dependencies, domain.ScopeProd); err != nil {
			return err
		}
		for _, extra := range sortedKeys(pk.OptionalDependencies) {
			if err := walk(pk.OptionalDependencies[extra], domain.ScopeOptional); err != nil {
				return err
			}
		}
		if member {
			for _, g := range sortedKeys(pk.DevDependencies) {
				if err := walk(pk.DevDependencies[g], domain.ScopeDev); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for i, pk := range f.Package {
		if nodes[i].local && isUVMember(pk, members) {
			if err := visit(i, domain.ScopeProd, true); err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
		}
	}
	manifestRoots := func(reqs []uvRequirement, scope domain.Scope) error {
		for _, r := range reqs {
			for _, c := range byName[normalizeName(r.Name)] {
				if err := visit(c, scope, false); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := manifestRoots(f.Manifest.Requirements, domain.ScopeProd); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	for _, g := range sortedKeys(f.Manifest.DependencyGroups) {
		if err := manifestRoots(f.Manifest.DependencyGroups[g], domain.ScopeDev); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	return b.result()
}

// isUVMember reports whether a local package is a workspace member: listed
// in [manifest] members, or the project at the lockfile's directory.
func isUVMember(pk uvPackage, members map[string]bool) bool {
	if !pk.Source.local() {
		return false
	}
	if members[normalizeName(pk.Name)] {
		return true
	}
	return pk.Source.Editable == "." || pk.Source.Virtual == "."
}

func allUVDeps(pk uvPackage) []uvDep {
	out := append([]uvDep(nil), pk.Dependencies...)
	for _, k := range sortedKeys(pk.OptionalDependencies) {
		out = append(out, pk.OptionalDependencies[k]...)
	}
	for _, k := range sortedKeys(pk.DevDependencies) {
		out = append(out, pk.DevDependencies[k]...)
	}
	return out
}

// uvQualifiers returns the PURL qualifiers of a non-local uv source.
func uvQualifiers(s uvSource) (map[string]string, error) {
	switch {
	case s.Registry != "":
		if strings.TrimSuffix(s.Registry, "/") == "https://pypi.org/simple" {
			return nil, nil
		}
		return map[string]string{"repository_url": stripCredentials(s.Registry)}, nil
	case s.Git != "":
		// uv writes "https://host/repo?rev=...#<commit>".
		base, commit, _ := strings.Cut(registryurl.HideMisplacedCredentials(s.Git), "#")
		base = stripCredentials(base)
		if commit == "" {
			return map[string]string{"vcs_url": "git+" + base}, nil
		}
		return map[string]string{"vcs_url": "git+" + base + "@" + commit}, nil
	case s.URL != "":
		return map[string]string{"download_url": stripCredentials(s.URL)}, nil
	}
	return nil, fmt.Errorf("package has no source")
}
