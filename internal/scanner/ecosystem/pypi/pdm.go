// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"fmt"
	"io/fs"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

type pdmFile struct {
	Metadata struct {
		LockVersion string   `toml:"lock_version"`
		Groups      []string `toml:"groups"`
		// Files holds the release files by "name version" in older
		// lockfiles; later versions keep them in the packages.
		Files map[string][]lockFile `toml:"files"`
	} `toml:"metadata"`
	Package []pdmPackage `toml:"package"`
}

type pdmPackage struct {
	Name         string   `toml:"name"`
	Version      string   `toml:"version"`
	Groups       []string `toml:"groups"`
	Extras       []string `toml:"extras"`
	Dependencies []string `toml:"dependencies"`
	Git          string   `toml:"git"`
	Ref          string   `toml:"ref"`
	Revision     string   `toml:"revision"`
	URL          string   `toml:"url"`
	Path         string   `toml:"path"`
	Editable     bool     `toml:"editable"`

	Files []lockFile `toml:"files"`
}

// parsePDM parses a PDM lockfile (lock_version 3.x and 4.x). PDM does not
// record the project's own dependencies in the lockfile, so direct
// dependencies come from the pyproject.toml next to it.
func parsePDM(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	var f pdmFile
	if _, err := toml.Decode(string(data), &f); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	major, _, _ := strings.Cut(f.Metadata.LockVersion, ".")
	if major != "3" && major != "4" {
		return nil, fmt.Errorf("%s: unsupported lock_version %q (supported: 3.x, 4.x)", p, f.Metadata.LockVersion)
	}
	proj, err := readPyproject(fsys, p)
	if err != nil {
		return nil, err
	}
	b := newBuilder(ctx)
	lines := headerLines(data, "[[package]]")
	// PDM writes one entry per package and one more per set of extras
	// used ("name" with "extras = [...]"); both describe the same
	// installed release and are merged into one node.
	nodes := make([]*lockNode, len(f.Package))
	byName := map[string][]*lockNode{}
	byID := map[string]*lockNode{}
	for i, pk := range f.Package {
		if !validName(pk.Name) {
			return nil, fmt.Errorf("%s: package %d has an invalid name %q", p, i+1, pk.Name)
		}
		local := pk.Path != "" || (pk.Editable && pk.Git == "" && pk.URL == "")
		q, o := pdmSource(pk)
		o.Artifacts = artifacts(append(pk.Files, f.Metadata.Files[pk.Name+" "+pk.Version]...))
		id := normalizeName(pk.Name) + "\x00" + normalizeVersion(pk.Version) + "\x00" + pk.Git + pk.URL + pk.Path
		if n, ok := byID[id]; ok {
			n.scope = bestScope(n.scope, pdmScope(pk.Groups, proj))
			nodes[i] = n
			if n.key != "" {
				// The entry may record other files than the first one.
				if _, err := b.addFrom(pk.Name, n.version, q, n.scope, domain.RelationshipUnknown,
					domain.Location{Path: p, Line: n.line}, o); err != nil {
					return nil, fmt.Errorf("%s: %w", p, err)
				}
				b.setScope(n.key, n.scope)
			}
			continue
		}
		n := &lockNode{name: pk.Name, norm: normalizeName(pk.Name), local: local, line: lineAt(lines, len(f.Package), i)}
		if pk.Version != "" {
			n.version = normalizeVersion(pk.Version)
		}
		n.scope = pdmScope(pk.Groups, proj)
		loc := domain.Location{Path: p, Line: n.line}
		nodes[i], byID[id] = n, n
		byName[n.norm] = append(byName[n.norm], n)
		if local {
			b.requirement(domain.Requirement{
				Name: pk.Name, Kind: domain.RequirementPath, Source: pk.Path,
				Editable: pk.Editable, Scope: n.scope, Location: loc,
			})
			continue
		}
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
	deps := map[*lockNode][]pep508{}
	for i, pk := range f.Package {
		n := nodes[i]
		for _, s := range pk.Dependencies {
			if strings.HasPrefix(s, "-e ") {
				s = strings.TrimSpace(s[3:])
			}
			d, err := parsePEP508(s)
			if err != nil {
				return nil, fmt.Errorf("%s: package %s: %w", p, pk.Name, err)
			}
			deps[n] = append(deps[n], d)
			if n.local {
				continue
			}
			for _, t := range pickNodes(byName[normalizeName(d.Name)], d.Set) {
				if t.local {
					continue
				}
				if err := b.edge(n.key, t.key, domain.ScopeUnknown); err != nil {
					return nil, fmt.Errorf("%s: %w", p, err)
				}
			}
		}
	}
	if proj.found {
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
			for _, d := range deps[n] {
				for _, t := range pickNodes(byName[normalizeName(d.Name)], d.Set) {
					if err := visit(t, scope, seen); err != nil {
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

// pdmSource returns the PURL qualifiers and the recorded source of a
// package. PDM records the index of a package only in the URLs of its
// files, and those only with the "static_urls" strategy.
func pdmSource(pk pdmPackage) (map[string]string, domain.Origin) {
	switch {
	case pk.Git != "":
		ref := pk.Revision
		if ref == "" {
			ref = pk.Ref
		}
		u := "git+" + stripCredentials(pk.Git)
		if ref != "" {
			u += "@" + ref
		}
		return map[string]string{"vcs_url": u}, domain.Origin{VCS: true, Resolved: "git+" + pk.Git + "#" + ref}
	case pk.URL != "":
		return map[string]string{"download_url": stripCredentials(pk.URL)}, domain.Origin{Resolved: pk.URL}
	}
	return nil, domain.Origin{}
}

// pdmScope derives a scope from the PDM groups of a package: "default" is
// production; the optional dependency groups and development groups of
// the pyproject.toml give optional and dev. Without that information the
// scope is unknown (treated as production).
func pdmScope(groups []string, proj projectDeps) domain.Scope {
	scope := domain.Scope("")
	known := false
	for _, g := range groups {
		ng := normalizeName(g)
		var s domain.Scope
		switch {
		case g == "default":
			s = domain.ScopeProd
		case proj.optionalGroups[ng]:
			s = domain.ScopeOptional
		case proj.devGroups[ng]:
			s = domain.ScopeDev
		default:
			return domain.ScopeUnknown
		}
		if !known {
			scope, known = s, true
		} else {
			scope = bestScope(scope, s)
		}
	}
	return scope
}
