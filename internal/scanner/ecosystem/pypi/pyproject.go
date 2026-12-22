// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"fmt"
	"io/fs"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// projectDeps are the direct dependencies a pyproject.toml declares.
type projectDeps struct {
	// found is set when a pyproject.toml was read.
	found bool
	// path is the location of the pyproject.toml.
	path string
	// direct maps normalized names to the most important declared scope.
	direct map[string]domain.Scope
	// optionalGroups and devGroups hold the normalized names of the
	// optional dependency groups (extras) and development groups.
	optionalGroups map[string]bool
	devGroups      map[string]bool
}

func (d *projectDeps) declare(name string, scope domain.Scope) {
	n := normalizeName(name)
	if cur, ok := d.direct[n]; ok {
		d.direct[n] = bestScope(cur, scope)
		return
	}
	d.direct[n] = scope
}

// pyprojectFile is the subset of pyproject.toml that declares
// dependencies: PEP 621 [project], PEP 735 [dependency-groups] and the
// tool tables of Poetry, PDM and uv.
type pyprojectFile struct {
	Project struct {
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
	} `toml:"project"`
	DependencyGroups map[string][]any `toml:"dependency-groups"`
	Tool             struct {
		Poetry struct {
			Dependencies    map[string]any `toml:"dependencies"`
			DevDependencies map[string]any `toml:"dev-dependencies"`
			Group           map[string]struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"group"`
		} `toml:"poetry"`
		PDM struct {
			DevDependencies map[string][]string `toml:"dev-dependencies"`
		} `toml:"pdm"`
		UV struct {
			DevDependencies []string `toml:"dev-dependencies"`
		} `toml:"uv"`
	} `toml:"tool"`
}

// readPyproject reads the pyproject.toml next to a lockfile. A missing file
// is not an error: found stays false and callers report direct and
// transitive dependencies as unknown.
func readPyproject(fsys fs.FS, lockPath string) (projectDeps, error) {
	d := projectDeps{
		path:           sibling(lockPath, pyproject),
		direct:         map[string]domain.Scope{},
		optionalGroups: map[string]bool{},
		devGroups:      map[string]bool{},
	}
	data, err := readOptional(fsys, d.path)
	if err != nil || data == nil {
		return d, err
	}
	var f pyprojectFile
	if _, err := toml.Decode(string(data), &f); err != nil {
		return d, fmt.Errorf("%s: %w", d.path, err)
	}
	d.found = true
	pep508s := func(list []string, scope domain.Scope) error {
		for _, s := range list {
			r, err := parsePEP508(s)
			if err != nil {
				return fmt.Errorf("%s: %w", d.path, err)
			}
			d.declare(r.Name, scope)
		}
		return nil
	}
	if err := pep508s(f.Project.Dependencies, domain.ScopeProd); err != nil {
		return d, err
	}
	for g, list := range f.Project.OptionalDependencies {
		d.optionalGroups[normalizeName(g)] = true
		if err := pep508s(list, domain.ScopeOptional); err != nil {
			return d, err
		}
	}
	for g, list := range f.DependencyGroups {
		d.devGroups[normalizeName(g)] = true
		for _, item := range list {
			switch v := item.(type) {
			case string:
				if err := pep508s([]string{v}, domain.ScopeDev); err != nil {
					return d, err
				}
			case map[string]any:
				// {include-group = "..."}: the included group's own
				// entries are declared there.
			default:
				return d, fmt.Errorf("%s: dependency group %q has an entry of type %T", d.path, g, item)
			}
		}
	}
	poetry := func(deps map[string]any, scope domain.Scope) error {
		for name, spec := range deps {
			if name == "python" {
				continue
			}
			if !validName(name) {
				return fmt.Errorf("%s: invalid dependency name %q", d.path, name)
			}
			s := scope
			if t, ok := spec.(map[string]any); ok && t["optional"] == true && scope == domain.ScopeProd {
				s = domain.ScopeOptional
			}
			d.declare(name, s)
		}
		return nil
	}
	if err := poetry(f.Tool.Poetry.Dependencies, domain.ScopeProd); err != nil {
		return d, err
	}
	if err := poetry(f.Tool.Poetry.DevDependencies, domain.ScopeDev); err != nil {
		return d, err
	}
	for g, grp := range f.Tool.Poetry.Group {
		scope := domain.ScopeDev
		if g == "main" {
			scope = domain.ScopeProd
		} else {
			d.devGroups[normalizeName(g)] = true
		}
		if err := poetry(grp.Dependencies, scope); err != nil {
			return d, err
		}
	}
	for g, list := range f.Tool.PDM.DevDependencies {
		d.devGroups[normalizeName(g)] = true
		if err := pep508sPDM(&d, list); err != nil {
			return d, err
		}
	}
	if err := pep508s(f.Tool.UV.DevDependencies, domain.ScopeDev); err != nil {
		return d, err
	}
	return d, nil
}

// pep508sPDM declares PDM development dependencies. PDM also accepts
// editable entries ("-e path" or "-e name @ url") there.
func pep508sPDM(d *projectDeps, list []string) error {
	for _, s := range list {
		if len(s) > 3 && s[:3] == "-e " {
			// An editable entry ("-e path#egg=name" or "-e name @ url")
			// names a first-party or VCS package; it is declared by name
			// so the lockfile entry can be matched.
			e, err := directEntry(s[3:], domain.Location{Path: d.path}, true)
			if err != nil {
				return fmt.Errorf("%s: %w", d.path, err)
			}
			if e.req.Name != "" {
				d.declare(e.req.Name, domain.ScopeDev)
			}
			continue
		}
		r, err := parsePEP508(s)
		if err != nil {
			return fmt.Errorf("%s: %w", d.path, err)
		}
		d.declare(r.Name, domain.ScopeDev)
	}
	return nil
}
