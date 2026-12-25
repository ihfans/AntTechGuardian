// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// aliasKey is a name under which an entry is installed.
type aliasKey struct {
	e    *entry
	name string
}

// aliasChecks holds what is known about the names of the entries.
type aliasChecks struct {
	b      *builder
	checks map[aliasKey]*npm.AliasCheck
}

func (a *aliasChecks) get(e *entry, name string, line int) *npm.AliasCheck {
	k := aliasKey{e, name}
	c := a.checks[k]
	if c == nil {
		c = &npm.AliasCheck{Name: name, Real: e.name, Location: domain.Location{Path: a.b.file, Line: line}}
		a.checks[k] = c
	}
	return c
}

// checkAliases compares the names under which packages are installed with the
// package.json files of the project.
func (b *builder) checkAliases() {
	a := &aliasChecks{b: b, checks: map[aliasKey]*npm.AliasCheck{}}
	if b.lf.berry {
		a.berry()
	} else {
		a.v1()
	}
	b.aliases = map[*entry][]domain.Alias{}
	for k, c := range a.checks {
		if al, ok := c.Result(false, true); ok {
			b.aliases[k.e] = append(b.aliases[k.e], al)
		}
	}
	for _, as := range b.aliases {
		slices.SortFunc(as, domain.CompareAliases)
	}
}

// berry checks a lockfile of Yarn 2 or later. The keys of an entry repeat
// what was asked for, after the "resolutions" of the project were applied, so
// a key that asks for another package than the entry resolves to is wrong
// whatever the project declares.
func (a *aliasChecks) berry() {
	b := a.b
	for _, e := range b.lf.entries {
		if e.kind != kindPackage {
			continue
		}
		for _, d := range e.descriptors {
			name, rng, err := splitDescriptor(d)
			if err != nil {
				continue
			}
			rng, _, _ = strings.Cut(rng, "::")
			at := domain.Location{Path: b.file, Line: e.line}
			if backing := npm.SpecBacking(name, rng, e.name); backing == npm.BackingRefuted {
				a.get(e, name, e.line).Project(backing, at)
			} else if name != e.name {
				a.get(e, name, e.line).Package(backing, at)
			}
		}
	}
	for _, e := range b.lf.entries {
		var m *npm.Manifest
		file := path.Join(b.dir, e.wsPath, manifestName)
		if e.kind == kindWorkspace {
			m = npm.ReadManifest(b.fsys, path.Join(b.dir, e.wsPath))
		}
		for _, d := range e.deps {
			t, err := b.resolve(e, d)
			if err != nil || t == nil || t.kind != kindPackage {
				continue // an error is reported when the edges are added
			}
			if e.kind == kindWorkspace {
				backing, line := b.declaredBacking(e, m, d, t.name)
				a.get(t, d.name, t.line).Project(backing, domain.Location{Path: file, Line: line})
			} else if backing, _ := b.overrideBacking(e, d, t.name); d.name != t.name && backing == npm.BackingConfirmed {
				a.get(t, d.name, t.line).Project(backing, domain.Location{})
			}
		}
	}
}

// declaredBacking says whether the manifest m of the workspace e asks for the
// package real with its dependency d, and where.
func (b *builder) declaredBacking(e *entry, m *npm.Manifest, d dep, real string) (npm.Backing, int) {
	specs, line := m.Specs(d.name)
	if len(specs) == 0 {
		backing, _ := b.overrideBacking(e, d, real)
		if backing == npm.BackingRefuted {
			backing = npm.BackingUnknown // no declaration to compare with
		}
		return backing, 0
	}
	out := npm.BackingRefuted
	for _, spec := range specs {
		backing, applies := b.overrideBacking(e, dep{name: d.name, rng: spec}, real)
		if !applies {
			backing = b.rangeBacking(d.name, spec, real)
		}
		switch backing {
		case npm.BackingConfirmed:
			return backing, line
		case npm.BackingUnknown:
			out = backing
		case npm.BackingRefuted:
		}
	}
	return out, line
}

// overrideBacking says whether the "resolutions" of the project ask for the
// package real in place of the dependency d, if one applies to it.
func (b *builder) overrideBacking(e *entry, d dep, real string) (backing npm.Backing, applies bool) {
	for _, o := range b.overrides {
		if o.applies(e, d) {
			return b.rangeBacking(d.name, o.spec, real), true
		}
	}
	return npm.BackingUnknown, false
}

func (b *builder) rangeBacking(name, rng, real string) npm.Backing {
	if strings.HasPrefix(rng, "catalog:") {
		c, err := b.catalogRange(name, rng)
		if err != nil {
			return npm.BackingUnknown
		}
		rng = c
	}
	return npm.SpecBacking(name, rng, real)
}

// v1 checks a lockfile of Yarn 1. It has no copy of the declarations of the
// project: a dependency is found by the declaration itself, so one of the
// project confirms the key it finds. An entry is named after its keys (see
// [builder.splitEntries]), which leaves the aliases that only packages ask
// for.
func (a *aliasChecks) v1() {
	b := a.b
	for _, e := range b.lf.entries {
		for _, d := range e.deps {
			t, err := b.resolve(e, d)
			if err != nil || t == nil || t.kind != kindPackage || t.name == d.name {
				continue
			}
			backing := npm.SpecBacking(d.name, d.rng, t.name)
			c := a.get(t, d.name, t.line)
			if backing == npm.BackingRefuted {
				// Only the "resolutions" give the key another name.
				c.Project(npm.BackingConfirmed, domain.Location{})
			} else {
				c.Package(backing, domain.Location{Path: b.file, Line: e.line})
			}
		}
	}
	for _, mf := range b.manifests {
		for _, d := range mf.m.Declarations() {
			if t, ok := b.lf.lookup(nil, d.Name, d.Spec); ok && t.kind == kindPackage && t.name != d.Name {
				a.get(t, d.Name, t.line).Project(npm.BackingConfirmed, domain.Location{})
			}
		}
	}
}
