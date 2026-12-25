// SPDX-License-Identifier: AGPL-3.0-or-later

package bun

import (
	"path"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// checkAliases compares the names under which packages are installed with the
// package.json of every workspace, and otherwise with what the lockfile
// records of the packages that depend on them. The declarations that the
// lockfile repeats for the workspaces are copies, which are not used.
func (b *builder) checkAliases() {
	dir := path.Dir(b.file)
	rules := npm.ReadReplacements(b.fsys, dir)
	checks := map[*entry]*npm.AliasCheck{}
	for _, e := range b.doc.entries {
		if e.kind.firstParty() {
			continue
		}
		c := &npm.AliasCheck{
			Name: e.segs[len(e.segs)-1], Real: e.name, Location: domain.Location{Path: b.file, Line: e.line}, Bundled: e.bundled,
		}
		if c.Name != c.Real && rules.Backing(c.Name, nil, c.Real) == npm.BackingConfirmed {
			c.Project(npm.BackingConfirmed, domain.Location{})
		}
		checks[e] = c
	}
	unknown := func(from []string, deps []dep) {
		for _, d := range deps {
			if t, ok := b.find(from, d.name); ok && checks[t.e] != nil {
				checks[t.e].Project(npm.BackingUnknown, domain.Location{})
			}
		}
	}
	for _, w := range b.doc.workspaces {
		m := npm.ReadManifest(b.fsys, path.Join(dir, w.path))
		from := b.installPath(w)
		if m == nil {
			unknown(from, w.deps) // only the copies are known
			continue
		}
		at := path.Join(dir, w.path, "package.json")
		for _, d := range m.Declarations() {
			if t, ok := b.find(from, d.Name); ok && checks[t.e] != nil {
				c := checks[t.e]
				c.Project(rules.Backing(d.Name, []string{d.Spec}, c.Real), domain.Location{Path: at, Line: d.Line})
			}
		}
	}
	for _, e := range b.doc.entries {
		if e.kind.firstParty() {
			unknown(e.segs, e.deps) // a local directory; its manifest is not read
			continue
		}
		for _, d := range e.deps {
			t, ok := b.find(e.segs, d.name)
			if !ok || checks[t.e] == nil {
				continue
			}
			if c := checks[t.e]; c.Name != c.Real {
				c.Package(npm.SpecBacking(d.name, d.spec, c.Real), domain.Location{Path: b.file, Line: e.line})
			}
		}
	}
	b.aliases = map[*entry][]domain.Alias{}
	for e, c := range checks {
		if a, ok := c.Result(true, rules != nil); ok {
			b.aliases[e] = []domain.Alias{a}
		}
	}
}
