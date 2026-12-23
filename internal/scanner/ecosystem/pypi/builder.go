// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"fmt"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// builder accumulates the packages, edges, roots and requirements of one
// parse result.
type builder struct {
	ctx   context.Context
	g     *domain.DependencyGraph
	reqs  []domain.Requirement
	regs  []domain.RegistryRef
	steps int
}

func newBuilder(ctx context.Context) *builder {
	return &builder{ctx: ctx, g: domain.NewDependencyGraph()}
}

// tick checks for cancellation every few hundred steps.
func (b *builder) tick() error {
	b.steps++
	if b.steps%256 == 0 {
		return b.ctx.Err()
	}
	return nil
}

// add adds a PyPI package and returns its key.
func (b *builder) add(name, version string, qualifiers map[string]string, scope domain.Scope, rel domain.Relationship, loc domain.Location) (string, error) {
	return b.addFrom(name, version, qualifiers, scope, rel, loc, domain.Origin{})
}

// addFrom is like add, with what the file records about the source and the
// hashes of the package. The location of o is set to loc.
func (b *builder) addFrom(name, version string, qualifiers map[string]string, scope domain.Scope, rel domain.Relationship, loc domain.Location, o domain.Origin) (string, error) {
	if err := b.tick(); err != nil {
		return "", err
	}
	if version == "" {
		return "", fmt.Errorf("package %q has no version", name)
	}
	p, err := domain.NewPackage(purl(name, version, qualifiers), name, scope, rel, loc)
	if err != nil {
		return "", fmt.Errorf("package %s %s: %w", name, version, err)
	}
	o.Location = loc
	p.Origins = []domain.Origin{o}
	return b.g.AddPackage(p)
}

// root marks key as a direct dependency.
func (b *builder) root(key string) error { return b.g.AddRoot(key) }

// edge adds a dependency edge; self edges are ignored (a package that
// depends on itself with extras, as PDM records them).
func (b *builder) edge(from, to string, scope domain.Scope) error {
	if from == to {
		return nil
	}
	if err := b.tick(); err != nil {
		return err
	}
	return b.g.AddScopedEdge(from, to, scope)
}

// registry records a registry the file declares for all packages.
func (b *builder) registry(kind domain.RegistryKind, url string, loc domain.Location) {
	b.regs = append(b.regs, domain.RegistryRef{Ecosystem: domain.EcosystemPyPI, Kind: kind, URL: url, Location: loc})
}

// lockFile is one release file of a TOML lockfile: Poetry and PDM record
// "file" or "url", uv "url", "path" or "filename".
type lockFile struct {
	File     string `toml:"file"`
	Filename string `toml:"filename"`
	Path     string `toml:"path"`
	URL      string `toml:"url"`
	Hash     string `toml:"hash"`
}

func artifacts(files []lockFile) []domain.Artifact {
	var out []domain.Artifact
	for _, f := range files {
		name := f.File
		for _, alt := range []string{f.Filename, f.Path} {
			if name == "" {
				name = alt
			}
		}
		out = append(out, domain.Artifact{URL: f.URL, File: name, Integrity: f.Hash})
	}
	return out
}

// requirement records a declared dependency.
func (b *builder) requirement(r domain.Requirement) {
	r.Ecosystem = domain.EcosystemPyPI
	b.reqs = append(b.reqs, r)
}

func (b *builder) result() (*domain.ParseResult, error) {
	if err := b.ctx.Err(); err != nil {
		return nil, err
	}
	for i := range b.reqs {
		if err := b.reqs[i].Validate(); err != nil {
			return nil, fmt.Errorf("requirement %q: %w", b.reqs[i].Name, err)
		}
	}
	return &domain.ParseResult{Graph: b.g, Requirements: b.reqs, Registries: b.regs}, nil
}

// setScope records a declared scope of an existing package, used for roots
// whose scope comes from the project's own declaration. An unknown scope is
// replaced; otherwise the more important scope is kept.
func (b *builder) setScope(key string, scope domain.Scope) {
	p, ok := b.g.Package(key)
	if !ok || scope == domain.ScopeUnknown {
		return
	}
	if p.Scope == domain.ScopeUnknown {
		p.Scope = scope
		return
	}
	p.Scope = bestScope(p.Scope, scope)
}
