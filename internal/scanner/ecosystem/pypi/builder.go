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
	return &domain.ParseResult{Graph: b.g, Requirements: b.reqs}, nil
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
