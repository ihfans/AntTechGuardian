// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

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

// add adds a crate and returns its key. source is the recorded source and may hold
// credentials, which only the origin keeps; source and integrity are empty
// for a manifest, which records neither.
func (b *builder) add(name, version string, qualifiers map[string]string, scope domain.Scope, rel domain.Relationship, loc domain.Location, source, integrity string) (string, error) {
	if err := b.tick(); err != nil {
		return "", err
	}
	p, err := domain.NewPackage(purl(name, version, qualifiers), name, scope, rel, loc)
	if err != nil {
		return "", fmt.Errorf("package %s %s: %w", name, version, err)
	}
	p.Resolved, p.Integrity = stripCredentials(source, false), integrity
	p.Origins = []domain.Origin{{Location: loc, Resolved: source, Integrity: integrity}}
	return b.g.AddPackage(p)
}

// root marks key as a direct dependency.
func (b *builder) root(key string) error { return b.g.AddRoot(key) }

// edge adds a dependency edge.
func (b *builder) edge(from, to string) error {
	if err := b.tick(); err != nil {
		return err
	}
	return b.g.AddEdge(from, to)
}

// requirement records a declared dependency.
func (b *builder) requirement(r domain.Requirement) {
	r.Ecosystem = domain.EcosystemCratesIO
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

// setScope records a scope of an existing package. An unknown scope is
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
