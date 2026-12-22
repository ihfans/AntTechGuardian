// SPDX-License-Identifier: AGPL-3.0-or-later

// Package graphtest provides a multi-path fixture for tests of the
// dependency graph builder and its exporters.
package graphtest

import (
	"fmt"

	"github.com/package-url/packageurl-go"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// EvilName is a package name with characters that must be escaped in every
// export format.
const EvilName = "evil\"name\\<x>&\n'}"

// Key returns the graph key of the npm package name@version.
func Key(name, version string) string {
	return packageurl.NewPackageURL(packageurl.TypeNPM, "", name, version, nil, "").ToString()
}

type builder struct {
	g    *domain.DependencyGraph
	path string
}

func (b builder) pkg(name string, scope domain.Scope, rel domain.Relationship) string {
	p, err := domain.NewPackage(Key(name, "1.0.0"), name, scope, rel, domain.Location{Path: b.path})
	if err != nil {
		panic(fmt.Sprintf("graphtest: %v", err))
	}
	key, err := b.g.AddPackage(p)
	if err != nil {
		panic(fmt.Sprintf("graphtest: %v", err))
	}
	return key
}

func (b builder) root(key string) {
	if err := b.g.AddRoot(key); err != nil {
		panic(fmt.Sprintf("graphtest: %v", err))
	}
}

func (b builder) edge(from, to string, scope domain.Scope) {
	if err := b.g.AddScopedEdge(from, to, scope); err != nil {
		panic(fmt.Sprintf("graphtest: %v", err))
	}
}

// Results returns two parse results that together form this graph (all
// packages are npm, version 1.0.0; edges without a label have an unknown
// scope):
//
//	package-lock.json
//	  root app-a (prod)  -> left, right
//	  left               -> shared, devhelper [dev]
//	  right              -> shared             (diamond)
//	  shared             -> cyc1 -> cyc2 -> cyc1 (cycle)
//	  root app-b (prod)  -> opt [optional], peerdep [peer]
//	  opt                -> optchild
//	  root devtool (dev) -> devonly -> devleaf, shared
//	  orphan (transitive, no edges)
//
//	web/package-lock.json
//	  root app-b (again), root extra (dev) -> opt
//	  root EvilName (prod)
//	  left -> shared [dev] (merged with the unscoped edge above)
func Results() []*domain.ParseResult {
	a := builder{g: domain.NewDependencyGraph(), path: "package-lock.json"}
	appA := a.pkg("app-a", domain.ScopeProd, domain.RelationshipUnknown)
	appB := a.pkg("app-b", domain.ScopeProd, domain.RelationshipUnknown)
	devtool := a.pkg("devtool", domain.ScopeDev, domain.RelationshipUnknown)
	left := a.pkg("left", domain.ScopeUnknown, domain.RelationshipUnknown)
	right := a.pkg("right", domain.ScopeUnknown, domain.RelationshipUnknown)
	shared := a.pkg("shared", domain.ScopeUnknown, domain.RelationshipUnknown)
	cyc1 := a.pkg("cyc1", domain.ScopeUnknown, domain.RelationshipUnknown)
	cyc2 := a.pkg("cyc2", domain.ScopeUnknown, domain.RelationshipUnknown)
	devhelper := a.pkg("devhelper", domain.ScopeUnknown, domain.RelationshipUnknown)
	opt := a.pkg("opt", domain.ScopeUnknown, domain.RelationshipUnknown)
	optchild := a.pkg("optchild", domain.ScopeUnknown, domain.RelationshipUnknown)
	peerdep := a.pkg("peerdep", domain.ScopeUnknown, domain.RelationshipUnknown)
	devonly := a.pkg("devonly", domain.ScopeUnknown, domain.RelationshipUnknown)
	devleaf := a.pkg("devleaf", domain.ScopeUnknown, domain.RelationshipUnknown)
	a.pkg("orphan", domain.ScopeProd, domain.RelationshipTransitive)
	a.root(appA)
	a.root(appB)
	a.root(devtool)
	a.edge(appA, left, domain.ScopeUnknown)
	a.edge(appA, right, domain.ScopeUnknown)
	a.edge(left, shared, domain.ScopeUnknown)
	a.edge(left, devhelper, domain.ScopeDev)
	a.edge(right, shared, domain.ScopeUnknown)
	a.edge(shared, cyc1, domain.ScopeUnknown)
	a.edge(cyc1, cyc2, domain.ScopeUnknown)
	a.edge(cyc2, cyc1, domain.ScopeUnknown)
	a.edge(appB, opt, domain.ScopeOptional)
	a.edge(appB, peerdep, domain.ScopePeer)
	a.edge(opt, optchild, domain.ScopeUnknown)
	a.edge(devtool, devonly, domain.ScopeUnknown)
	a.edge(devonly, devleaf, domain.ScopeUnknown)
	a.edge(devonly, shared, domain.ScopeUnknown)

	b := builder{g: domain.NewDependencyGraph(), path: "web/package-lock.json"}
	appB2 := b.pkg("app-b", domain.ScopeProd, domain.RelationshipDirect)
	extra := b.pkg("extra", domain.ScopeDev, domain.RelationshipDirect)
	opt2 := b.pkg("opt", domain.ScopeUnknown, domain.RelationshipTransitive)
	evil := b.pkg(EvilName, domain.ScopeProd, domain.RelationshipDirect)
	left2 := b.pkg("left", domain.ScopeUnknown, domain.RelationshipTransitive)
	shared2 := b.pkg("shared", domain.ScopeUnknown, domain.RelationshipTransitive)
	b.root(appB2)
	b.root(extra)
	b.root(evil)
	b.edge(extra, opt2, domain.ScopeUnknown)
	b.edge(left2, shared2, domain.ScopeDev)

	return []*domain.ParseResult{{Graph: a.g}, {Graph: b.g}}
}
