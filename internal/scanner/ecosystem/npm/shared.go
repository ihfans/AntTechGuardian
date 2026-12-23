// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// The helpers below are shared with the adapters of the other package
// managers of the npm ecosystem (pnpm, Yarn, Bun), so that every adapter
// validates names, builds Package URLs and assigns scopes the same way.

// CheckName validates an npm package name: "name" or "@scope/name",
// without white space, control characters or path tricks.
func CheckName(name string) error { return checkName(name) }

// NewPackage builds a validated npm package with the given name, version,
// declared scope and location. The version is used as written; callers
// mark it [domain.Package.Unresolved] when it is not exact.
func NewPackage(name, version string, scope domain.Scope, loc domain.Location) (*domain.Package, error) {
	return newPackage(name, version, scope, loc)
}

// ExactVersion reports whether v is an exact npm version (not a range,
// tag or URL).
func ExactVersion(v string) bool { return exactVersion(v) }

// FlagScope maps package flags to a scope the way the npm adapter does:
// optional wins over dev, and dev over peer.
func FlagScope(dev, optional, devOptional, peer bool) domain.Scope {
	return flagScope(dev, optional, devOptional, peer)
}

// Weaker returns the less important of two scopes (dev < peer < optional
// < prod).
func Weaker(a, b domain.Scope) domain.Scope { return weaker(a, b) }

// AddRoot marks pkg as a direct dependency of the project declared with
// scope, keeping the most important declaration when it is added again.
func AddRoot(g *domain.DependencyGraph, pkg *domain.Package, scope domain.Scope) error {
	return addRoot(g, pkg, scope)
}

// WorkspaceMembers returns the project directories a lockfile of another
// package manager describes, relative to the lockfile's directory and
// cleaned ("." is the lockfile's own directory). It returns nil when the
// lockfile cannot be read; it must not fail otherwise.
type WorkspaceMembers func(data []byte) []string

// workspaceLockfiles holds the lockfiles registered with
// [RegisterWorkspaceLockfile], in registration order.
var workspaceLockfiles []workspaceLockfile

type workspaceLockfile struct {
	name    string
	members WorkspaceMembersFS
}

// RegisterWorkspaceLockfile makes a package.json that the lockfile called
// name in an ancestor directory lists as a workspace member add nothing,
// as for npm workspaces: the lockfile is the source of truth for it. It
// must be called from an init function.
func RegisterWorkspaceLockfile(name string, members WorkspaceMembers) {
	if members == nil {
		panic(fmt.Sprintf("npm: invalid workspace lockfile registration %q", name))
	}
	register(name, func(_ fs.FS, _ string, data []byte) []string { return members(data) })
}

func register(name string, members WorkspaceMembersFS) {
	if name == "" || strings.Contains(name, "/") {
		panic(fmt.Sprintf("npm: invalid workspace lockfile registration %q", name))
	}
	for _, w := range workspaceLockfiles {
		if w.name == name {
			panic(fmt.Sprintf("npm: workspace lockfile %q registered twice", name))
		}
	}
	workspaceLockfiles = append(workspaceLockfiles, workspaceLockfile{name, members})
}

// cleanMembers keeps the members that are clean relative paths.
func cleanMembers(members []string) []string {
	out := members[:0:0]
	for _, m := range members {
		if m != "" && !strings.HasPrefix(m, "/") && path.Clean(m) == m {
			out = append(out, m)
		}
	}
	return out
}
