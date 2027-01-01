// SPDX-License-Identifier: AGPL-3.0-or-later

// Package bun is the ecosystem adapter for bun.lock, the text lockfile of
// the Bun package manager (lockfileVersion 0 to 3, written by Bun 1.1.39
// and later). Packages belong to the npm ecosystem and get npm Package
// URLs. The older binary lockfile, bun.lockb, is not read: the scanner
// reports it as unsupported.
//
// # Projects and packages
//
// "workspaces" lists the projects of the lockfile, keyed by their path:
// the root ("") and, in a workspace, every member. Projects are
// first-party code, not packages. The dependencies they declare are the
// direct dependencies of the project (the graph roots), with the scope of
// the declaration: dependencies are prod, devDependencies dev,
// optionalDependencies optional and peerDependencies peer.
//
// "packages" describes the installed tree, keyed by install path: "a" is
// installed at the top level, "a/b" is the copy of b that a uses because
// the top-level b does not fit, and "member/b" belongs to a workspace
// member. Every entry is an array that starts with "name@resolution".
// Dependencies are resolved the way Bun resolves them: from the install
// path of the dependent, the nearest key that holds the name wins, walking
// up to the top level. A workspace member's dependencies are looked up
// under the member's name first.
//
// Registry packages have an exact version. Git, GitHub and tarball
// packages have none in the lockfile: their resolution is used as version
// and they are marked unresolved, never guessed. Aliases are reported
// under the real package name, which the entry records. "workspace:",
// "file:" and "link:" entries and the root are first-party code; the
// dependencies of "file:" and "link:" directories are roots as well. The
// integrity hash, the registry tarball URL (Bun records it only for
// packages that do not come from the default registry) and the git
// repository and commit are kept as recorded. Packages that ship inside
// another package's tarball are marked bundled.
//
// # Strictness
//
// The lockfile is JSONC: trailing commas are accepted, comments are not,
// because Bun never writes them. The adapter never executes anything.
// Unknown lockfile versions, unknown fields, duplicate keys, unknown
// resolution kinds and entry shapes, malformed names, keys and integrity
// hashes, and dependencies that no entry describes (except the optional
// and peer dependencies Bun itself may leave unresolved) are parse
// errors, so the scan fails closed instead of guessing.
//
// # Workspaces
//
// The adapter registers bun.lock with the npm adapter as a workspace
// lockfile: a package.json in a directory that an ancestor bun.lock lists
// as a workspace member or as a "file:" directory adds nothing,
// because the lockfile already describes its dependencies with their
// resolved versions.
package bun

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// lockfileName is the file handled by the adapter.
const lockfileName = "bun.lock"

func init() {
	scanner.Register(Adapter{})
	npm.RegisterWorkspaceLockfile(lockfileName, workspaceMembers)
	npm.RegisterConfigRegistries(ownRegistries)
}

// Adapter parses Bun lockfiles. The zero value is ready to use.
type Adapter struct{}

var _ domain.EcosystemAdapter = Adapter{}

// Name implements the scanner's Namer interface.
func (Adapter) Name() string { return "bun" }

// Ecosystem implements [domain.EcosystemAdapter].
func (Adapter) Ecosystem() domain.Ecosystem { return domain.EcosystemNPM }

// Handles implements [domain.EcosystemAdapter].
func (Adapter) Handles(p string) bool { return path.Base(p) == lockfileName }

// Parse implements [domain.EcosystemAdapter].
func (Adapter) Parse(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if path.Base(p) != lockfileName {
		return nil, fmt.Errorf("%s: not a Bun lockfile", p)
	}
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	g, err := parseLockfile(ctx, fsys, p, data)
	if err != nil {
		return nil, err
	}
	return &domain.ParseResult{Graph: g, Registries: configRegistries(fsys, path.Dir(p))}, nil
}

// parseLockfile parses the bun.lock at file.
func parseLockfile(ctx context.Context, fsys fs.FS, file string, data []byte) (*domain.DependencyGraph, error) {
	root, err := decodeJSONC(data)
	if err != nil {
		return nil, err
	}
	doc, err := parseDocument(ctx, root)
	if err != nil {
		return nil, err
	}
	b := &builder{file: file, fsys: fsys, doc: doc, g: domain.NewDependencyGraph()}
	if err := b.build(ctx); err != nil {
		return nil, err
	}
	return b.g, nil
}

// workspaceMembers returns the directories a lockfile describes, for the
// npm adapter's workspace check: the workspaces, and the local
// directories of "file:" entries. "link:" entries are left out: they name
// a package registered with "bun link", not a directory of the project. It returns nil when they
// cannot be read. The lockfile is only decoded loosely here; the adapter
// parses it strictly on its own.
func workspaceMembers(data []byte) []string {
	if len(data) > maxLockfileSize {
		return nil
	}
	plain, err := stripJSONC(data)
	if err != nil {
		return nil
	}
	var doc struct {
		Workspaces map[string]json.RawMessage   `json:"workspaces"`
		Packages   map[string][]json.RawMessage `json:"packages"`
	}
	if json.Unmarshal(plain, &doc) != nil {
		return nil
	}
	var members []string
	for p := range doc.Workspaces {
		if !path.IsAbs(p) {
			members = append(members, cleanDir(p))
		}
	}
	for _, items := range doc.Packages {
		if len(items) == 0 {
			continue
		}
		var ident string
		if json.Unmarshal(items[0], &ident) != nil {
			continue
		}
		var e entry
		if e.parseIdent(ident) != nil || e.kind != resFolder {
			continue
		}
		if !path.IsAbs(e.res) && !strings.HasPrefix(e.res, "~") {
			members = append(members, cleanDir(e.res))
		}
	}
	return members
}

// cleanDir cleans a directory relative to the lockfile; "" is the
// lockfile's own directory.
func cleanDir(p string) string {
	return path.Clean("./" + p)
}
