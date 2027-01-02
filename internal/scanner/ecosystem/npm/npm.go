// SPDX-License-Identifier: AGPL-3.0-or-later

// Package npm is the ecosystem adapter for npm projects. It reads
// package-lock.json and npm-shrinkwrap.json (lockfile versions 1, 2 and
// 3) and, for projects without a lockfile, the direct dependencies
// declared in package.json.
//
// # Lockfiles
//
// Versions 2 and 3 describe the installed tree in "packages", keyed by
// install location ("node_modules/a/node_modules/b"). Every location
// under a node_modules directory that is not a link is a third-party
// package. The dependencies of a package are resolved the way Node.js and
// npm resolve them: from the package's own location, the nearest
// node_modules directory that holds the name wins, walking up towards the
// project root. Version 1 nests "dependencies" objects and is resolved the
// same way through the nesting.
//
// The project root, workspace members and other linked local directories
// ("link": true, or "file:" directories in version 1) are first-party
// code, not packages. The dependencies they declare are the direct
// dependencies of the project (the graph roots), with the scope of the
// declaration: dependencies are prod, devDependencies dev,
// optionalDependencies optional and peerDependencies peer. Edges between
// packages carry prod, optional or peer scope the same way. Each package
// also keeps the scope npm computed for it (the dev, optional,
// devOptional and peer flags).
//
// Aliases ("npm:real-name@version") are reported under the real package
// name, since that is what advisories name. The resolved location and
// the integrity hash of every package are kept as recorded, whatever
// their kind (registry, git, tarball URL or local file), and packages
// shipped inside another package's tarball are marked as bundled.
//
// # Manifests without a lockfile
//
// A package.json next to a lockfile (of any package manager), or inside a
// workspace that an npm lockfile, or a lockfile registered by another
// adapter with [RegisterWorkspaceLockfile], higher up already describes,
// adds nothing: the lockfile is the source of truth. Otherwise its direct
// dependencies are reported. An exact version is taken as it is, unless an
// override or a workspace member can replace it. Any other requirement is
// reported as version and marked unresolved, because the installed version is
// not known. Nothing is resolved and no registry is contacted.
//
// # Configuration
//
// The registries that an .npmrc next to a lockfile names are returned, for
// this adapter and those of the other package managers that read the file, so
// that they can be reported (see [ConfigRegistries]). Nothing else in it is.
// The adapters of Bun, pnpm and Yarn add the registries of the files that only
// their package manager reads.
//
// A package.json without a lockfile does not tell the package manager. When it
// has exact versions, the settings files of all of them count (see
// [RegisterConfigRegistries]). The adapter of Yarn adds the .npmrc files of
// parent directories, which npm itself does not read.
//
// The adapter never executes anything and rejects malformed input,
// including duplicate JSON keys, instead of guessing.
package npm

import (
	"context"
	"fmt"
	"io/fs"
	"path"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// File names handled by the adapter.
const (
	lockfileName   = "package-lock.json"
	shrinkwrapName = "npm-shrinkwrap.json"
	manifestName   = "package.json"
)

func init() { scanner.Register(Adapter{}) }

// Adapter parses npm lockfiles and manifests. The zero value is ready to
// use.
type Adapter struct{}

var _ domain.EcosystemAdapter = Adapter{}

// Name implements the scanner's Namer interface.
func (Adapter) Name() string { return "npm" }

// Ecosystem implements [domain.EcosystemAdapter].
func (Adapter) Ecosystem() domain.Ecosystem { return domain.EcosystemNPM }

// Handles implements [domain.EcosystemAdapter].
func (Adapter) Handles(p string) bool {
	switch path.Base(p) {
	case lockfileName, shrinkwrapName, manifestName:
		return true
	}
	return false
}

// Parse implements [domain.EcosystemAdapter].
func (Adapter) Parse(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	var (
		g          *domain.DependencyGraph
		registries []domain.RegistryRef
	)
	switch path.Base(p) {
	case lockfileName, shrinkwrapName:
		g, err = parseLockfile(ctx, fsys, p, data)
		registries = ConfigRegistries(fsys, path.Dir(p))
	case manifestName:
		g, registries, err = parseManifestFile(ctx, fsys, p, data)
	default:
		return nil, fmt.Errorf("%s: not an npm lockfile or manifest", p)
	}
	if err != nil {
		return nil, err
	}
	return &domain.ParseResult{Graph: g, Registries: registries}, nil
}

// checkEvery is how many entries are processed between context checks.
const checkEvery = 1024
