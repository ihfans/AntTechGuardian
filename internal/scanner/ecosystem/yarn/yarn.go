// SPDX-License-Identifier: AGPL-3.0-or-later

// Package yarn is the ecosystem adapter for yarn.lock, the lockfile of the
// Yarn package manager, in both of its formats: the text format of Yarn 1
// ("# yarn lockfile v1") and the YAML format of Yarn 2 and later (Yarn
// "berry", with a "__metadata" entry, lockfile versions 4 to 10).
// Packages belong to the npm ecosystem and get npm Package URLs.
//
// # Entries and references
//
// Every entry of the lockfile is keyed by the descriptors that resolve to
// it ("a@^1.0.0", "a@npm:^1.0.0", "ws@workspace:packages/ws") and records
// the version, the origin and the dependencies of one package. A
// dependency "name": "range" of an entry is resolved to the entry keyed by
// "name@range" or, in the Yarn 2 format, by "name@npm:range" when the range
// has no protocol, as Yarn does. A reference to an entry the lockfile does
// not contain is a parse error.
//
// # Projects and scopes
//
// yarn.lock does not say which dependencies the project declares, nor
// whether they are dev dependencies. The package.json files of the project
// do: the one next to the lockfile and, in a workspace, the one of every
// member. Projects are first-party code, not packages. The dependencies
// they declare are the direct dependencies of the project (the graph
// roots), with the scope of the declaration: dependencies are prod,
// devDependencies dev, optionalDependencies optional and peerDependencies
// peer.
//
// In the Yarn 2 format, workspaces are entries resolved with the
// "workspace:" protocol; their dependencies, as recorded in the lockfile,
// are the roots, and the package.json of the workspace only gives their
// scope (prod when it does not mention them). Yarn 1 does not record
// workspaces: the members are the directories matched by the "workspaces"
// field of the package.json next to the lockfile, and the declarations of
// every member's package.json are resolved through the lockfile. A
// declaration of another member is first-party.
//
// Dependencies of packages are edges with prod or optional scope
// (optionalDependencies in Yarn 1, dependenciesMeta optional in Yarn 2).
// Peer dependencies of packages are not edges: the lockfile does not
// record what they resolve to.
//
// # Identity and origin
//
// Aliases ("npm:real@range") are reported under the real package name,
// taken from the resolution in the Yarn 2 format and from the keys in the
// Yarn 1 format. A Yarn 1 entry whose keys name different packages is
// reported once for each of them, unless the "resolutions" of the project
// explain it. The version of a registry package in the Yarn 2 format is the
// one in the resolution, which Yarn installs, even if the version field
// differs. Patched packages
// ("patch:") are reported as the package they patch. Local directories
// ("portal:", "link:", "file:" directories) are first-party code, and
// their dependencies are roots as well. The integrity hash ("integrity" in
// Yarn 1, "checksum" in Yarn 2) and the origin ("resolved" in Yarn 1, the
// "resolution" locator in Yarn 2) are kept as recorded. A package whose
// version is not an exact version keeps the recorded version and is marked
// unresolved; no version is ever guessed.
//
// # Strictness
//
// The adapter never executes anything. Unknown lockfile versions and
// fields, duplicate keys and descriptors, entries without version,
// unresolvable references, malformed lines and, in the YAML format,
// anchors, aliases, tags and merge keys are parse errors, so the scan fails
// closed instead of guessing.
//
// # Workspaces
//
// The adapter registers yarn.lock with the npm adapter as a workspace
// lockfile: a package.json in a directory that is a workspace of an
// ancestor yarn.lock adds nothing, because the lockfile already describes
// its dependencies with their resolved versions.
//
// # Configuration
//
// The registries that the settings files name are returned: .yarnrc.yml for
// Yarn 2 and later, .npmrc and .yarnrc for Yarn 1, each from the directory of
// the lockfile and from all its parent directories inside the scan, as Yarn
// merges them.
package yarn

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// lockfileName is the file handled by the adapter.
const lockfileName = "yarn.lock"

// manifestName is the manifest of a project or workspace.
const manifestName = "package.json"

// maxLockfileSize bounds the lockfiles the adapter reads. The parsed
// entries take several times the size of the input in memory; the
// lockfiles of large monorepos stay well below the bound.
const maxLockfileSize = 32 << 20

// checkEvery is how many entries are processed between context checks.
const checkEvery = 1024

func init() {
	scanner.Register(Adapter{})
	npm.RegisterWorkspaceLockfileFS(lockfileName, workspaceMembers)
	npm.RegisterConfigRegistries(classicRegistries)
	npm.RegisterConfigRegistries(configRegistries)
}

// Adapter parses Yarn lockfiles. The zero value is ready to use.
type Adapter struct{}

var _ domain.EcosystemAdapter = Adapter{}

// Name implements the scanner's Namer interface.
func (Adapter) Name() string { return "yarn" }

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
		return nil, fmt.Errorf("%s: not a Yarn lockfile", p)
	}
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	g, err := parseLockfile(ctx, fsys, p, data)
	if err != nil {
		return nil, err
	}
	registries := classicRegistries
	if isBerry(data) {
		registries = configRegistries
	}
	return &domain.ParseResult{Graph: g, Registries: registries(fsys, path.Dir(p))}, nil
}

// parseLockfile parses a yarn.lock into a dependency graph, reading the
// package.json files of the project in fsys for the declarations.
func parseLockfile(ctx context.Context, fsys fs.FS, file string, data []byte) (*domain.DependencyGraph, error) {
	if len(data) > maxLockfileSize {
		return nil, fmt.Errorf("lockfile is larger than %d MiB", maxLockfileSize>>20)
	}
	var (
		lf  *lockfile
		err error
	)
	if isBerry(data) {
		lf, err = parseBerry(ctx, data)
	} else {
		lf, err = parseV1(ctx, data)
	}
	if err != nil {
		return nil, err
	}
	b := &builder{file: file, dir: path.Dir(file), fsys: fsys, lf: lf, g: domain.NewDependencyGraph()}
	if err := b.build(ctx); err != nil {
		return nil, err
	}
	return b.g, nil
}

// workspaceMembers returns the first-party directories of a lockfile,
// relative to its directory dir: for a Yarn 2 lockfile the "workspace:"
// resolutions and the local directories of "portal:", "link:" and
// "file:" resolutions; for a Yarn 1 lockfile the directories matched by
// the "workspaces" field of the package.json next to it, and the "file:"
// and "link:" directories that package.json and the members declare. It
// returns nil when they cannot be read.
func workspaceMembers(fsys fs.FS, dir string, data []byte) []string {
	if len(data) > maxLockfileSize {
		return nil
	}
	if isBerry(data) {
		return berryWorkspaces(data)
	}
	m, err := readManifest(fsys, path.Join(dir, manifestName))
	if err != nil || m == nil {
		return nil
	}
	members, err := npm.ExpandWorkspaces(context.Background(), fsys, dir, m.Workspaces)
	if err != nil {
		return nil
	}
	out := slices.Clone(members)
	out = append(out, localDirs(".", m)...)
	for _, mem := range members {
		mm, err := readManifest(fsys, path.Join(dir, mem, manifestName))
		if err != nil {
			return nil
		}
		if mm != nil {
			out = append(out, localDirs(mem, mm)...)
		}
	}
	return out
}

// localDirs returns the directories that the "file:" and "link:"
// declarations of the manifest of the project directory base point at.
func localDirs(base string, m *npm.Manifest) []string {
	var out []string
	for _, d := range m.Declarations() {
		rel, ok := strings.CutPrefix(d.Spec, "link:")
		if !ok {
			rel, ok = strings.CutPrefix(d.Spec, "file:")
			if !ok || npm.TarballPath(rel) {
				continue
			}
		}
		if c, err := cleanRelative(path.Join(base, rel)); err == nil && c != "." {
			out = append(out, c)
		}
	}
	return out
}
