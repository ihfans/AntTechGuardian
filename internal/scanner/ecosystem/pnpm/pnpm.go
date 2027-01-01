// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pnpm is the ecosystem adapter for pnpm-lock.yaml, the lockfile of
// the pnpm package manager, in the formats pnpm 7 to 10 write
// (lockfileVersion 5.4, 6.0 and 9.0). Packages belong to the npm ecosystem
// and get npm Package URLs.
//
// # Projects and packages
//
// "importers" lists the projects of the lockfile: the root (".") and, in a
// workspace, every member. Lockfiles of a project without a workspace in
// formats 5.4 and 6.0 keep the root's dependencies at the top level
// instead. Projects are first-party code, not packages. The dependencies
// they declare are the direct dependencies of the project (the graph
// roots), with the scope of the declaration: dependencies are prod,
// devDependencies dev and optionalDependencies optional.
//
// Every package is identified by a dependency path: its name, its version
// and, for packages with peer dependencies, the versions those peers were
// resolved to ("foo@1.0.0(react@18.2.0)" in format 9). The same package
// installed with different peers is one package in the graph, with the
// edges of all its variants. Format 9 keeps the package metadata in
// "packages" and the dependencies of every variant in "snapshots"; older
// formats keep both in "packages".
//
// Dependencies of packages are edges with prod, optional or peer scope.
// References that name another package ("real@1.0.0", an npm: alias) are
// reported under the real name. "link:" references and packages resolved
// from a local directory are first-party code; the dependencies of such a
// directory are roots as well. The integrity hash and the origin of
// packages that do not come from the registry (tarball URL, local tarball,
// git repository and commit) are kept as recorded. A package whose version
// is not an exact version (a git or tarball dependency without a version
// field) keeps the recorded reference as version and is marked
// unresolved.
//
// A JavaScript runtime that pnpm installs ("node@runtime:24.1.0") has one
// archive for each platform instead of a package of the registry. It is
// reported as an unresolved requirement that says where the archives come
// from and that they are not checked.
//
// Recent pnpm versions may write a second YAML document before the main
// one, with the configuration dependencies and the package manager used by
// the project. Both are read; those dependencies are reported as dev
// dependencies.
//
// # Strictness
//
// The adapter never executes anything. Unknown lockfile versions,
// duplicate keys, YAML aliases, anchors and tags, unknown resolution kinds,
// unknown importer fields, references to entries the lockfile does not
// contain and other malformed entries are parse errors, so the scan fails
// closed instead of guessing.
//
// # Workspaces
//
// The adapter registers pnpm-lock.yaml with the npm adapter as a workspace
// lockfile: a package.json in a directory that an ancestor
// pnpm-lock.yaml lists as an importer adds nothing, because the lockfile
// already describes its dependencies with their resolved versions.
package pnpm

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// lockfileName is the file handled by the adapter.
const lockfileName = "pnpm-lock.yaml"

func init() {
	scanner.Register(Adapter{})
	npm.RegisterWorkspaceLockfile(lockfileName, workspaceMembers)
	npm.RegisterConfigRegistries(ownRegistries)
}

// Adapter parses pnpm lockfiles. The zero value is ready to use.
type Adapter struct{}

var _ domain.EcosystemAdapter = Adapter{}

// Name implements the scanner's Namer interface.
func (Adapter) Name() string { return "pnpm" }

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
		return nil, fmt.Errorf("%s: not a pnpm lockfile", p)
	}
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	g, reqs, err := parseLockfile(ctx, fsys, p, data)
	if err != nil {
		return nil, err
	}
	return &domain.ParseResult{Graph: g, Requirements: reqs, Registries: configRegistries(fsys, path.Dir(p))}, nil
}

// workspaceMembers returns the directories a lockfile describes, for the
// npm adapter's workspace check: the importers, and the local directories
// packages are resolved from ("file:" dependencies). Only the top-level
// "importers" sections and the "resolution" lines of local directories are
// decoded, so that checking many package.json files of a large workspace
// does not decode the whole lockfile each time. It returns nil when they
// cannot be read.
func workspaceMembers(data []byte) []string {
	importers, resolutions, ok := memberSections(data)
	if !ok {
		return nil
	}
	var members []string
	for _, section := range importers {
		docs, err := loadDocuments(section)
		if err != nil || len(docs) != 1 {
			return nil
		}
		for i := 0; i+1 < len(docs[0].Content); i += 2 {
			if docs[0].Content[i].Value != "importers" {
				continue
			}
			err := eachPair(docs[0].Content[i+1], "importers", func(key string, _ int, _ *yaml.Node) error {
				if checkImporterPath(key) == nil {
					members = append(members, key)
				}
				return nil
			})
			if err != nil {
				return nil
			}
		}
	}
	for _, line := range resolutions {
		docs, err := loadDocuments(line)
		if err != nil || len(docs) != 1 || len(docs[0].Content) != 2 {
			return nil
		}
		var r resolution
		if r.parse(docs[0].Content[1], "resolution") != nil {
			return nil
		}
		if d := path.Clean(r.directory); r.typ == "directory" && !path.IsAbs(d) {
			members = append(members, d)
		}
	}
	return members
}

// memberSections returns the text of every top-level "importers" mapping
// of a lockfile (from its key up to the next line that is not indented)
// and every "resolution" line that names a directory.
func memberSections(data []byte) (importers, resolutions [][]byte, ok bool) {
	if len(data) > maxLockfileSize {
		return nil, nil, false
	}
	var cur *bytes.Buffer
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), maxLockfileSize)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
			if cur != nil {
				importers = append(importers, cur.Bytes())
				cur = nil
			}
			if key, _, _ := strings.Cut(string(line), ":"); key == "importers" {
				cur = new(bytes.Buffer)
			}
		}
		if cur != nil {
			cur.Write(line)
			cur.WriteByte('\n')
			continue
		}
		if t := bytes.TrimSpace(line); bytes.HasPrefix(t, []byte("resolution:")) && bytes.Contains(t, []byte("directory")) {
			resolutions = append(resolutions, bytes.Clone(t))
		}
	}
	if sc.Err() != nil {
		return nil, nil, false
	}
	if cur != nil {
		importers = append(importers, cur.Bytes())
	}
	return importers, resolutions, true
}
