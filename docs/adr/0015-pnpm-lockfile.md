<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0015: pnpm lockfile

- Status: Accepted
- Date: 2026-12-23

## Context

pnpm records the installed dependency graph of a project in
`pnpm-lock.yaml`. Three formats are in common use: lockfileVersion 5.4
(pnpm 7), 6.0 (pnpm 8) and 9.0 (pnpm 9 and 10). They differ in how a
dependency path is spelled (`/name/1.0.0_peer@2.0.0`,
`/name@1.0.0(peer@2.0.0)`, `name@1.0.0(peer@2.0.0)`) and in where the
graph lives (format 9 moved the edges from `packages` into `snapshots`).
Several choices are not dictated by the format:

- pnpm installs a package once per set of resolved peer dependencies, so
  one name and version can appear as several dependency paths.
- The lockfile is YAML. A general YAML reader accepts aliases (which can
  expand exponentially), tags, merge keys and, in some libraries, duplicate
  keys with "last one wins".
- Workspace members are described by the lockfile at the workspace root,
  while each member also has a `package.json`. The npm adapter reports a
  `package.json` without a lockfile next to it as unresolved
  declarations (ADR-0009), which would double-count every member.
- Recent pnpm versions can write a second YAML document before the main
  one, holding the configuration dependencies and the package manager
  itself. The newest development versions also write a main document in a
  new format (lockfileVersion 13.0).
- Format 9 no longer records whether a package is only used in
  development.

## Decision

1. **Formats.** The adapter reads lockfileVersion 5.4, 6.0 and 9.0. Any
   other version is a parse error, also in a second document, so a format
   change can never be read with the wrong rules.
2. **Identity.** Packages are npm packages (`pkg:npm/...`). A dependency
   path is reduced to its name and version; the peer suffix is dropped, so
   every peer variant of a package is one graph node that carries the edges
   of all variants. A reference that names another package (an `npm:`
   alias) points at the real package and is reported under its name.
3. **First-party code.** Importers (the root and workspace members),
   `link:` references and packages resolved from a local directory
   (`file:` directories) are not packages. The dependencies they declare
   are direct dependencies with the scope of the declaration:
   `dependencies` prod, `devDependencies` dev, `optionalDependencies`
   optional. Configuration dependencies and the package manager from the
   environment document are direct dev dependencies.
4. **Edges and scope.** Package dependencies are prod edges, optional
   dependencies optional edges, and a dependency that is also a declared
   peer is a peer edge. Formats 5.4 and 6.0 give each package the scope of
   its `dev` and `optional` flags. In format 9, a package reachable from a
   project gets the declared scope dev, or optional when flagged so, and
   the scanner derives the real scope from the declarations and the edges;
   a package no project reaches keeps an unknown scope, which counts as
   production.
5. **Origin.** `Integrity` is the recorded integrity. `Resolved` is the
   tarball URL or local tarball, or `repo#commit` for git resolutions, and
   stays empty for registry packages, whose URL pnpm does not record. A
   package whose version is not exact keeps its version field when that is
   exact (git and tarball dependencies usually have one); otherwise the
   recorded reference is used as version and the package is marked
   `Unresolved`, as for npm (ADR-0009). A registry package without an exact
   version is a parse error.
6. **Strict YAML.** The lockfile is decoded into a node tree and checked
   before it is interpreted: anchors, aliases, explicit tags, merge keys,
   duplicate keys, non-scalar keys, more than 4 documents, nesting deeper
   than 24 levels and files over 32 MiB are rejected. Unknown resolution
   fields and kinds, unknown importer fields, references to entries the
   lockfile does not contain and malformed names, keys and values are
   parse errors. Unknown top-level and package fields without dependency
   information (settings, engines, catalogs) are ignored.
7. **Workspaces.** The npm adapter gains a registration hook for lockfiles
   of other package managers. The pnpm adapter registers `pnpm-lock.yaml`:
   a `package.json` in a directory that an ancestor `pnpm-lock.yaml` lists
   as an importer or as a local directory resolution adds nothing. Only the
   `importers` sections and the directory resolution lines are decoded for
   this check, so a large workspace does not decode the full lockfile once
   per member. A `package.json` the lockfile does not list is still
   reported on its own. `pnpm-workspace.yaml` is not read: the importers
   are the authoritative list of members.
8. **Runtimes.** pnpm can install the JavaScript runtime of a project. Its
   entry (`node@runtime:24.1.0`, also `bun` and `deno`) has a resolution of
   type `variations`: a list with one archive, its URL and its hash per
   platform. A runtime is not a package of the npm registry, and the npm
   package called `node` is something else, so it gets no npm Package URL and
   no graph node. It is an unresolved requirement (ADR-0011) without a name,
   whose text gives the entry, the servers of the archives and the fact that
   it is not checked. Like other dependencies without advisories, it does not
   change the exit code. Only this exact shape is accepted: another key, a
   nested kind other than `binary`, an archive format other than `tarball` and
   `zip`, a missing hash or an unknown field stays a parse error.

## Consequences

- Scanning a pnpm workspace reports each package once, with correct
  direct and transitive relationships, and no unresolved noise from the
  members' `package.json` files.
- Peer variants of one package are not distinguished in the graph; a path
  from a project to a package may mix the edges of different variants.
- A git or tarball dependency with a version field shares its node with the
  registry release of the same version, as for npm.
- Lockfiles from pnpm 6 and older (5.3 and below) and from pnpm
  development versions with a new format fail closed until they are
  supported.
- Vulnerabilities of an installed runtime are not reported, and its archives are
  not compared with a list of allowed servers.
- Packages bundled inside another package's tarball are not listed by
  pnpm and stay invisible.
- The YAML library is `go.yaml.in/yaml/v3` (MIT and Apache-2.0), which was
  already in the dependency tree and is now a direct dependency.
