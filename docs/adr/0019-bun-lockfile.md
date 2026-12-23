<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0019: Bun lockfile

- Status: Accepted
- Date: 2026-12-23

## Context

Bun records the installed dependency tree of a project in `bun.lock`, a
text lockfile introduced in Bun 1.1.39 and the default since Bun 1.2.
Older projects may still have `bun.lockb`, an undocumented binary format.
The text format has had four `lockfileVersion` values with one layout:
version 1 stopped repeating the dependencies of workspace members in
`packages`, version 2 made Bun's own parser stricter (integrity hashes,
git tags) and version 3 allows scoped rules in `overrides`.

- `workspaces` lists the projects keyed by path (`""` is the root) with
  their declared dependencies. `packages` lists the installed tree keyed by
  install path: `a` is hoisted, `a/b` is a copy of `b` nested under `a`,
  `member/b` belongs to a workspace member. Each value is an array that
  starts with `name@resolution` and whose other items depend on the kind of
  resolution (registry, git, GitHub, tarball, `file:`, `link:`,
  `workspace:`, `root:`).
- Registry entries have an exact version. Git, GitHub and tarball entries
  have none: Bun does not record the version of the package it fetched.
- The file is JSONC. Bun writes trailing commas and never writes
  comments, but its parser accepts both.
- Bun resolves a dependency by walking up from the install path of the
  dependent, and looks up the dependencies of a member under the member's
  name first. Optional and peer dependencies may stay unresolved; the
  others must resolve or Bun refuses the lockfile.
- Workspace members also have a `package.json`, which the npm adapter would
  otherwise report as unresolved declarations (ADR-0009).

## Decision

1. **Formats.** The adapter reads `bun.lock` with `lockfileVersion` 0 to 3.
   Any other version is a parse error. `bun.lockb` is not read; the
   scanner reports it as unsupported, so a project that only has the
   binary lockfile fails closed (exit code 3) until it is acknowledged or
   converted.
2. **Identity.** Packages are npm packages (`pkg:npm/...`) named by the
   real name the entry records, so an alias is reported under the package
   it installs. A registry entry keeps its exact version. Git, GitHub and
   tarball entries keep their resolution (`github:owner/repo#ref`, the URL
   or the local path) as version and are marked `Unresolved`; no version is
   invented. The same name and version at several install paths is one
   package, located at its first entry.
3. **First-party code.** The root, workspace members (`workspace:` entries
   and members found by name), `file:` and `link:` entries and the `root:`
   entry are not packages. The dependencies of the workspaces are the
   direct dependencies with the scope of the declaration: `dependencies`
   prod, `devDependencies` dev, `optionalDependencies` optional,
   `peerDependencies` peer. The dependencies of `file:` and `link:`
   directories are direct as well, with the weaker of the scope the
   directory is used with and the declared scope.
4. **Edges.** Dependencies are resolved as Bun does: from the dependent's
   install path, the nearest key that holds the name wins, up to the top
   level; a member's dependencies start under its name, or under `./name`
   when a root dependency of the same name took the key. An optional
   dependency listed as `unresolved` and an optional or peer dependency
   without an entry are skipped. Any other dependency without an entry is
   a parse error. Peer dependencies are resolved by path like the others;
   Bun binds some of them by version instead, so an edge can point at a
   different copy than the one Bun links.
5. **Origin.** `Integrity` is the recorded hash. `Resolved` is the tarball
   URL Bun records for packages outside the default registry (empty for
   the default registry, which Bun does not spell out), the tarball URL or
   path, or `repo#commit` for git and GitHub resolutions, the commit taken
   from Bun's tag. Entries marked `bundled` are bundled packages.
6. **Strict JSONC.** Trailing commas and a UTF-8 byte order mark are
   accepted; comments are rejected, because Bun never writes them and a
   hand-edited lockfile is not to be guessed at. Duplicate keys, unknown
   top-level, workspace and package fields, unknown resolution kinds,
   entry arrays of the wrong length, malformed names, keys, git tags and,
   from version 2 as in Bun, malformed integrity hashes are parse errors.
   Fields without dependency information (`trustedDependencies`,
   `patchedDependencies`, `overrides`, `catalog`, `catalogs`,
   `packageExtensions`, `os`, `cpu`, `bin`) are checked for their shape
   only. Files over 32 MiB and nesting deeper than 32 levels are rejected.
7. **Workspaces.** The adapter registers `bun.lock` with the npm adapter's
   workspace hook (ADR-0015): a `package.json` in a directory that an
   ancestor `bun.lock` lists as a workspace or `file:` directory adds
   nothing. `link:` entries are left out of that list because they name a
   package registered with `bun link`, not a project directory.

## Consequences

- Scanning a Bun project reports each package once, with direct and
  transitive relationships and the declared scopes, and no unresolved
  noise from the members' `package.json` files.
- Git, GitHub and tarball dependencies are never compared with advisories
  by version; they are reported as unresolved.
- A new `lockfileVersion` or a new field fails closed until the adapter
  learns it, as does a lockfile with comments.
- Projects that still use `bun.lockb` exit with code 3. Bun can write the
  text lockfile next to it with `bun install --save-text-lockfile`.
- No new dependency: the JSON is decoded with the standard library.
