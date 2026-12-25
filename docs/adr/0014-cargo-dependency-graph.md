<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0014: Cargo dependency graph

- Status: Accepted
- Date: 2026-12-23

## Context

The Rust adapter turns `Cargo.lock` and `Cargo.toml` into the common
dependency graph. The formats leave several choices open:

- Cargo has written four lockfile encodings. Versions 1 and 2 have no
  `version` key; version 1 keeps checksums in `[metadata]` (and very old
  files have a `[root]` table), version 2 keeps them in each package.
  Versions 3 and 4 carry `version = 3` or `version = 4`.
- Dependency references are abbreviated: `"name"`, `"name version"` or
  `"name version (source)"`, depending on what is needed to tell packages
  apart. Cargo silently drops a reference it cannot resolve and re-resolves.
- The lockfile does not say which dependencies are dev or build
  dependencies, or which local crates are workspace members.
- Local crates (the root package, workspace members, path dependencies)
  appear as packages without a `source`.
- A library often commits only `Cargo.toml`, which declares version
  requirements, not versions.

## Decision

1. **Encodings.** Versions 1, 2, 3 and 4 are read. A missing `version` key
   means version 1 or 2; a file with checksums both in `[metadata]` and in
   the packages, any other `version` value (including an explicit 1 or 2,
   which Cargo rejects too), unknown keys, duplicate packages, invalid
   names, versions, checksums or sources are parse errors.
2. **References.** A reference is resolved as Cargo does: by name, then by
   version if given (otherwise the name must have one version), then by
   source if given (otherwise a local crate is preferred, else the single
   remaining package). A reference that matches nothing or more than one
   package is a parse error, so a scan never attaches an edge to the wrong
   copy of a crate. `[replace]` entries of version 1 redirect edges to the
   replacement; the replaced package is not reported.
3. **First-party code.** Packages without a source are local crates and
   not packages. The crates they depend on are the direct dependencies of
   the project; local crates that depend on each other are walked through.
   Without local crates the relationship is left unknown.
4. **Scopes.** The `Cargo.toml` next to the lockfile, the workspace members
   it lists (globs expanded inside the scanned directory, `exclude`
   honoured) and the path dependencies they declare are read. The scope of
   a direct dependency comes from the declaration in the local crate that
   depends on it: `[dev-dependencies]` is dev, `optional = true` is
   optional, `[dependencies]` and `[build-dependencies]` are production,
   including target-specific tables. Build dependencies run on the build
   machine, so they are not lowered. Missing information leaves the scope
   unknown, which counts as production. A broken `Cargo.toml` next to the
   lockfile, of a member or of a path dependency makes the lockfile fail
   too, because its scopes could not be trusted.
5. **Origin.** `checksum` becomes `Package.Integrity` as `sha256:<hex>`,
   and `source` becomes `Package.Resolved` as recorded, with user
   information removed from the URL. Crates.io (the git and the sparse
   index) gives plain `pkg:cargo/<name>@<version>`. Other registries add a
   `repository_url` qualifier and git sources a
   `vcs_url = git+<url>@<commit>` qualifier, following ADR-0011: the
   version stays the locked crate version, and the package never merges
   with the crates.io release of the same name.
6. **Local crates outside the lockfile directory.** When the manifests
   are available, a local crate that is not inside the lockfile's
   directory is reported as an unresolved `path` requirement (ADR-0011).
7. **Manifests.** A `Cargo.toml` next to a `Cargo.lock`, a virtual
   manifest, and a manifest that a lockfile covers (one in an ancestor
   directory or next to the workspace root of 8; the manifest is a
   workspace member of the manifest next to that lockfile, or the lockfile
   lists a local crate with its name) add nothing. Otherwise each declared
   dependency is a requirement (ADR-0011) with its specifier, kind
   (registry, git, path), source and scope. Workspace-inherited
   declarations are resolved from the workspace root (see 8) inside the
   scanned directory; if there is none, or it does not declare the
   dependency, the file fails to parse. Cargo refuses such a manifest as
   well, and the declaration that is missing can pin a version. Only an
   exact `=x.y.z` requirement on crates.io pins one version and resolves to
   a direct package.
8. **Workspace root.** A path dependency can belong to another workspace
   than the lockfile: a `fuzz` directory with its own `[workspace]` usually
   depends on the crate above it. `dependency.workspace = true` is
   therefore resolved per manifest, by the rules of Cargo: the manifest
   itself if it has `[workspace]`; else the directory `package.workspace`
   names; else the nearest ancestor with `[workspace]` that does not
   exclude the manifest, where an ancestor with `package.workspace` leads
   to the root it names. An entry of `members` wins over `exclude`, except
   through a glob. Only files inside the scanned directory are read.
   If that root is outside it, missing, broken or not a workspace, the
   lockfile is still reported, because it holds every version. What the
   declaration would have told is not guessed: the scopes it could affect
   count as production, and it is listed as an unresolved requirement with
   the source `workspace = true`. A root that can be read but does not
   declare the dependency is a parse error, as in Cargo.

## Consequences

- Several versions of one crate get the right edges, and a lockfile that
  Cargo itself would partly ignore fails closed instead.
- Without the `Cargo.toml` files, scopes are unknown and reported as
  production; direct and transitive packages are still exact.
- Transitive edges carry no scope: Cargo.lock does not record whether a
  crate needs another one for building or as an optional feature.
- `[patch]` and `[replace]` in a manifest without a lockfile are not
  applied: the requirements are reported as declared, with low
  confidence.
- Binaries built with `cargo-auditable` are not read yet; the scanner only
  discovers files by name.

## Alternatives considered

- **Treat all local crates as unresolved path requirements.** Rejected:
  the root package and workspace members are the project itself, not a
  dependency of unknown version.
- **Ignore unresolvable references like Cargo.** Rejected: an edge that is
  silently dropped hides a dependency path, and the lockfile is no longer
  what Cargo would build.
