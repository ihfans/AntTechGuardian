# ADR-0009: npm dependency graph and package origin

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

The npm adapter turns `package-lock.json`, `npm-shrinkwrap.json` and
`package.json` into the common dependency graph. Several choices are not
dictated by the file formats:

- npm lockfiles describe an installed tree, not a list of edges. Version 1
  nests `dependencies` objects; versions 2 and 3 key `packages` by install
  location (`node_modules/a/node_modules/b`). Which copy of a dependency a
  package uses depends on where it is installed.
- Workspace members, the project root and other linked local directories
  appear in the same structures as third-party packages.
- Supply chain checks need to know where each package came from (registry,
  git, tarball URL, local file) and its integrity hash. The domain package
  model had no place for this.
- A `package.json` without a lockfile only declares ranges. Reporting
  nothing would hide the project; inventing resolved versions would make up
  data.

## Decision

1. **Resolution.** Dependencies are resolved the way Node.js and npm do:
   from the requiring package's own location, the nearest `node_modules`
   directory that holds the name wins, walking up towards the project root.
   Version 1 is resolved the same way through the nesting. A dependency the
   lockfile does not contain (an optional dependency for another platform,
   an unmet peer) adds no edge.
2. **First-party code.** The root, workspace members and linked local
   directories (`"link": true`, or a `file:` directory in version 1) are not
   packages. The dependencies they declare are the direct dependencies of
   the project, with the scope of the declaration (`dependencies` prod,
   `devDependencies` dev, `optionalDependencies` optional,
   `peerDependencies` peer). Version 1 does not list the root's direct
   dependencies, so the `package.json` next to it is read; without it, the
   top-level entries that no other entry requires are taken as direct.
3. **Scopes on edges.** Edges carry prod, optional or peer scope from the
   group that declares them. Version 1 merges optional dependencies into
   `requires`; an edge to a package flagged `optional` from one that is
   neither optional nor dev is recorded as optional. Each package also keeps
   the scope npm computed for it from its `dev`, `optional`, `devOptional`
   and `peer` flags; `devOptional` maps to optional, the more important of
   the two.
4. **Aliases.** `npm:real@version` dependencies are reported under the real
   package name, which is what advisories name.
5. **Origin fields.** `domain.Package` gains four additive fields:
   `Resolved` and `Integrity` (kept exactly as the lockfile records them, for
   every kind of source), `Bundled` (shipped inside the parent's tarball, so
   no own origin is expected) and `Unresolved` (the version is not an exact
   resolved version). When the same package is merged from several files,
   the first recorded origin wins, it is bundled only if every copy is, and
   it is unresolved only if every copy is.
6. **Manifests.** A `package.json` next to a lockfile of any package
   manager, or one that an npm lockfile in a parent directory lists as a
   location (a workspace member), adds nothing. Otherwise its direct
   dependencies are reported as direct packages whose version is the
   declared requirement exactly as written (for example `^1.2.0`), marked
   `Unresolved`. Local `file:`, `link:` and `workspace:` specifiers are
   first-party and skipped. Conclusions about unresolved packages must carry
   low confidence.
   An exact version (`3.0.5`, `=3.0.5`, `v3.0.5`, also behind an `npm:`
   alias) is not marked `Unresolved`: every package manager installs that
   release, and an exact pin in a `pyproject.toml` is read the same way
   (ADR-0011). It stays `Unresolved` when the project can replace it: an
   override for direct dependencies (`overrides`, `pnpm.overrides`,
   `resolutions`, or `overrides` in `pnpm-workspace.yaml`, in the directory or
   in a workspace above it that lists the directory) asks for something else,
   a workspace member has the same name, or one of these files cannot be read.
   Which package manager is used is not known, so the rules of all of them
   count, and ranges in selectors are not compared. Files that
   `pnpm-workspace.yaml` includes count as ADR-0074 says, also for the list of
   the workspace members. When that list cannot be read, every directory below
   can be a member. For the same
   reason the registries of every settings file count: `.npmrc`,
   `bunfig.toml`, `.yarnrc`, `.yarnrc.yml` and `pnpm-workspace.yaml`, each
   found from those directories as ADR-0074 says for a lockfile.
7. **Strictness.** Duplicate JSON keys, unknown lockfile versions, entries
   without a version and invalid names or locations are parse errors, so
   the scan fails closed instead of choosing one interpretation.

## Consequences

- Nested duplicates of different versions become separate nodes with
  correct edges, so dependency paths point at the copy that is actually
  used.
- Supply chain checks can read `Resolved`, `Integrity` and `Bundled` from
  the graph without re-reading lockfiles.
- Unresolved packages have PURLs whose version is a range (for example
  `pkg:npm/a@%5E1.2.0`); version comparison on them fails, so matchers must
  treat them separately instead of comparing.
- Git and tarball dependencies keep the registry PURL type without a
  `vcs_url` or `download_url` qualifier, so the same name and version from a
  fork and from the registry are one node. Version 1 records the git or
  tarball locator in place of the version; such packages are marked
  `Unresolved`.
- Ancestor `yarn.lock` and `bun.lock` files are not yet consulted for
  workspace membership; until their adapters exist those files are
  reported as unsupported, so the scan still fails closed. Adapters of other
  package managers register their lockfile with the npm adapter for this
  check (`pnpm-lock.yaml` does, see ADR-0015).
