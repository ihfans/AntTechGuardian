<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0018: Yarn lockfile

- Status: Accepted
- Date: 2026-12-23

## Context

Yarn records the resolved dependencies of a project in `yarn.lock`, in two
unrelated formats:

- Yarn 1 ("classic") writes a text format of its own. It looks like YAML
  but is not: every line is either `key value` or a comma-separated list of
  keys ending in `:`, keys and values are bare words or JSON strings, and
  the file starts with the comment `# yarn lockfile v1`.
- Yarn 2 and later ("berry") write YAML with a `__metadata` entry whose
  `version` identifies the layout: 4 (Yarn 2 and 3.0), 5 (3.1), 6 (3.2 to
  3.8), 7 (Yarn 4 release candidates) and 8 to 10 (Yarn 4). The entries
  have the same fields in all of them.

In both formats an entry is keyed by the descriptors that resolve to it
(`a@^1.0.0`, `a@npm:^1.0.0`) and lists the dependencies of the package as
`name: range` pairs, which form the descriptor of another entry. Several
choices are not dictated by the formats:

- `yarn.lock` does not say which dependencies the project declares, nor
  whether they are dev, optional or peer dependencies. Yarn 2 records
  workspaces as entries, but lists their dev dependencies together with
  the others. Yarn 1 does not record workspaces at all.
- Yarn 2 applies the `resolutions` field of the project's `package.json`
  and the dependency catalogs of `.yarnrc.yml` (`catalog:` ranges) before
  it resolves a dependency, without writing the result into the
  dependencies of the entries. Ranges with a relative path are bound to
  the workspace that declares them (`portal:../x::locator=...`).
- Yarn 2 applies built-in compatibility patches (`patch:` descriptors) to
  some packages and lists both the patched and the original package.
- The npm adapter reports a `package.json` without a lockfile next to it as
  unresolved declarations (ADR-0009), which would double-count every
  workspace member.

## Decision

1. **Formats.** The adapter reads Yarn 1 lockfiles (recognised by the
   header comment) and Yarn 2 and later lockfiles with
   `__metadata.version` 4 to 10. Any other version, or a file that is
   neither, is a parse error.
2. **Yarn 1 reader.** A small reader of its own, not a YAML library: two
   space indentation, at most three levels, JSON strings or bare words.
   Tabs, odd indentation, numbers, unknown fields, duplicate fields,
   duplicate keys and malformed lines are parse errors.
3. **Strict YAML.** The Yarn 2 document is checked before it is
   interpreted, as for pnpm (ADR-0015): anchors, aliases, explicit tags,
   merge keys, duplicate keys, non-scalar keys, more than one document,
   nesting deeper than 8 levels and files over 32 MiB are rejected.
   Unknown entry and `__metadata` fields, a duplicate descriptor or
   resolution and an entry without version or resolution are parse
   errors.
4. **References.** A dependency `name: range` resolves to the entry keyed
   `name@range`, or `name@npm:range` when the range has no protocol, after
   the project's `resolutions` (Yarn's pattern rules: `name`,
   `name@range`, `parent/name`, `parent@range/name`) and catalogs are
   applied. A descriptor bound to a workspace is found without its
   parameters, using the `locator` parameter when several workspaces use
   the same relative path. A reference that does not resolve is a parse
   error, so a stale or truncated lockfile fails closed.
5. **Identity.** Packages are npm packages (`pkg:npm/...`). The name is
   the real one: from the resolution in Yarn 2 (which names the aliased
   package), from the keys in Yarn 1 (see 10). A patched package is
   reported as the package it patches; its original entry is the same
   package. In Yarn 2, the version of an `npm:` resolution, or of the
   `npm:` package inside a patch, is the version of the package (see 11).
   A version that is not exact (a git or tarball dependency) is kept as
   recorded and the package is marked `Unresolved`; no version is ever
   guessed.
6. **First-party code and scopes.** Workspaces (`workspace:` resolutions
   in Yarn 2; in Yarn 1 the directories the `workspaces` field of the
   `package.json` next to the lockfile matches, in array or object form,
   with `!` exclusions) and local directories (`portal:`, `link:`, `file:`
   directories) are not packages. Their dependencies are the direct
   dependencies of the project. The scope comes from the `package.json` of
   each workspace: `dependencies` prod, `devDependencies` dev,
   `optionalDependencies` optional, `peerDependencies` peer; in Yarn 2 a
   dependency the `package.json` does not mention, or a workspace without
   `package.json`, is prod, and `dependenciesMeta` optional makes it
   optional. In Yarn 1, a declaration the lockfile does not describe must
   name another member, a linked directory or a peer dependency (Yarn 1
   does not install peers); anything else is a parse error. Local
   directories give their dependencies the scope they are used with.
7. **Edges.** Dependencies of packages are prod edges, and optional edges
   for Yarn 1 `optionalDependencies` and Yarn 2 `dependenciesMeta`
   optional. Peer dependencies of packages are not edges: the lockfile
   does not record what they resolve to. As for pnpm format 9, reachable
   packages get the declared scope dev and the scanner derives the real
   scope; unreachable entries keep an unknown scope.
8. **Origin.** `Integrity` is the Yarn 1 `integrity` or the Yarn 2
   `checksum`, as recorded (Yarn 4 prefixes it with the cache key, earlier
   versions do not). `Resolved` is the Yarn 1 `resolved` URL or the Yarn 2
   resolution locator, as recorded, including git commits, tarball paths
   and patch parameters.
9. **Workspaces.** The npm workspace hook (ADR-0015) gains a variant that
   may read other files, because Yarn 1 members are only known from
   `package.json`. A `package.json` adds nothing when an ancestor
   `yarn.lock` lists its directory as a workspace or a local directory:
   for Yarn 2 from the resolution lines alone, without decoding the whole
   lockfile; for Yarn 1 from the `workspaces` patterns and the `file:` and
   `link:` declarations of the project's manifests.
10. **Yarn 1 entries with several names.** Yarn 1 joins all keys that
    resolved to the same file, so an alias and the package it stands for
    share an entry:
    `"string-width-cjs@npm:string-width@^4.2.0", string-width@^4.1.0`. Its
    `name` field is the name the first key is installed under, here the
    alias, and not the name of the package. The name therefore comes from
    the keys that ask the registry: the target of an `npm:` alias, or the
    name in a key with a version, range or tag. The `name` field, and the
    names of keys with a URL, repository or path, only count when there is
    no such key. When the registry keys name different packages, the entry
    is divided into one package per name, each with the recorded URL. A key
    or `name` field added to the entry of another package thus cannot
    rename it, and the rule for a file of another package (ADR-0023) still
    reports it. One case is legitimate: `resolutions` in the project's
    `package.json` that replace a package by another one
    (`"a": "npm:b@^2"`) make Yarn write `a@^1, "a@npm:b@^2"`. The keys of
    `a` then belong to `b`, but only if the `package.json` has that
    resolution and the entry has its key.
11. **Yarn 2 version field.** Yarn reads the package from `resolution`: it
    downloads the archive that locator names and stores the `checksum`
    under it. The `version` field is only copied along, without a
    comparison, so a lockfile where the two differ keeps installing the
    version of the resolution. JupyterLab releases contain such an entry.
    The version of the resolution is reported and the field is ignored.
    Refusing the file, as this adapter first did, hid every other package
    of the lockfile.

## Consequences

- Yarn projects of both generations are scanned with correct direct and
  transitive relationships and dev, optional and peer scopes, without
  unresolved noise from the members' `package.json` files.
- The adapter reads the project's `package.json` files and, when a
  `catalog:` range is used, `.yarnrc.yml`. A malformed `package.json` or
  an unreadable workspace makes the lockfile fail to parse.
- A Yarn 1 lockfile without `package.json` next to it reports its packages
  without roots (relationship unknown).
- A Yarn 1 workspace whose member `package.json` files are missing from
  the scanned tree fails closed when a package depends on a member, since
  the member cannot be recognised.
- `resolutions` with semantics beyond the documented patterns, and
  `.yarnrc.yml` files outside the lockfile's directory, are not
  interpreted; a dependency that then does not resolve fails closed.
- Packages that differ only in their patch, git commit or tarball origin
  but share name and version are one graph node, as for npm and pnpm.
- No new dependency: the YAML library is `go.yaml.in/yaml/v3`, already a
  direct dependency.
