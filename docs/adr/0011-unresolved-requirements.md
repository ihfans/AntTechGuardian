<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0011: Declared dependencies without a resolved version

- Status: Accepted
- Date: 2026-12-23

## Context

Some dependency files do not determine which version gets installed. A pip
requirements file may say `requests>=2`, `requests` or
`git+https://host/repo.git`; a Pipfile without its lockfile says
`requests = "*"`; a lockfile may point at a local directory that is the
project's own code. The dependency graph model (`domain.Package`) needs one
exact version per node, because Package URLs, advisory matching and finding
identity are all keyed by version.

Two easy answers are wrong for a security tool:

- inventing a version (the lowest allowed one, the newest one on the
  registry) makes the report look certain when it is not, and needs network
  access or guessing;
- dropping such dependencies hides them: a project could look clean
  because nothing was pinned.

The scan must still be honest and fail-closed: a manifest that is only
partly understood must not be reported as complete.

## Decision

`domain.ParseResult` carries, next to the graph, a list of
`domain.Requirement` values: dependencies as declared, with name,
specifier, extras, environment marker (kept, never evaluated), hashes,
kind (`registry`, `vcs`, `url`, `path`), source with credentials removed,
editable flag, scope and location. A requirement that pins exactly one
version (`==1.2.3`, `===x`, or a constraint file pin) references the
package node it resolves to. Every other requirement is unresolved and has
no package node; it is never given a version.

The scanner collects the requirements of all files (deduplicated, sorted)
and `antguard scan` reports the unresolved ones under `unresolved` with
confidence `low`. They are not coverage gaps: the file was understood
completely, it simply does not pin a version. Things the scanner cannot
read are still gaps (`PARSE_ERROR`), for example a pip include that is a
URL, an absolute path, an environment variable or a path outside the
scanned directory.

Lockfile entries that come from a local directory or file (workspace
members, path dependencies) are first-party code: they get no registry
Package URL, are reported as unresolved `path` requirements, and their
dependencies count as direct dependencies of the project. Entries from a
VCS or URL source keep their locked version and carry a `vcs_url` or
`download_url` Package URL qualifier, so they never merge with the registry
release of the same name.

A `pyproject.toml` is reported the same way. A lockfile that covers it only
replaces the declarations whose normalized name it records. Everything else
is reported as without a lockfile, because a stale or partial lockfile would
otherwise hide it. Two kinds of missing names are not reported, since the
lockfile is right to leave them out: a marker (or Poetry `python` constraint)
that excludes every Python version the project supports, and a declaration
that `uv.lock` lists with a marker in its project metadata. Only the bounds
on the Python version in a plain `and` marker are compared; any other marker
is not evaluated, so the declaration stays visible.

A `Pipfile` next to a `Pipfile.lock` follows the same rule: only the names the
lockfile records are left to it.

Dependencies declared as `dynamic` are known when they are in files named for
setuptools, in the Poetry table the build uses, or in a lockfile that was
resolved for the project. Otherwise only code or a build plugin knows them.
With another dependency file next to it, such as `requirements-dev.txt`, the
report has an unresolved entry `project.dependencies (dynamic)`: that file
often holds the list, but nothing says so. ADR-0046 applies the same rule to
`setup.py`. Without one the file is a gap
(`PARSE_ERROR`), because an empty list would look like a project without
dependencies.

## Consequences

- Reports never claim a version the files do not state.
- When vulnerability matching arrives, an unresolved requirement can only
  produce findings with low package identification and affected-version
  confidence; it cannot produce a "not affected" verdict.
- Every adapter for a manifest format with ranges (for example
  `package.json` without a lockfile) reports its declarations the same way.
- The JSON report gains `summary.unresolved` and `unresolved[]`.

## Alternatives considered

- **A low-confidence flag on `domain.Package` with a placeholder version.**
  Rejected: every consumer would have to remember to ignore the
  placeholder, and Package URLs with fake versions would leak into SBOMs.
- **Treat unpinned requirements as unsupported (exit 3).** Rejected: the
  file is fully understood, and failing every project that uses ranges
  would push users to `--allow-partial`, which hides real gaps.
- **Resolve against the registry.** Rejected: the scan works offline and
  never contacts registries for project files.
