<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0040: Packages that do not come from the public registry

- Status: Accepted
- Date: 2026-12-25

This refines the matching of packages in [ADR-0013](0013-vulnerability-matching.md).

## Context

An advisory is about a package of a public registry. The matcher compared it with every package of the same ecosystem and name, wherever a lockfile obtains it from. A crate from a git fork at version 1.6.1 counted as the published 1.6.1:

- If 1.6.1 is not affected, the report said nothing, although the fork may lack the fix.
- If it is affected, the finding claimed a high confidence in the identity of the package.

The files record the source in the package URL (`vcs_url`, `repository_url`, `download_url`) or in a field of the entry (`resolved` in npm lockfiles). Both reach the matcher as the origin of the package.

## Decision

**What counts as public.** The registries and mirrors that the check for [dependency confusion](0027-dependency-confusion.md) already knows. Three additions:

- A file that records no source is taken to mean the public registry, as the package managers do.
- A Python package from a private index counts as public when every file of it has a URL on the public file host.
- `test.pypi.org` is public, but it holds other packages than PyPI, so it is not a mirror of it.

Every other source is one of `vcs`, `other_host`, `local` and `unreadable`. A source that cannot be read is never treated as public.

**An affected version stays a finding.** The source may be a proxy of the public registry or a fork with the same flaw, and hiding a vulnerability is the worse error. The confidence says what is not known:

| Source | Package identification | Affected version |
| --- | --- | --- |
| `other_host` | Medium | High |
| `vcs`, `local`, `unreadable` | Low | Low |

The evidence has the facts `source_kind` and `source`. The policy treats the finding like any other. That holds for malicious packages too.

**A version that is not affected proves nothing.** The advisories of the name are listed under `not_checked`, with the source, once per file. The exit code of `scan` does not change, as for other dependencies that cannot be compared. `antguard explain` answers `not_checked` with exit code 3, because it was asked about that one advisory.

**Files that have both.** When one file obtains the same version from the public registry too, the public package is installed, and it is matched as such.

## Consequences

- A project that installs everything through a private proxy gets an entry for every package that has advisories which do not affect its version. The scan cannot tell a proxy from a registry with other content. [ADR-0045](0045-declared-public-mirrors.md) lets the project declare it.
- An internal package on a private registry that shares its name with a public malicious package is a critical finding, as before, now with a medium confidence.
- An index that is declared for a whole requirements file or Pipfile, and not per package, does not reach the matcher. Those packages count as public (changed by [ADR-0045](0045-declared-public-mirrors.md)). The check for dependency confusion looks at such indexes for the declared internal names.
- Go modules and GitHub Actions are not concerned: their names say where they come from.
- Sources are shown without credentials, query strings and fragments.

## Alternatives considered

- **Do not match these packages at all.** Findings that are correct today would disappear for everyone behind a proxy.
- **Exit code 3 for every such package.** Every project with a git dependency that has an advisory would fail, with no way to resolve it.
- **Compare the integrity hash with the public registry.** That would prove the identity of a proxied package, but it needs the network or the registry's hashes in the database.
