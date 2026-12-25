<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0045: Declared mirrors of the public registry

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

A package that a lockfile obtains from an unknown host is not taken for the public package of that name ([ADR-0040](0040-packages-from-other-sources.md)). For a project that installs everything through its own mirror this means an open entry for nearly every package, and no answer from the [release cooldown](0022-release-cooldown.md). The scan cannot tell a mirror from a registry with other content, but the owner of the project can.

Two more gaps were known. An index that a requirements file or `Pipfile.lock` names for all of its packages did not reach the matcher, so those packages counted as public. And the cooldown had a classification of sources of its own, which disagreed with the matcher in some cases.

## Decision

1. **A setting of its own.** `public_mirrors.npm`, `.pypi` and `.cargo` list https URLs. The declaration says: what lies below this URL is the package that the public registry has under the same name and version. `registries` does not say that, because it also holds registries with internal packages.
2. **Only the configuration of antguard grants it.** `.npmrc`, `pip.conf`, `Cargo.toml` and the index lines of a requirements file never do. The file `.antguard.yaml` is trusted as it is for `scope`, `registries` and `policy`: a pull request can change it, the report lists every declaration, and reading it from the base branch is planned.
3. **It has effect where the identity of a package matters:** matching with advisories, the confidence of findings, the release cooldown, upgrade suggestions and `antguard explain`. The evidence of a finding names the mirror.
4. **It silences no other check.**
   - It does not allow the registry. `AG-LOCK-001` and `AG-LOCK-005` are reported until `registries` lists it too.
   - A package with a declared internal name that comes from a mirror is an `AG-DEPCONF-001` or `AG-DEPCONF-002` finding, also when `registries` lists the mirror. Whatever is public can be installed from there. Before the declaration this was a registry that is not known, or a private one.
5. **URLs are compared strictly**, with the parser of [ADR-0023](0023-lockfile-integrity.md): the same host and port, and a path that is equal or continues after a `/`. Credentials do not count as the host. Dot segments, encoded separators and backslashes are not accepted. A package that was recorded with `http` does not come from the mirror, because anybody on the way can answer for it.
6. **A declaration that cannot work is an error** (`CONFIG_INVALID`): an empty section or list, an unknown ecosystem, a misspelled section name, a URL that is not https or has credentials, a query or a fragment, overlapping entries, TestPyPI, and a URL that contains more than a known public registry, such as `https://github.com/` for Cargo. A valid mirror that no package comes from is shown in the report, because its URL may be wrong.
7. **An index named for a whole file counts** for its packages that record no source. When one of the indexes is public, or the file only names extra indexes, so that pip also asks its default, the packages count as public, as before. Otherwise a declared mirror decides, and otherwise the packages come from another registry.
8. **One classification.** The cooldown uses the one of the matcher. When one file obtains a version from the public registry and another file from elsewhere, the first is judged by its age and the second is listed as not checked.

## Consequences

- A requirements file whose only index is a private one now has the same open entries as a lockfile that names it. They do not change the exit code.
- The cooldown now judges a few packages that it did not check before: those from well-known public mirrors, and those of a private index that passes on the files of `files.pythonhosted.org`.
- A wrong declaration makes the scan compare private packages with advisories about public ones, and takes a changed copy for the original. Repositories that combine private and public packages under one URL should not be declared. The scan cannot detect this, and nothing is downloaded to verify it.
- A URL without a path declares the whole host.
- Go modules are not concerned: their names say where they come from.

## Alternatives considered

- **Treat every entry of `registries` as a mirror.** Rejected: a private registry would silently count as public.
- **A flag on the entries of `registries`.** Rejected: one entry would then both allow and vouch for a registry, and the two are different decisions.
- **Read the registry from `.npmrc` or `pip.conf`.** Rejected: such a file lies in the repository, and changing it must not make a source trusted.
- **Ignore internal names from a mirror.** Rejected: a mirror passes on what anybody publishes, which is how dependency confusion works.
