# ADR-0027: Dependency confusion rules

- **Status:** Accepted
- **Date:** 2026-12-24

## Context

Organisations publish packages to a private registry under names that nobody has registered publicly. In a dependency confusion attack somebody registers such a name in a public registry, and a package manager that asks both prefers the public one, for example because its version is higher. Name and version of the result look familiar, and the public registry is an allowed source, so neither advisory matching nor the [lockfile integrity rules](0023-lockfile-integrity.md) report it. Only the project knows which names are internal.

What the files say about the registry differs:

- npm, Yarn 1, uv and Cargo lockfiles record a registry or a URL per package. npm documents `registry.npmjs.org` in `resolved` as a [magic value](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json) for "the currently configured registry".
- pnpm, Yarn 2 and later, Bun and poetry record nothing for the default registry, and which one that is depends on the machine.
- Requirements files and older `Pipfile.lock` entries only have a list of indexes for the whole file. pip [checks all of them without priority](https://pip.pypa.io/en/stable/cli/pip_install/) and warns that `--extra-index-url` allows this attack. That option adds to the main index, which is `https://pypi.org/simple` by default.

## Decision

1. **Declaration.** `internal_packages.npm`, `.pypi` and `.cargo` in `.antguard.yaml` list what is internal: an exact name (`acme-utils`), a prefix (`acme-*`) or, for npm, a scope (`@acme`, the same as `@acme/*`), a prefix in a scope (`@acme/ui-*`) or a scoped name. Without a declaration the check has nothing to compare and the report shows an empty `declared` list.
2. **Strict patterns.** A declaration that covers nothing looks like protection, and one that covers too much hides real findings among false ones. Both are configuration errors (`CONFIG_INVALID`) where they can be recognized: `*` alone or not at the end, an unscoped prefix without a separator (`acme*`) or with fewer than two characters before it, a wildcard in a scope name (`@acme*`), a name the ecosystem does not allow, a version, a duplicate, an empty list, an unknown ecosystem, and a top-level key that starts with `internal` but is not `internal_packages`. A valid pattern that matches no dependency of the scan is not an error, because one file can serve several projects and workspace members are not dependencies, but the report lists it.
3. **Names.** Names are compared in the normalized form of the ecosystem: PEP 503 for PyPI, case and `_`/`-` ignored for crates.io, case ignored for npm.
4. **Public registries are a fixed list**: npmjs, the Yarn host, PyPI and TestPyPI, crates.io, and a few well-known public mirrors. The `registries` setting does not change it; mirrors declared under `public_mirrors` are added to it ([ADR-0045](0045-declared-public-mirrors.md)). Most npm projects have to list `registry.npmjs.org` there, and a public registry stays public when it is allowed.
5. **Outcome of an entry.** Each entry of an internal package has exactly one outcome:

   | What the file records | Outcome |
   | --- | --- |
   | a public registry, or a file on one | finding `AG-DEPCONF-001` |
   | several indexes for the whole file, a public one among them; or only `--extra-index-url` | finding `AG-DEPCONF-002` |
   | a registry from `registries` that is not public | counted as `private_registry` |
   | a git repository, a local path or a workspace member | counted as `other_source`: no registry is asked for the name |
   | nothing, another registry, an unreadable URL, a variable, a bundled copy, a manifest that does not say it | `not_checked` with the reason |

   A private index whose file URL points to the public registry passes on a public package and is `AG-DEPCONF-001`. Workspace members and linked directories are first-party code and never examined.
6. **Not known is not passed.** `not_checked` entries are shown by name and do not change the exit code, as for the other rules. Guessing "public" would give a false finding in every correctly configured pnpm, Yarn 2, Bun or poetry project; guessing "private" would hide the attack.
7. **Unpinned requirements** are judged by the indexes of their file like pinned ones, because the attack needs no lockfile. pip applies the index options of all files joined by `-r` and `-c`, so the adapter records which files a declaration covers.
8. **Levels** are fixed, recorded as `dependency-confusion/v1`, and high for both rules, so the [built-in policy](0026-built-in-policy.md) fails the scan by default. Not critical, because the file does not prove that the content is malicious. Not medium, which would only warn: the project itself declared that these names must not come from there. A hash does not lower `AG-DEPCONF-002`. It stops a later replacement, but the file does not say from which registry the hashed content came, so it can be the hash of the attacker's package.
9. **Overlap with `AG-LOCK-*`.** With the default registries there is none: the public registry is allowed there. When `registries` lists only private ones, the same entry is also `AG-LOCK-005`, and both are kept on purpose. They state different facts with different remedies ("this registry is not configured", "somebody else can own this name"), and accepting the public registry must not silently accept an internal name from it. An entry from an unknown host is only reported by `AG-LOCK-001` or `AG-LOCK-005`; here it is `not_checked`.
10. **Identity.** Rule, file and package identify a finding. The host is evidence only, since moving between hosts of a public registry changes nothing.
11. **Exit code.** The rules do not decide it. Their findings go to the policy, where `severity-threshold` judges them. With `policy.fail_severity: critical` they become warnings.

## Consequences

- Positive: works offline, and also finds the risk before an attack, when a requirements file merely allows the public registry.
- A single version can be accepted for a limited time ([ADR-0032](0032-dependency-confusion-exceptions.md)). The lasting ways out are to fix the source (for pip, one private index that proxies the public one, set with `--index-url`), or to remove a name that is not internal from the declaration.
- Names an organisation publishes publicly itself, including private packages on npmjs.com, must not be declared: the public registry is their correct source.
- Because of the magic value, an npm lockfile can name `registry.npmjs.org` although a machine is configured to use a private registry. This is still reported: on any machine without that configuration the public package is installed.
- Not detected: a private registry or an unlisted public mirror under `registries` that passes on public packages without showing it in the URLs; index settings outside the scanned files (`pip.conf`, environment variables, `.npmrc`); an internal name used as an npm alias for another package, because packages are compared by their real name.
- uv and recent releases of Pipenv stop at one index, so for them `AG-DEPCONF-002` describes what pip and older releases do with the same file.
- A `package.json` or `pyproject.toml` without a lockfile is `not_checked`. [ADR-0058](0058-registries-named-by-manifests.md) evaluates `Cargo.toml` and Pipfile.
- A pull request can remove a declaration from `.antguard.yaml`: reading the configuration from the base branch is planned.

## Not covered: Go and others

Go modules have no registry per package. `go.sum` holds hashes but not the source, module paths contain the host that owns them, and `GOPRIVATE` is a setting of the machine. `internal_packages.go` is therefore an error that points to `GOPRIVATE`. Container images name their registry in the reference. Other ecosystems follow with their adapters.

## Alternatives considered

- **Derive internal names from `.npmrc` scopes or `registries`.** Rejected: the pull request that changes the lockfile can change `.npmrc`, and `registries` does not say which names belong where.
- **Ask the public registry whether the name exists.** Rejected: a scan does not use the network, and the request would publish internal names.
- **Regular expressions or free wildcards.** Rejected: easy to write too broadly, and an unescaped `.` is hard to notice.
- **Treat every registry that is not configured as public.** Rejected: that is what `AG-LOCK-001` and `AG-LOCK-005` report, and calling a private host public would be wrong.
- **Level critical.** Rejected: a public package with an internal name can also be the organisation's own.
