# ADR-0054: Registries of package manager settings, and files without hashes

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

Three reports of the lockfile integrity rules ([ADR-0023](0023-lockfile-integrity.md)) were missing or not useful:

- A `.npmrc` or `.yarnrc.yml` in a repository redirects every installation, but was ignored because it must not add trust.
- npm versions with a known defect write lockfiles without any hash. One real project gave 1346 findings `AG-LOCK-004` for a single file, which hid everything else.
- `https://pypi.python.org/simple`, which older Pipfiles contain, was reported as a registry that is not configured.

## Decision

1. **Settings files are read to report, never to trust.** Next to a lockfile, `.npmrc` (npm, pnpm, Yarn 1, Bun) and `.yarnrc.yml` (Yarn 2 and later) are read for the default registry and those of scopes. A registry that is not configured in antguard is `AG-LOCK-005`; one without encryption is `AG-LOCK-003`. The references have their own kind, which neither the set of allowed registries nor the checks for dependency confusion and release cooldown use.
2. **Nothing else leaves these files.** They hold tokens, and some registries put one in the path. Only the scheme, host and port of a registry URL are shown, and nothing of a URL that is ambiguous. The keys of credentials are not passed on by the parser. Errors never quote the content: a file that cannot be read is `source_unreadable` under `not_checked`. A URL with an environment variable is `environment_variable`, unless the variable comes after a host that is not configured: adding one must not hide the host.
3. **Files without hashes are one finding.** When at least two packages of a file have no usable hash, and the entries without one are more than those with one, there is one `AG-LOCK-004` for the file. Its first evidence item has the counts (`packages`, `entries`, `entries_examined`, `entries_hash_not_usable`), followed by up to five examples. Otherwise each package stays a finding of its own, because one missing hash among many is what an attack leaves behind. What the format does not record is still not counted.
4. **pypi.python.org is PyPI.** On 2026-12-25 `https://pypi.python.org` answered requests for `/simple/`, for the pages of projects and for package files with a permanent redirect (301) to the same path on `https://pypi.org`, and requests without encryption with 403. The https address is therefore treated like `pypi.org`, also when a project configured other registries: it is then reported just like `pypi.org`. With `http://` it stays a finding.

## Consequences

- **Finding IDs.** The ID of the file finding depends on the rule and the file only, so it is stable while packages come and go. The IDs of the per-package findings that it replaces are gone; IDs of other findings do not change. A file that crosses the limit of one half changes between the two forms.
- A file-level finding that was accepted covers further missing hashes in that file. Regenerating the lockfile is the better answer.
- An attacker who removes most hashes of a file gets one finding of the same level instead of many.
- A project whose `.npmrc` names a private registry gets a medium finding until the registry is configured, also when no lockfile entry shows its host. That is a warning under the default policy.
- Not read: settings of the user or the machine, and settings such as `strict-ssl`. `.yarnrc` of Yarn 1, `bunfig.toml` and `pnpm-workspace.yaml` are read since [ADR-0074](0074-settings-files-of-bun-yarn-and-pnpm.md).

## Alternatives considered

- **Group by a fixed number of findings.** Rejected: ten stripped hashes in a file with a thousand entries are not a defect of npm.
- **Keep the individual findings next to the summary.** Rejected: the report would stay unreadable.
- **Show the path of the registry in a settings file.** Rejected: it can be a token, and the host is enough to find the line.
- **Add `pypi.python.org` to the default registries.** Rejected: it would be missing as soon as a project lists `pypi.org` itself.
