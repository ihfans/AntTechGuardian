# ADR-0068: Release dates of npm packages from the registry

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

The release cooldown reads publication times from the release index ([ADR-0021](0021-release-index.md)). npm has none, because it publishes no bulk feed with times, so npm packages are reported as not checked. Asking the registry about each package gives the times, but tells it which packages a project uses, including private names if nobody takes care.

What the registry offers, checked on 2026-12-26 against its documentation and with a few requests:

| Source | Publication time | Size, compressed |
| --- | --- | --- |
| Full package document, `GET /<package>` | Yes: `time` maps every version to a time | is-odd 6 KB, lodash 47 KB, react 1.4 MB, next 2.4 MB |
| Abbreviated document (`application/vnd.npm.install-v1+json`) | No, only `modified` for the whole package | is-odd 3 KB, lodash 29 KB, react 1.2 MB, next 2.1 MB |
| Document of one version, `GET /<package>/<version>` | No. Where it has a `Last-Modified` header, that is when a cache fetched it | 1 to 3 KB |

`modified` is an upper bound for every publication, but it also changes without one: lodash had changed the day before, years after its last checked release.

## Decision

1. **Off by default, and not in the configuration file.** `--registry-lookup` or `ANTGUARD_REGISTRY_LOOKUP` turns it on, for `antguard scan` only. The key `registry_lookup` in `.antguard.yaml` has no effect and gives the warning `not_from_file`: the file belongs to the scanned project, and a project must not decide what leaves the machine. The report always says how many names were sent. Air-gapped mode together with the option is a usage error, not a silent choice between the two.
2. **A name is sent only when it is shown to be public.** `internal/registrylookup.Rules` judges each name over the whole scan, and one reason against it is enough: it is declared internal; any file takes any version of it from another source, also from a declared mirror or a public mirror that somebody else runs; or a package manager configuration next to a lockfile names another registry for its scope or for everything, or cannot be read. The last point also outweighs a public URL in the lockfile, because npm defines `registry.npmjs.org` there as "the currently configured registry". The recorded URL must be that of the package itself.
3. **A file that records no registry shows nothing.** `pnpm-lock.yaml`, `bun.lock` and Yarn 2 lockfiles leave the registry out, also for private scopes in some setups. Their names are not sent, unless `registries.npm` in the configuration names the public registry and nothing else. That is the existing way to state where packages may come from. A hostile project can state it falsely, but then reveals only the names it brought itself.
4. **One full document per package.** It is read as a stream, and only `name` and `time` are kept. The abbreviated document would save 15 to 50 percent of the bytes, but every recently modified package would need a second request.
5. **Missing is never old.** A version is only judged by a publication time that the registry states for exactly that version. A failure, a limit, an unknown version or an unusable time leaves it not checked, each with its own reason. This does not change the exit code, as for other unknown ages ([ADR-0022](0022-release-cooldown.md)).
6. **Bounds.** 5,000 names, 8 at a time, 5 minutes and 1 GiB per scan, 32 MiB per response and 128 MiB decompressed, nesting depth 64, no redirect to another host, and a stop after 5 failures in a row.
7. **A cache of times, without expiry.** npm does not allow a version number to be used again, so a publication time stays valid. Only times are stored, never that a version is missing. The rules of point 2 are applied before the cache is read. It is a separate file next to the database, because a scan opens the database read-only and an update replaces it.
8. **An index has priority.** Once the database has a release index for npm, the scan uses that and asks nobody.

## Consequences

- Positive: the cooldown covers npm for users who accept the requests, without waiting for an official index.
- Negative: users of pnpm, Bun and Yarn 2 need one more line of configuration.
- Negative: a private registry that is only named in a personal `.npmrc` or in the environment is not seen. antguard does not read those files, so such names must be declared under `internal_packages`. The documentation says so.
- Negative: the first scan of a large project transfers tens of megabytes. Later scans only ask about new versions; a CI job without a stored cache asks every time.
- The times are what the registry says over HTTPS. They are not signed.

## Alternatives considered

- **Send everything that is not declared internal.** Rejected: it leaks every private name of a project that has not declared any.
- **Send unscoped names from files without a registry.** Rejected: private packages without a scope exist, and these are the names that dependency confusion needs.
- **Allow the option in a file given with `--config`.** Rejected: that file is often the one of the project too, and the rule "never from a file" is easy to check.
- **`Last-Modified` of a package file (tarball).** Rejected: for is-odd 3.0.1 it is 12 minutes after the publication, and nothing defines it.
- **An index built from the change feed.** Needs hundreds of thousands of requests per month. That is work for one official pipeline, not for every client.

## Sources

- npm registry API and package metadata: https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md and https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md
- `resolved` in lockfiles: https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json
- Reuse of version numbers: https://docs.npmjs.com/policies/unpublish
