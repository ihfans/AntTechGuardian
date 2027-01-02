<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0074: Settings files of Bun, Yarn 1 and pnpm

- Status: Accepted
- Date: 2027-01-02
- Extends: [ADR-0054](0054-package-manager-registries-and-missing-hashes.md)

## Context

antguard reported the registries that `.npmrc` and `.yarnrc.yml` name. Three other files in a repository redirect an installation just as well, and were ignored:

- `bunfig.toml`. Bun reads `install.registry` and `install.scopes` from the [file next to the `package.json`](https://bun.com/docs/runtime/bunfig). A registry is a URL, or a table with `url` next to credentials. The file [overrides `.npmrc`](https://bun.com/docs/pm/npmrc).
- `.yarnrc`. Yarn 1 [merges these files up the file tree](https://classic.yarnpkg.com/en/docs/yarnrc). In its [source](https://github.com/yarnpkg/yarn/blob/master/src/registries/npm-registry.js) a key of `.npmrc` wins over the same key of `.yarnrc`, and a scope over the default registry. A key such as `--install.registry` sets a command line option, which wins over both. Yarn 2 and later read `.yarnrc.yml` instead.
- `pnpm-workspace.yaml`. pnpm 10 and later read `registry` and [`registries`](https://pnpm.io/registries), which maps scopes to URLs or, in the newer form, URLs to what they are for. `namedRegistries` gives a registry a prefix for dependencies. The file wins over `.npmrc`. pnpm uses the one in the nearest directory above the project, and since 12.15 it can [include other files](https://pnpm.io/config-includes). pnpm also reads the `.npmrc` [in the root of the workspace](https://pnpm.io/npmrc) for a member.

## Decision

1. **The rules of ADR-0054 apply unchanged.** The registries are reported and never trusted: they are not allowed registries, do not make an internal name safe and are no public mirrors. Only scheme, host and port are shown. A file that cannot be read is `source_unreadable`, and a URL with a variable is `environment_variable`. Variables are not expanded.
2. **A file counts for the package manager that reads it.** The adapter of each lockfile reads the files. A `bunfig.toml` next to a `package-lock.json` has no effect. A `package.json` without a lockfile does not tell the package manager: when it declares an exact version ([ADR-0009](0009-npm-dependency-graph.md)), the files of all of them count, for its directory and for the workspaces above that list it. The adapters register their readers with the npm adapter for this.
3. **Precedence does not hide a registry.** When two files name different registries, both are reported. Which one wins depends on the release, on the command and on settings of the machine, and the file that loses still counts for other package managers.
4. **Yarn's own format, then YAML.** `.yarnrc` is read with the grammar of Yarn 1, which also accepts numbers and several settings in a line. Like Yarn, antguard tries YAML when that fails. All parent directories inside the scan count.
5. **pnpm.** Each scope of a registry is kept. Entries for `cargo` and `pypi` are compared with the registries of those ecosystems. Included files are read when they are in the scan. Settings that come from a package are listed as `source_unreadable` when they can name a registry. The `.npmrc` next to the `pnpm-workspace.yaml` counts for every project below that uses this file, also when the workspace does not list the project: pnpm 10 reads it then too.
6. **The registry lookup** ([ADR-0068](0068-npm-release-dates.md)) does not ask the public registry for a name when one of these files sends its scope, or every package, elsewhere. A pnpm registry with only a prefix counts for every package: releases before 11.20 do not note in the lockfile which packages came from it.
7. **Included overrides and catalogs** of pnpm take part in the check of aliases ([ADR-0053](0053-packages-under-another-name.md)). Without them, an alias that an included file declares was a critical `AG-LOCK-006`, on a lockfile as pnpm 12.25.1 writes it. The rules follow pnpm: only `pnpm-workspace.yaml` includes files, each is a `.yaml` or `.yml` file, it defines only what is delegated to it, and the overrides and each catalog have one owner. What pnpm refuses, a file outside of the scan, and settings from a package make the rules unknown: then the lockfile is not contradicted, and an alias without a known declaration is listed as `alias_not_confirmed`. A file that cannot be read is also listed as `source_unreadable`. The same reader serves a `package.json` without a lockfile ([ADR-0009](0009-npm-dependency-graph.md)), where unknown rules leave an exact version unresolved. Patterns in `packages` are relative to the file that has them. The specifiers can also be below [`overrides.rules`](https://pnpm.io/settings/dependency-resolution) and `catalog.entries`, next to options; named catalogs have no such form.
8. **Limits.** An included file has at most 1 MiB, at most 100 entries count, reading stops after 4 MiB in total, and a source can list at most 1000 settings. More than that is listed as not checkable.

## Consequences

- A project with a private registry in one of these files gets a medium finding until the registry is listed under `registries`, and a high one when `registries` lists others only.
- A file that the package manager accepts and the parser of antguard does not is listed as not checkable, and does not pass in silence.
- The line of a registry in `bunfig.toml` is that of the first place with the same text, and missing when the URL is written with escapes: the TOML parser does not tell positions.
- Not read: settings of the user or the machine, files that a `.yarnrc` names with `--use-yarnrc` or `--cwd`, `pnprServer` of pnpm (a server that resolves the dependencies and returns the lockfile), hooks that change settings, and settings for TLS (`strict-ssl`) and proxies. Apart from the root of a pnpm workspace, `.npmrc` is read next to the lockfile only, or next to the `package.json` and in the root of its workspace when there is no lockfile; for Yarn see the amendment.

## Alternatives considered

- **Report only the registry that wins.** Rejected, see 3.
- **Read `.yarnrc` with the parser for `yarn.lock`.** Rejected: it is strict on purpose and refuses common settings such as `network-timeout 600000`.
- **Ignore a pnpm registry that only has a prefix in the registry lookup.** Rejected: a private name could then be sent to the public registry.

## Amendment: parent directories of Yarn projects (2027-01-02)

Yarn also reads settings above the project, without a workspace there. A scope that only such a file sends to a private registry was asked for at the public one by the registry lookup.

- **Yarn 2 and later** read the `.yarnrc.yml` of the directory and of [every parent](https://yarnpkg.com/configuration/yarnrc), and [merge them key by key](https://github.com/yarnpkg/berry/blob/master/packages/yarnpkg-core/sources/configUtils.ts): the nearest file wins, and `onConflict` can discard what is above. `onConflict`, with or without `value`, is read like the plain setting.
- **Yarn 1** reads the `.npmrc` of every parent as well as `.yarnrc` ([`getPossibleConfigLocations`](https://github.com/yarnpkg/yarn/blob/master/src/registries/npm-registry.js)). Those of the user and of the machine come before the ones of parent directories.

All of these files count, up to the root of the scan, and for a `package.json` without a lockfile too. Decision 3 holds: a file that loses, or that `onConflict` discards, is still reported and still keeps its names from the public registry. The cost is a lookup that is not made for a public name; the other way a private name would leave the machine.

Nothing above the scanned directory is read. A scan of a subdirectory therefore does not know the settings above it. Scan from the directory with the settings, or list the names under `internal_packages`.
