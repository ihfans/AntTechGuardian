<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0073: Upgrade command for a package.json without a lockfile

- Status: Accepted
- Date: 2027-01-02
- Extends: [ADR-0042](0042-upgrade-suggestions.md)

## Context

An exact version in a `package.json` without a lockfile is matched with advisories ([ADR-0009](0009-npm-dependency-graph.md)), so it gets findings and a suggested version. The suggestion had no command, because the package manager is not known.

The upgrade commands of the package managers do more than such a project needs. `npm install`, `pnpm add`, `yarn up` and `bun add` install all dependencies and write a lockfile that the project chose not to have or has not made yet. Without an option for it, `npm install X@V` also replaces an exact version by a range.

## Decision

1. **The command changes one version in one file:** `npm pkg set "dependencies.X=V"`, with the field that declares the package. It installs nothing and runs no script. The note `manifest_only` says to install afterwards.
2. **It is the same for every package manager,** because the file is. npm comes with Node.js and can edit the `package.json` of a project that installs with another one. `pnpm pkg set` is not used: pnpm 12 reads the path of the key in another way than npm, and refuses scoped names and names with a dot in the form that npm accepts.
3. **The package manager is reported when the project names it:** in `packageManager` or `devEngines.packageManager` of the nearest `package.json`, upwards to the root of the scan. Settings files are no proof ([ADR-0074](0074-settings-files-of-bun-yarn-and-pnpm.md)).
4. **There is no command when it would fail or not be the upgrade:**
   - `devEngines` names another package manager or runtime than npm and Node.js. npm then refuses to run (`edit_manifest`).
   - An override, in the project or above it, asks for another version than the suggested one or cannot be read (`overridden`).
   - The package is declared in several fields, under an alias, or only as a peer dependency, or a peer range excludes the new version (`special_declaration`).

## Consequences

- npm may format the file anew and sorts the dependencies. It keeps the indentation and the line endings.
- A project that only has Bun cannot run the command; the version to write is still shown.
- `onFail` of `devEngines` is not read, so a project that only warns gets no command either.
- `overridden` and `manifest_only` are new values in the JSON reports.

## Alternatives considered

- **The command of the package manager that is named, npm's otherwise.** Rejected, see the context.
- **Guess the package manager from its settings files.** Rejected: several of them can be in one repository, and the command does not depend on it.
