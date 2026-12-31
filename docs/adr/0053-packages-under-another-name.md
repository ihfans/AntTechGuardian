# ADR-0053: Packages installed under another name

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

npm, pnpm, Yarn and Bun can install a package under the name of another one: `"foo": "npm:bar@^1.0.0"`. The lockfile then has an entry `foo` for the package `bar`, with the URL and the hash of `bar`. Every check of [ADR-0023](0023-lockfile-integrity.md) compared the entry with the package it says it is, so changing the lockfile alone was enough to swap a package: the entry `foo` names `evil`, and URL, version and hash all belong to `evil`. The declaration in `package.json` still says `"foo": "^1.0.0"`. Yarn 1 lockfiles did not have this gap, because their keys are the declarations themselves.

Aliases are also normal. Published packages declare them (`string-width-cjs` in `@isaacs/cliui` is in most lockfiles of the npm ecosystem), and projects do so with `overrides`, `resolutions` and catalogs. The lockfile repeats most declarations, but whoever changes the lockfile can change the copies.

What the lockfiles record about a dependency of a published package differs: npm, Yarn 2 and Bun repeat its specifier, pnpm only records the result.

## Decision

1. **The manifests decide.** The adapters compare the name of each installed package with what the `package.json` files of the project and of its workspace members ask for, including `npm:`, `jsr:` and `patch:` specifiers, `overrides` (npm, Bun, pnpm), `resolutions`, and the catalogs of pnpm, Yarn and Bun. The specifiers that the lockfile repeats for the project are not used.
2. **Three answers.** *Confirmed*: a declaration or a rule of the project asks for this package; nothing is reported. *Refuted*: the project asks for another package, or in npm, Yarn 2 and Bun the lockfile contradicts itself, because the dependent asks for another package than the one that is installed for it; this is `AG-LOCK-006`, critical. *Unknown*: everything else, counted as `alias_not_confirmed` under `lockfile_integrity.not_checked`, which also names the aliases of each file: up to 100 in JSON with the total in `aliases_total`, and 5 in the text report (all of those 100 with `--verbose`).
3. **Unknown is the answer when in doubt.** That covers an alias that only a published package declares, a missing or unreadable manifest, a declaration that is a URL or a repository, a catalog that cannot be read, and a package that ships inside another one. A `.pnpmfile.cjs` or `configDependencies` can rewrite any dependency, so with them pnpm aliases are never refuted.
4. **Rules only ever confirm.** An override for another package does not refute an alias, because its selector may not apply.
5. **One confirmation is enough for npm and Bun.** npm lets the alias of the project also satisfy a dependent that asks for a package of that name, if the version fits. This was verified with npm 11.20.
6. **Reverse case.** A declared alias that the lockfile does not follow is reported too: the project asks for `npm:good@1` as `foo`, and the lockfile installs the real `foo`.
7. **Identity.** Rule, file, package and the name it is installed under identify the finding. Evidence has the facts `installed_as` and `declared_in`.

## Consequences

- Positive: a swapped direct dependency, or one of a workspace member, is found offline in all lockfile formats of the ecosystem, also when the copies in the lockfile are changed as well.
- On the lockfiles of 25 public repositories the change gives no finding. Fourteen files have between one and five aliases that are not confirmed, all declared by published packages.
- Negative: an attacker who adds an alias to the dependency of a published package, together with its recorded specifier, gets the disclosure and not a finding. Telling the two apart needs the manifest of the published package, which a scan without network does not have.
- The `package.json` of a workspace member is now read together with the lockfile, so an exclusion that hides it lists the lockfile in `used_by`.
- Not covered: rules outside of the scanned directory, for example of a workspace root above it, and Yarn plugins that change dependencies.

## Alternatives considered

- **Report every alias that is not declared by the project.** Rejected: nearly every project would have critical findings for `string-width-cjs`.
- **Trust the specifiers in the lockfile.** Rejected: they are part of the file that is being checked.
- **A list of known aliases of published packages.** Rejected: it goes stale, and an entry would hide a real change of that name.
