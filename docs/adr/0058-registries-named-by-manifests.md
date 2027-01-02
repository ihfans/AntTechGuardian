<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0058: Registries that a manifest names

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

The [dependency confusion rules](0027-dependency-confusion.md) listed every
internal package of a manifest without a lockfile as `not_checked`. For two
formats this gives away an answer that the file has:

- Cargo looks for a dependency on crates.io unless it [names another registry](https://doc.rust-lang.org/cargo/reference/registries.html) with `registry`, whose index URL is in `.cargo/config.toml`. `registry.default` is only [for registry commands](https://doc.rust-lang.org/cargo/reference/config.html#registrydefault) such as `cargo publish`.
- A Pipfile declares its indexes under [`[[source]]`](https://pipenv.pypa.io/en/latest/indexes.html), and a package can select one with `index`. Since release 2022.3.23 Pipenv asks a single index per package: the selected one, otherwise the first. Older releases asked all of them.

## Decision

1. **Where it applies.** Only what no lockfile describes: a `Cargo.toml` as in [ADR-0014](0014-cargo-dependency-graph.md), and the entries of a Pipfile that its lockfile does not record. The outcomes, rules and levels are those of ADR-0027.
2. **Cargo.** A registry dependency without `registry`, or with `registry = "crates-io"`, comes from crates.io. Another name is looked up in `.cargo/config` or `.cargo/config.toml` of the directory of the manifest and those above it, inside the scanned directory. `registry-index`, which Cargo writes into published manifests, is used as it is.
3. **When Cargo's files do not say enough,** the entry stays `not_checked`: the registry is not defined in the scan, two configuration files disagree (which one wins depends on the directory Cargo is run in), a configuration file cannot be read or has `include`, a source other than crates.io is replaced, or `[patch]` or `[replace]` has another source for the crate.
4. **A replacement of crates.io** in the configuration does not change the answer. Cargo requires that it [has the same crates](https://doc.rust-lang.org/cargo/reference/source-replacement.html), and `Cargo.lock` names crates.io as well.
5. **Pipfile.** A package with `index` is judged by that source. One without is judged by all of them, like the entries of `Pipfile.lock` in ADR-0027: a private and a public source together are `AG-DEPCONF-002`. The same holds for every package when `install_search_all_sources` is set, also for the entries of the `Pipfile.lock` next to it (added 2026-12-26): the lockfile keeps the `index` of an entry but not this setting.
6. **When a Pipfile does not say enough,** the entry stays `not_checked`: there is no `[[source]]`, so the configuration of pip can decide; `index` names a source that is missing or defined twice; or a source has no URL.
7. **Credentials** are removed when the manifest is read, so later steps never see them: user information, query and fragment are dropped, and a run of 16 or more letters and digits in the path that is not a plain word is replaced by `redacted`, because some registries take a token there. A URL that depends on a variable outside of the user information is not kept at all.
8. **Equal declarations** in one file are reported once, with the registries of all of them. If one of them is not known, the package does not pass, but a public registry is still reported.

## Python tools (added 2026-12-26)

uv, Poetry, Pixi, Hatch and Rye declare package indexes in tables of their own.

1. **Reported, never trusted.** Every index in these tables is treated like a registry in `.npmrc` ([ADR-0054](0054-package-manager-registries-and-missing-hashes.md)): `AG-LOCK-005` when it is not configured in antguard, `AG-LOCK-003` without encryption or when the file switches off the check of the certificate. Only the scheme and the host are shown. This includes pages for `find-links` and the indexes for `uv pip`, but not those for publishing. Directories are left out.
2. **Dependencies that no lockfile records** are judged by the indexes that their tool asks, as for a Pipfile. An index that a dependency selects is the only one asked for it. One that is `explicit` counts for no other dependency. PyPI counts too, unless an index replaces it: `default` in uv, `index-url` in uv and Pixi, `default` in Poetry and Rye, `PIP_INDEX_URL` and `UV_DEFAULT_INDEX` in Hatch. Poetry 2 also replaces it by a `primary` source, and Poetry 1 does not. That counts only when `requires-poetry` or `poetry.lock` shows that Poetry 2 is used.
3. **The order of the indexes does not matter.** uv takes a package from the first index that has it. A private index in front of PyPI protects a name only as long as it has the package, so this is `AG-DEPCONF-002`. Selecting the index for the package (`[tool.uv.sources]`) is the way to pass.
4. **`[project]` and the dependency groups** are installed by any tool. They get the indexes of the one tool that declares some; with two such tools they stay `not_checked`, as without any. A `uv.toml` replaces the indexes of `[tool.uv]`.
5. **Pixi** builds environments from features. Which ones go together is not followed: the indexes of all features count for all dependencies.
6. **Hatch** has no setting for indexes. What counts are the variables that it sets for the installer of an environment, with those of the environment it is based on.
7. **A lockfile is not judged by these tables.** `poetry.lock` names no index for a package of PyPI. Taking the indexes of the `pyproject.toml` for it would let a changed entry pass as private.

### PDM (added 2027-01-02)

1. The [sources of PDM](https://pdm-project.org/latest/usage/config/#configure-the-package-indexes) in `[[tool.pdm.source]]` are reported and judged like those above. `verify_ssl = false` is `AG-LOCK-003`.
2. **PyPI** is asked as well, unless a source has exactly the name `pypi`. One with that name and no URL only adds settings to it. Any other source without a URL gets it from the machine, so it is not known.
3. **`include_packages` and `exclude_packages`** decide per package, as in PDM: a package that an include pattern matches comes only from the sources with such a pattern. Otherwise all sources are asked that do not exclude it. With a pattern that cannot be read, the entry stays `not_checked`.
4. **Pages with links** (`type = "find_links"`) count as well, because PDM treats all sources as equal. `respect-source-order` does not matter, for the same reason as the order in uv.
5. **The build requirements** get the indexes of uv or PDM, whichever declares some, and stay `not_checked` when both do.

## Consequences

- A project that declares a private index, or the one of PyTorch, for these tools gets a medium finding until it is listed under `registries`, and a high one when `registries` lists others only.

- A project that declares internal names and takes one of them from crates.io or PyPI in a manifest without a lockfile now fails by default. Before, the entry was listed. Without `internal_packages` nothing changes.
- An entry without an exact version cannot get an [exception](0032-dependency-confusion-exceptions.md): it has to be pinned first.
- Settings of the machine are not seen: `CARGO_REGISTRIES_<NAME>_INDEX`, the configuration in `CARGO_HOME`, `pip.conf` and `PIPENV_PYPI_MIRROR`.
- A `[patch]` of a workspace root outside of the scan is not seen either.
- A path with a long identifier, such as a registry named by a hash, is not recognised under `registries` and stays `not_checked`. A short token in a path cannot be told from a name.
- The lockfile integrity rules still do not judge the dependencies in manifests.
- Not read: the sources in the `pdm.toml` of PDM, `overrides` of variables in Hatch, the settings of a uv workspace in the project of a member, and `username` and `password` next to an index.

## Alternatives considered

- **Judge a Pipfile entry without `index` by the first source only.** This is what current releases do, but the file does not say which release is used, and `Pipfile.lock` is judged by all sources.
- **Take the nearest `.cargo/config.toml`.** Rejected: Cargo starts at the directory it is run in and not at the manifest, so a file of a workspace member can have no effect.
- **Report crates.io also for a patched crate.** Rejected: the patch usually wins, and `Cargo.lock` then names no registry.
