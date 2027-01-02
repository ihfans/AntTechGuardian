# Architecture Decision Records

This directory records significant design decisions for AntTechGuardian, with the context and alternatives that led to them.

Each ADR uses the same sections: Title, Status, Date, Context, Decision, Consequences, Alternatives considered (and Sources where research was involved). Status is one of `Proposed`, `Accepted`, `Superseded by ADR-NNNN` or `Rejected`. Accepted ADRs are not rewritten; a later decision gets a new ADR that supersedes the old one.

| No. | Title | Status |
| --- | --- | --- |
| [0001](0001-package-extraction-osv-scalibr.md) | Package extraction with osv-scalibr vs own ecosystem adapters | Accepted |
| [0002](0002-tuf-and-db-distribution.md) | TUF library and vulnerability database distribution format | Accepted |
| [0003](0003-per-ecosystem-version-comparison.md) | Per-ecosystem version comparison strategy | Accepted |
| [0004](0004-plugin-system-direction.md) | Plugin system direction | Proposed |
| [0005](0005-finding-identity.md) | Finding identity | Accepted |
| [0006](0006-local-database-storage.md) | Local vulnerability database storage | Accepted |
| [0007](0007-osv-direct-ingest.md) | Direct ingest of the OSV exports | Accepted |
| [0008](0008-go-module-build-list.md) | Go module build list from go.mod, go.sum and executables | Accepted |
| [0009](0009-npm-dependency-graph.md) | npm dependency graph and package origin | Accepted |
| [0010](0010-database-freshness-and-airgapped-mode.md) | Database freshness, air-gapped mode and the update lock | Accepted |
| [0011](0011-unresolved-requirements.md) | Unresolved requirements | Accepted |
| [0012](0012-acknowledged-coverage-gaps.md) | Acknowledged coverage gaps | Accepted |
| [0013](0013-vulnerability-matching.md) | Vulnerability matching | Accepted |
| [0014](0014-cargo-dependency-graph.md) | Cargo dependency graph | Accepted |
| [0015](0015-pnpm-lockfile.md) | pnpm lockfile | Accepted |
| [0016](0016-cisa-kev-provider.md) | CISA KEV catalog provider | Accepted |
| [0017](0017-severity-and-phase-one-risk.md) | Severity scores and the first risk model | Accepted |
| [0018](0018-yarn-lockfile.md) | Yarn lockfile | Accepted |
| [0019](0019-bun-lockfile.md) | Bun lockfile | Accepted |
| [0020](0020-container-image-references.md) | Container image references | Accepted |
| [0021](0021-release-index.md) | Release index for the release cooldown | Accepted |
| [0022](0022-release-cooldown.md) | Release cooldown and its emergency exemption | Accepted |
| [0023](0023-lockfile-integrity.md) | Lockfile integrity rules | Accepted |
| [0024](0024-explain-and-why.md) | The explain and why commands | Accepted |
| [0025](0025-crates-io-release-index.md) | Release index for crates.io | Accepted |
| [0026](0026-built-in-policy.md) | Built-in policy | Accepted |
| [0027](0027-dependency-confusion.md) | Dependency confusion rules | Accepted |
| [0028](0028-compromise-guidance.md) | Guidance for malicious packages | Accepted |
| [0029](0029-json-report.md) | JSON report and its schema | Accepted |
| [0030](0030-github-actions-references.md) | GitHub Actions references | Accepted |
| [0031](0031-github-advisory-database.md) | GitHub Advisory Database | Accepted |
| [0032](0032-dependency-confusion-exceptions.md) | Exceptions for dependency confusion | Accepted |
| [0033](0033-exit-codes.md) | Exit codes of the command line | Accepted |
| [0034](0034-dependency-scope.md) | Scope of a package in the dependency graph | Accepted |
| [0035](0035-ci-hardening-rules.md) | Hardening rules for GitHub Actions | Accepted |
| [0036](0036-scope-exclusions.md) | Paths excluded from a scan | Accepted |
| [0038](0038-github-actions-advisories.md) | Matching GitHub Actions with advisories | Accepted |
| [0039](0039-upper-bound-outside-the-range.md) | Upper bounds that GitHub states outside of the range | Accepted |
| [0040](0040-packages-from-other-sources.md) | Packages that do not come from the public registry | Accepted |
| [0041](0041-regression-corpus.md) | Regression corpus with labels from advisory sources | Accepted |
| [0042](0042-upgrade-suggestions.md) | Upgrade suggestions | Accepted |
| [0044](0044-publisher-severity-rating.md) | Severity ratings that a publisher states in words | Accepted |
| [0045](0045-declared-public-mirrors.md) | Declared mirrors of the public registry | Accepted |
| [0046](0046-python-build-and-setup-files.md) | Python build requirements, tool environments and setup files | Accepted |
| [0047](0047-static-matrix-images.md) | Container images from a static matrix | Accepted |
| [0048](0048-checkout-after-a-comment.md) | Pull request code checked out after a comment | Accepted |
| [0049](0049-worktrees-and-submodules.md) | History of linked worktrees and submodules | Accepted |
| [0050](0050-schemas-for-every-report.md) | Schemas for the output of the other commands | Accepted |
| [0051](0051-names-of-requirements-files.md) | Names of pip requirements files | Accepted |
| [0052](0052-more-python-dependency-files.md) | Requirements files of any name, inputs, and tool files of Python | Accepted |
| [0053](0053-packages-under-another-name.md) | Packages installed under another name | Accepted |
| [0054](0054-package-manager-registries-and-missing-hashes.md) | Registries of package manager settings, and files without hashes | Accepted |
| [0056](0056-checks-before-a-build.md) | Checks before a privileged build of a pull request | Accepted |
| [0057](0057-upgrade-suggestions-per-file.md) | Upgrade suggestions per file, and whether the version exists | Accepted |
| [0058](0058-registries-named-by-manifests.md) | Registries that a manifest names | Accepted |
| [0059](0059-git-ranges-next-to-release-ranges.md) | Git ranges next to release ranges | Accepted |
| [0060](0060-ignored-settings.md) | Settings that have no effect | Accepted |
| [0061](0061-requirements-files-named-by-commands.md) | Requirements files that commands name | Accepted |
| [0066](0066-installed-copies-and-package-hashes.md) | Installed copies of malicious packages, and the hash in the lockfile | Accepted |
| [0067](0067-offline-database-bundle.md) | Offline database bundle | Accepted |
| [0068](0068-npm-release-dates.md) | Release dates of npm packages from the registry | Accepted |
| [0069](0069-provenance-claims.md) | Provenance of the registries is shown, not trusted | Accepted |
| [0070](0070-bounds-that-are-not-versions.md) | Bounds that are not versions, and ranges with several ends | Accepted |
| [0071](0071-package-hashes-across-names.md) | Package hashes are compared with malicious package files of any name | Accepted |
| [0072](0072-local-builds-of-python-releases.md) | Local builds of Python releases | Accepted |
| [0073](0073-upgrade-command-without-a-lockfile.md) | Upgrade command for a package.json without a lockfile | Accepted |
| [0074](0074-settings-files-of-bun-yarn-and-pnpm.md) | Settings files of Bun, Yarn 1 and pnpm | Accepted |

## Adding an ADR

1. Copy the structure of an existing ADR and take the next free number.
2. Open a pull request; the ADR is discussed there and merged with status `Proposed` or `Accepted`.
3. Add it to the table above.
