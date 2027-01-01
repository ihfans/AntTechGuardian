<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0066: Installed copies of malicious packages, and the hash in the lockfile

- **Status:** Accepted
- **Date:** 2026-12-26

This extends [ADR-0028](0028-compromise-guidance.md). [ADR-0071](0071-package-hashes-across-names.md) extends it: a hash recorded for a package with another name is a finding.

## Context

The guidance for a malicious package said since when its version is in the lockfile, but not whether it is installed in the project directory. A lockfile that was cleaned does not remove the copy in `node_modules`. The guidance also ignored that some advisories record the hash of the malicious package file, and that a lockfile records the hash of the file it installs.

In the OSV exports of 2026-12-26, 6,388 of 226,079 malicious npm records and 783 of 12,282 malicious PyPI records have such hashes. They are in `affected[].database_specific.indicators.package_integrity[]`, with a `filename` and `hashes`: `sha1` and `sha512_sri` for npm (four records also `sha256`), and `sha256`, `md5` and `blake2b_256` for PyPI (two records only `sha256`).

## Decision

1. **Information only,** as the rest of the guidance and like a match with a recorded file hash. Neither result adds a finding or changes the exit code. The search runs when a scan reports a malicious npm or PyPI package, and for `explain MAL-...`, also when the package is no longer in any lockfile. A scan without such a finding does not look at installed packages: lockfiles stay the source of truth.
2. **Where.** `node_modules` directories at any depth, with scopes, nested copies and the stores that pnpm, Bun and npm keep inside them (`.pnpm`, `.bun`, `.store`); and every directory with `*.dist-info`, `*.egg-info` or `*.egg` entries, which covers virtual environments of any name, `dist-packages`, `__pypackages__` and `pip install --target`. The insides of installed packages are not searched. Paths left out with `scope.exclude` are searched too.
3. **What is read.** For npm the `name` and `version` in `package.json`, of every package, because an alias installs a package under another name. For Python the name of the metadata directory, and the `Name` and `Version` in `METADATA` or `PKG-INFO` only for a package that is searched for. If the two versions disagree, a malicious one counts. Nothing is run, and no other file is opened.
4. **Three outcomes for a copy.** `malicious`: an advisory lists the version. `other_version`: it does not. `unknown`: the version is missing or cannot be compared, or the `package.json` names another package than the directory. An unknown copy is shown together with the malicious ones.
5. **Symbolic links are not followed out of the scan target.** A link into a searched directory needs nothing: the copy is found there. A link to another directory in the scan target, such as a workspace member, is read. Any other link is listed as not looked at; that is the normal case for the global virtual store of pnpm.
6. **Limits are visible.** 1,000,000 entries, 10 seconds, 64 nested directories, 4 MiB for a file. A limit, an unreadable file or directory and an unfollowed link make the search `incomplete`. If there is no directory to search, the answer is "not known", not "none".
7. **Its own walk.** It runs before the search for traces, which opens every file of the tree and can use up its time.
8. **Comparing hashes.** The hashes in each lockfile are compared with all package files of the advisory: `same`, `different`, `not_in_advisory`, `not_in_lockfile` or `not_comparable`. `different` is only said when the file name in the advisory is that of the installed version. It does not show that the file is harmless: a version can have several files, and the advisory may describe one of them. Checksums of Yarn 2 and later are those of a converted archive and are not comparable.

## Consequences

- The cost grows with the number of packages, not with their files. On a tree with 3,002 packages and 78,003 files the search took about 0.2 seconds, and with 20,000 packages about 2.5 seconds (macOS, warm cache). The existing search for recorded file hashes, which reads every file, took about 17 seconds on the first tree.
- The report format gets `installed_search`, `guides[].installed` and `guides[].archives`.
- Not searched: global installs, caches of package managers, zip archives (`.yarn/cache`, zipped eggs beyond their name), container images, and copies that a package bundles outside of `node_modules`.
- A `package.json` can lie about its version, because it is a part of the malicious package. The hash comparison does not have that weakness.
- A malicious package that is installed but in no lockfile is not reported by `scan`, only by `explain` with its identifier.

## Alternatives considered

- **Match every installed package with the database on every scan.** It would find copies that no lockfile mentions. This needs a decision on whether such a copy is a finding and fails a scan, and the directory usually does not exist in CI, so results would differ between machines. Not decided here.
- **Trust the directory names in `node_modules`.** Saves reading a file for each package, but misses aliases.
- **Report a matching hash as a finding.** The package already fails the scan.
