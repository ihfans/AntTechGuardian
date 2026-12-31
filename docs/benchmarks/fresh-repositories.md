<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Accuracy benchmark, repositories that were never used before

What `antguard scan` finds, misses and leaves open on 24 public repositories that a script chose and that were never used to improve `antguard`. The [first benchmark](phase1.md) cannot answer this, because its defects were fixed with its repositories at hand. The measurement was made by the project itself, not by an independent party.

There was one run, on 2026-12-31 (UTC), with the code of commit `b0ea1a5`. The numbers below are those of that run, and nothing was fixed in between.

## Summary

- **No known vulnerability was missed without notice**, and 42 were missed with one: 2930 of 2972 were found (98.6%). 38 of the 42 are in one lockfile that `antguard` could not parse.
- **One reported vulnerability of 2931 is wrong.** It is a kind of error in an advisory that the first benchmark already had.
- **10 of 24 scans end with exit code 3.** In 4 of them the only reason is a file that is no dependency of the project: `.pre-commit-config.yaml` or `.vscode/extensions.json`.
- **Exit code 0 can mean that nothing was compared.** Of the 7 scans that ended with 0, two were Python projects that declare all or nearly all dependencies without a fixed version. `antguard` lists them as not checked and says that no package was compared, but the exit code does not show it.
- **These percentages depend on how unpinned dependencies are counted.** osv-scanner takes `aiohttp>=3.12.0` as version 3.12.0 and reports 478 vulnerabilities for such lines. We do not count them as missed, because the file does not say which version is installed. Counted as missed, 84.9% would have been found.

## Method

The units, the classes and the references are those of the [first benchmark](phase1.md#method), and so are its limits. Only the choice of the repositories differs.

### Choice of the repositories

The repositories of the first benchmark were chosen by hand, and the defects it found were fixed with them at hand. Its later results therefore say little about other projects. Here a script chooses, [`select_repos.py`](../../scripts/benchmark/select_repos.py), by a rule that sees no results:

- For each of 12 kinds of project (npm, pnpm, Yarn, Bun, pip, Poetry, uv, PDM, Pipenv, Go, Cargo, GitHub Actions) two repositories that have the file of that kind in the root directory: one with 5000 stars or more, one with at most 500. If a group has no candidate, the other group gives both; this happened for PDM. The candidates are the first 1000 results per language of the GitHub search, by stars, so the second group has close to 500 stars, except for GitHub Actions.
- Their order is that of a hash with a fixed seed, and the first one that fits is taken.
- Left out are the repositories of the first benchmark, everything that the project had mentioned before in its files, commit messages or notes, a second repository of the same owner, and repositories above 1 GB.
- One of the two is taken at its newest commit, the other one at its last commit before 2025-07-01, because current projects have few known vulnerabilities.

[`selection.json`](../../scripts/benchmark/fresh/selection.json) records what was passed over and why. One name in it was left out. The list was committed before the first repository was cloned or scanned, and nothing was exchanged afterwards. All 24 could be fetched.

### What this does not measure

- **It is not a sample of all projects.** Two repositories per kind of project are few, the kinds have equal weight although they are not equally common, and repositories with few stars are missing. The rates have no error bars and should not be read as if they had small ones.
- **It is used up by this run.** Once a defect found here is fixed, a second run with the same list shows that the fix works, and nothing about other projects.
- Everything listed under [what the first benchmark does not measure](phase1.md#what-this-does-not-measure).

- **The differences were examined by the project**, with the files and the advisories at hand. Findings on which all three methods agree were not checked again.

## Analysis

### Missed, and the scan said so

- **A lockfile of pnpm with a Node.js runtime** (38 units, read-frog). pnpm can record the runtime it installs, as `node@runtime:26.15.1` with one archive per platform. `antguard` does not know this form and rejects the whole file, so 1284 packages were not compared. The scan reports a parse error and ends with exit code 3. This is a defect of `antguard`.
- **Exact versions in a `package.json` without a lockfile** (4 units). `antguard` treats every entry of such a file as unresolved, also `"minimatch": "3.0.5"`. The advisories are listed as not checked.

### Exit code 3

| | [First benchmark](phase1.md), third run | This one |
| --- | --- | --- |
| Repositories with exit code 3 | 20 of 25 | 10 of 24 |
| Only because of pre-commit or IDE files | 5 | 4 |

The two columns differ in the choice of the repositories and in the version of `antguard`, so the difference is no measure of progress. The first list has larger projects with more kinds of files.

The other reasons are real gaps (Ruby, Maven, the lockfile above), undecided advisories (3 repositories, in one of them the only reason), and two `go.mod` files of Kava that hold only a comment, to keep a directory out of the module.

### Undecided advisories

23 units in 3 Python projects. 9 come from records with only a range of git commits (`orjson`, `pillow`, `ujson`), 14 from bounds that are not valid versions, all for `torch`. `api.osv.dev` says "not affected" for all of them.

### Exit code 0 with nothing compared

GPT Researcher (303 unresolved dependencies) and Violit (18) commit no lockfile and give only lower limits. The scan ends with 0, because an unpinned dependency is [not a coverage gap](../cli.md#antguard-scan). The report says "No package was compared by version" and "This is not a security verdict", but a CI job that looks only at the exit code does not see that. The two repositories of the kind GitHub Actions also end with 0 without a comparison: they use actions by branch, major version or commit, and have no other packages.

### False positive

`certifi` 2020.6.20 with `PYSEC-2024-230`, as in the [first benchmark](phase1.md#false-positives): the list of versions in the record is wider than its range.

### Where antguard does better

- `otlptrace` 1.48.0 in imgproxy with `GHSA-fjhj-hvgg-j937`. osv-scanner and `api.osv.dev` report it. The record limits the affected versions to those below 1.3.0 in a separate field, and its text says so too. `antguard` reads that field ([ADR-0039](../adr/0039-upper-bound-outside-the-range.md)).
- An action whose name is split over two lines in a workflow of drawio-skill. The text search does not find it.

## Run it again

```sh
python3 -I scripts/benchmark/benchmark.py --set fresh --workdir /path/outside/the/repository
```

The requirements are those of the [first benchmark](phase1.md#run-it-again). The advisories of a later day give other numbers. [`fresh-repositories.json`](fresh-repositories.json) lists every difference. The names in four of its lines were left out by hand after the run (two packages, two directories); a new run writes them.

## Results

<!-- generated: begin -->

This part is written by `scripts/benchmark/benchmark.py`. Do not edit it.

### Run

| Input | Version |
| --- | --- |
| antguard | commit `3441f9aeddf1` |
| osv-scanner | 2.8.1, offline, with the exports below |
| OSV export Go | published 2026-12-30T21:19:14Z, generation 1798665554593316 |
| OSV export npm | published 2026-12-31T11:34:13Z, generation 1798716853783438 |
| OSV export PyPI | published 2026-12-31T18:34:34Z, generation 1798742074760901 |
| OSV export crates.io | published 2026-12-31T16:04:08Z, generation 1798733048229361 |
| OSV export GitHub Actions | published 2026-12-18T18:18:33Z, generation 1797617913671339 |
| CISA KEV catalog | 2026.12.31, 1883 entries |
| GitHub Advisory Database (second database) | state of 2026-12-31T18:38:28Z |
| Database built | 2026-12-31T19:34:46Z |
| api.osv.dev asked | 2026-12-31T19:49:19Z |

antguard and osv-scanner used the same exports.

### Public repositories: result of the scan

Exit code 3 means that the scan did not deliver a complete answer, also when it lists findings. The last column is the exit code if undecided advisories were left out.

| Repository | Packages | Compared | Vulnerabilities | Malicious | Undecided | Not checked | Unsupported files | Parse errors | Exit | Exit without undecided |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [homebridge/homebridge](https://github.com/homebridge/homebridge/tree/ae06de07b6914c2153cd4eb47f88b54c77b0f029) commit of 2025-06-07 | 576 | 574 | 71 | 0 | 0 | 0 | 0 | 0 | **1** | 1 |
| [OpenGeoscience/geojs](https://github.com/OpenGeoscience/geojs/tree/5d79d1e5ce5ddb7547438dc5c9c8aa27ccfe2e74) default branch | 969 | 952 | 6 | 0 | 0 | 2 | 1 | 0 | **3** | 3 |
| [mengxi-ream/read-frog](https://github.com/mengxi-ream/read-frog/tree/2dd49cecac332fb8170fd8df1b5a13c87854b62f) default branch | 60 | 52 | 4 | 0 | 0 | 2 | 0 | 1 | **3** | 3 |
| [Chilfish/Weibo-archiver](https://github.com/Chilfish/Weibo-archiver/tree/65c3925b344884cec51cf3871f1a7c8bd58f10c7) commit of 2025-06-28 | 1381 | 1374 | 359 | 0 | 0 | 1 | 1 | 0 | **3** | 3 |
| [jamiebuilds/unstated](https://github.com/jamiebuilds/unstated/tree/0c8b3102d2ed404672a641d768f888804a2e7d2e) commit of 2019-05-06 | 864 | 864 | 305 | 1 | 0 | 0 | 0 | 0 | **1** | 1 |
| [akinncar/react-native-mask-text](https://github.com/akinncar/react-native-mask-text/tree/85bb07b18b25bf2b250b2b6e7edac4f5491d5a38) default branch | 1866 | 1861 | 520 | 0 | 0 | 0 | 0 | 0 | **1** | 1 |
| [firecrawl/open-lovable](https://github.com/firecrawl/open-lovable/tree/806b8072f28afea11fa2b028cac1449eff74c511) default branch | 692 | 687 | 511 | 0 | 0 | 1 | 0 | 0 | **1** | 1 |
| [kovrichard/catalyst](https://github.com/kovrichard/catalyst/tree/54bae54d3320d88232303063d5046fd4d1f42dfe) commit of 2025-06-08 | 625 | 621 | 183 | 0 | 0 | 0 | 0 | 0 | **1** | 1 |
| [assafelovic/gpt-researcher](https://github.com/assafelovic/gpt-researcher/tree/c368d61307e15541fd388451684b90bed4aed42d) commit of 2025-06-26 | 88 | 0 | 0 | 0 | 0 | 143 | 0 | 0 | **0** | 0 |
| [violit-dev/violit](https://github.com/violit-dev/violit/tree/8fae080f49f374b062172ed6ac71042539ad1f7a) default branch | 0 | 0 | 0 | 0 | 0 | 10 | 0 | 0 | **0** | 0 |
| [mem0ai/mem0](https://github.com/mem0ai/mem0/tree/01e71093f862b7a76d83384433f7be3a955da06e) default branch | 2500 | 2359 | 483 | 0 | 19 | 43 | 3 | 0 | **3** | 3 |
| [owasp-dep-scan/blint](https://github.com/owasp-dep-scan/blint/tree/a2ca09e6f1355e3e31147fbd40027edbf130bc40) commit of 2025-06-14 | 84 | 70 | 28 | 0 | 1 | 1 | 0 | 0 | **3** | 1 |
| [pallets/click](https://github.com/pallets/click/tree/5c1239b0116b66492cdd0848144ab3c78a04495a) commit of 2025-06-30 | 79 | 70 | 83 | 0 | 0 | 3 | 1 | 0 | **3** | 3 |
| [dnknth/ldap-ui](https://github.com/dnknth/ldap-ui/tree/0cde6c8ca1ade66afda2aada495990fc1824b2d6) default branch | 374 | 370 | 8 | 0 | 0 | 0 | 1 | 0 | **3** | 3 |
| [Second-Hand-Friends/kleinanzeigen-bot](https://github.com/Second-Hand-Friends/kleinanzeigen-bot/tree/2c83f491fd01b541daf6a23d0efe01bc97c0f39b) default branch | 106 | 89 | 0 | 0 | 0 | 2 | 0 | 0 | **0** | 0 |
| [stevedsun/notion-graph-view](https://github.com/stevedsun/notion-graph-view/tree/be5eb9b2a100a36fed6c1887eec720833d7257dc) commit of 2024-09-27 | 35 | 35 | 14 | 0 | 0 | 0 | 0 | 0 | **1** | 1 |
| [rsms/inter](https://github.com/rsms/inter/tree/353b61b9f4430d5f420d56605a6e7993e0941470) commit of 2024-11-19 | 113 | 104 | 159 | 0 | 3 | 0 | 2 | 0 | **3** | 3 |
| [wxy2077/fastapi-mysql-generator](https://github.com/wxy2077/fastapi-mysql-generator/tree/89925ab2f980043be08d8de4cdf3c7b6b1bf9789) default branch | 68 | 68 | 77 | 0 | 0 | 7 | 0 | 0 | **1** | 1 |
| [imgproxy/imgproxy](https://github.com/imgproxy/imgproxy/tree/86cd06341405d7d0b36ecdd4c79797ed0a396465) default branch | 457 | 443 | 0 | 0 | 0 | 0 | 0 | 0 | **0** | 0 |
| [Kava-Labs/kava](https://github.com/Kava-Labs/kava/tree/917cc322eae208c29faeaac83d524a5b07b39d78) commit of 2025-06-10 | 1176 | 1158 | 458 | 0 | 0 | 0 | 0 | 2 | **3** | 3 |
| [lancedb/lancedb](https://github.com/lancedb/lancedb/tree/1dadb2aefa8c7e20098f8bdd4fad45383a8ebab7) commit of 2025-06-30 | 1797 | 1764 | 486 | 0 | 0 | 27 | 3 | 0 | **3** | 3 |
| [nginx/nginx-acme](https://github.com/nginx/nginx-acme/tree/b203f8e4b693c1c880457487adf669d666b3ef30) default branch | 84 | 76 | 0 | 0 | 0 | 0 | 0 | 0 | **0** | 0 |
| [Agents365-ai/drawio-skill](https://github.com/Agents365-ai/drawio-skill/tree/a0f91f2bf809014d8fa6981454a268f857fdaf3c) default branch | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **0** | 0 |
| [egor-tensin/setup-wireguard](https://github.com/egor-tensin/setup-wireguard/tree/3c76633378032377324ed3e9e84873fe40267a25) commit of 2023-01-07 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **0** | 0 |

- Exit codes: 7 x 0, 7 x 1, 10 x 3 (24 repositories).
- Repositories per reason: `POLICY_FAIL` 17, `COVERAGE_UNSUPPORTED` 7, `MATCH_INCOMPLETE` 3, `PARSE_ERROR` 2.
- Reason for exit 3 is only `MATCH_INCOMPLETE`: owasp-dep-scan/blint.
- With the GitHub Advisory Database as a second source: 0 findings added, 0 removed, 0 exit codes changed.
- Advisories decided by their ranges of releases, with a git range that was not evaluated: 222, in 8 repositories.

Why scans end with exit code 3. A repository can have several causes; the last column counts those where the scan would be complete without this one:

| Cause | Repositories | Only cause |
| --- | --- | --- |
| unsupported: pre-commit configuration | 4 | 2 |
| `MATCH_INCOMPLETE` | 3 | 1 |
| parse error | 2 | 2 |
| unsupported: IDE extension recommendations | 2 | 2 |
| unsupported: Bundler lockfile | 1 | 0 |
| unsupported: Bundler manifest | 1 | 0 |
| unsupported: MCP server configuration | 1 | 0 |
| unsupported: Maven project file | 1 | 0 |

| Coverage gap | Detail | Files |
| --- | --- | --- |
| unsupported | pre-commit configuration | 4 |
| unsupported | IDE extension recommendations | 2 |
| unsupported | MCP server configuration | 2 |
| parse_error | no module directive | 2 |
| unsupported | Maven project file | 2 |
| parse_error | line 4969: line 4971: packages["node@runtime:26.15.1"].resolution.variants must be a string | 1 |
| unsupported | Bundler manifest | 1 |
| unsupported | Bundler lockfile | 1 |

| Not checked, by reason | Entries |
| --- | --- |
| PyPI: version not known | 186 |
| npm: version not known | 45 |
| GitHub Actions: tag_or_branch | 7 |
| GitHub Actions: commit | 4 |

| Findings of rules (not compared with a reference) | Findings | Repositories |
| --- | --- | --- |
| AG-CI-001 | 301 | 15 |
| AG-CI-004 | 63 | 15 |
| AG-LOCK-002 | 14 | 2 |
| AG-LOCK-004 | 298 | 2 |
| AG-LOCK-005 | 2 | 1 |

### Public repositories: vulnerabilities compared

One unit is a package version in a repository and a vulnerability, with all its identifiers. The classes are described under [method](#classes).

| Ecosystem | Agreed | False positive | Missed silent | Missed disclosed | Undecided | Reference error | Out of scope | Unclassified |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Go | 88 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| npm | 2140 | 0 | 0 | 42 | 0 | 0 | 0 | 0 |
| PyPI | 595 | 1 | 0 | 0 | 23 | 478 | 0 | 0 |
| crates.io | 107 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Total | 2930 | 1 | 0 | 42 | 23 | 480 | 0 | 0 |

| Ecosystem | Reported and not refuted | Refuted | Found, of all known here | Missed, scan said so | Missed silently | Undecided |
| --- | --- | --- | --- | --- | --- | --- |
| Go | 100.0% (88 of 88) | 0 | 100.0% (88 of 88) | 0 | 0 | 0 |
| npm | 100.0% (2140 of 2140) | 0 | 98.1% (2140 of 2182) | 42 | 0 | 0 |
| PyPI | 99.8% (595 of 596) | 1 | 100.0% (595 of 595) | 0 | 0 | 23 |
| crates.io | 100.0% (107 of 107) | 0 | 100.0% (107 of 107) | 0 | 0 | 0 |
| **All** | 100.0% (2930 of 2931) | 1 | 98.6% (2930 of 2972) | 42 | 0 | 23 |

- 2424 different package versions and vulnerabilities are behind the agreed units.
- 19 reported units rest on records that contradict each other: another record of the same vulnerability names the package, but not this version.
- 36 reported units are notices about unmaintained or unsound packages (`informational` records of RustSec without a CVE).
- 20 agreed units join more than one CVE, because the records name each other as aliases. If a tool missed one of them, this comparison would not show it.
- Published after the snapshot and therefore known only to api.osv.dev: 0.

Every difference, by cause:

| Cause | Class | Units | Repositories | Explanation |
| --- | --- | --- | --- | --- |
| `git-range-only` | undecided | 9 | mem0ai/mem0 (5), rsms/inter (3), owasp-dep-scan/blint (1) | The record states the affected versions only as a range of git commits and a list of releases, and the version is not in the list. antguard does not evaluate commits, so it does not take the list as complete (ADR-0059). osv-scanner and api.osv.dev do. |
| `unparsable-bound` | undecided | 14 | mem0ai/mem0 (14) | A bound in the record is not a valid version of the ecosystem, and the versions it can mean do not agree on the answer, or antguard does not know what it means, for example 136 for a Go module. The other two tools read it leniently (ADR-0070). |
| `version-list-wider-than-range` | false positive | 1 | wxy2077/fastapi-mysql-generator (1) | The advisory of the maintainers (GHSA-248v-346w-9cwc) covers 2021.5.30 up to 2024.7.4, and so does the range of PYSEC-2024-230. The version list of that record also names older releases. antguard and api.osv.dev follow the list, osv-scanner does not report the version. |
| `lower-bound-as-version` | reference error | 478 | assafelovic/gpt-researcher (465), violit-dev/violit (8), mem0ai/mem0 (5) | The file gives only a lower limit, such as aiohttp>=3.12.0, checked for every one of them. osv-scanner takes the limit as the installed version, and api.osv.dev was asked about that version. pip installs the newest release that fits, so the file does not say which version is in use. antguard lists the dependency and its advisories under not_checked; the exit code does not change. |
| `pnpm-runtime-entry` | missed disclosed | 38 | mengxi-ream/read-frog (38) | The lockfile records the Node.js runtime that pnpm installs (node@runtime:26.15.1) with a list of archives, one per platform. antguard does not know this form and rejects the whole file: parse error, exit code 3. |
| `manifest-without-lockfile` | missed disclosed | 4 | assafelovic/gpt-researcher (3), mem0ai/mem0 (1) | An exact version in a package.json without a lockfile. antguard treats all entries of such a file as unresolved and lists the advisories under not_checked; the exit code does not change. |
| `upper-bound-outside-range` | reference error | 1 | imgproxy/imgproxy (1) | The range has no end, but the record limits it to versions below 1.3.0 in last_known_affected_version_range, and its text says v1.0.0-RC1 through v1.2.0. antguard reads this limit (ADR-0039), the other two do not. |
| `own-module-by-replace` | reference error | 1 | Kava-Labs/kava (1) | The module of the repository itself: go.mod replaces it with ../../, and the version is the placeholder that Go writes for that. It is not an installed release. |

### Public repositories: packages and files compared

| Ecosystem | Files with packages in both | Packages in both | Only antguard | Only osv-scanner | Files only antguard | Files only osv-scanner |
| --- | --- | --- | --- | --- | --- | --- |
| Go | 4 | 946 | 0 | 1 | 0 | 0 |
| npm | 29 | 16480 | 1 | 3 | 18 | 1 |
| PyPI | 12 | 788 | 0 | 25 | 0 | 7 |
| crates.io | 2 | 840 | 0 | 0 | 0 | 0 |
| Total | 47 | 19054 | 1 | 29 | 18 | 8 |

| Cause | Class | Units | Repositories | Explanation |
| --- | --- | --- | --- | --- |
| `no-exact-version` | reference error | 22 | mem0ai/mem0 (12), lancedb/lancedb (10) | The file gives no version, or a range such as >=4.23,<5. osv-scanner lists the package without a version; antguard lists it as unresolved. |
| `lower-bound-as-version` | reference error | 1 | mem0ai/mem0 (1) | The file says mem0ai>=0.1.48. osv-scanner takes the lower limit as the version; antguard lists it as unresolved. |
| `git-source` | out of scope | 1 | OpenGeoscience/geojs (1) | A package from git. osv-scanner lists it by commit instead of by name and version. |
| `own-package` | first party | 6 | lancedb/lancedb (3), pallets/click (1), dnknth/ldap-ui (1), Kava-Labs/kava (1) | Packages of the scanned repository itself, taken from a local directory. antguard treats them as first-party code and leaves them out. |

| Files with packages only for osv-scanner | Packages | antguard |
| --- | --- | --- |
| `mengxi-ream/read-frog` pnpm-lock.yaml | 1284 | not read |
| `assafelovic/gpt-researcher` evals/simple_evals/requirements.txt | 2 | read |
| `assafelovic/gpt-researcher` multi_agents/requirements.txt | 6 | read |
| `assafelovic/gpt-researcher` requirements.txt | 129 | read |
| `assafelovic/gpt-researcher` requirements_minimal.txt | 138 | read |
| `violit-dev/violit` requirements.txt | 14 | read |
| `wxy2077/fastapi-mysql-generator` {{cookiecutter.project_name}}/requirements-dev.txt | 12 | read |
| `lancedb/lancedb` docs/src/notebooks/diffusiondb/requirements.txt | 8 | read |

Files that declare or lock dependencies and that the antguard report does not mention at all:

| File | Count | Repositories |
| --- | --- | --- |
| `.gitmodules` | 3 | Kava-Labs/kava, imgproxy/imgproxy, mem0ai/mem0 |

### GitHub Actions and container images

- Used actions (repository and ref): antguard 176, text search 175, in both 175.
  - Only antguard: `Agents365-ai/drawio-skill: agents365-ai/drawio-skill@main`.
- Image references: antguard 28, text search 31, in both 25.
  - Only antguard: `Second-Hand-Friends/kleinanzeigen-bot: docker.io/docker/dockerfile@1.4`, `imgproxy/imgproxy: ghcr.io/imgproxy/imgproxy@latest`, `lancedb/lancedb: quay.io/pypa/manylinux_2_28_x86_64@latest`.
  - Only text search: `kovrichard/catalyst: docker.io/library/app@latest`, `assafelovic/gpt-researcher: docker.io/gptresearcher/gpt-researcher@latest`, `assafelovic/gpt-researcher: docker.io/gptresearcher/gpt-researcher-tests@latest`, `assafelovic/gpt-researcher: docker.io/gptresearcher/gptr-nextjs@latest`, `dnknth/ldap-ui: docker.io/dnknth/ldap-demo@latest`, `dnknth/ldap-ui: docker.io/dnknth/ldap-ui@latest`.
- AG-CI-001 (action not pinned to a commit), per file and action: antguard 301, text search 300, in both 300. Left out because an actions.lock pins their actions: none.
- Refs of actions: tag_or_branch 132, commit 44.
- Actions used by a full version: 6. Of them affected by an advisory: antguard 0, second implementation 0.
- Image lines with a variable, left out of the text search: 3.

<!-- generated: end -->
