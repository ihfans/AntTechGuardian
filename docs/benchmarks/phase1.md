<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Accuracy benchmark, phase 1

What `antguard scan` finds, misses and leaves open, measured on the [regression corpus](../../testdata/regression/README.md) and on 25 public repositories at fixed commits. The measurement was made by the project itself, not by an independent party. The data and the scripts are public so that it can be repeated and disputed.

The document has two parts. The [results](#results) are written by a script and change with every run. Everything above them is written by hand and describes the third run. All three runs were made on 2026-12-25 (UTC) with the same repositories and the same advisories. The first one found defects in `antguard`, the second one measured the fixes, and the third one a changed rule for advisories that `antguard` could not decide. [The three runs](#the-three-runs) has the numbers next to each other.

## Summary

- **When `antguard` reads a file and reaches a verdict, the verdict was almost always the same as that of other implementations.** 5005 vulnerabilities were reported in the four ecosystems that could be compared, and 4 of them are wrong. This says little about errors in the advisories, because all of them use the same data.
- **The first run missed 355 known vulnerabilities without any notice**, 7.1% of all known here, because the pinned requirements files of Zulip have names that `antguard` did not recognise. 34 more were missed with a notice. After the fixes one is left, and the report mentions it.
- **"100.0% found" is not a promise for other projects.** The defects were fixed with these repositories at hand, so the later runs show that the fixes work, not how often `antguard` misses something elsewhere. The first run is the better estimate of that. A later benchmark measures [repositories that were never used before](fresh-repositories.md).
- **Most scans still do not end with a complete answer.** 20 of 25 repositories exit with code 3, as many as before. The changed rule reduced the undecided advisories from 428 to 16 and the repositories that have any from 11 to 5, but **no exit code changed**: the repositories with Python packages also contain files that `antguard` does not support or could not parse.
- **On the corpus** there are no false positives and no false negatives, for vulnerabilities and for rules, and no undecided advisories. The corpus was built together with the scanner and is small; it finds regressions and does not estimate an error rate.

## Method

### Corpus

The test `TestRegressionCorpus` scans every case and compares the report with labels from the publishers of the advisories ([ADR-0041](../adr/0041-regression-corpus.md)). The known differences are counted as what they are: a missed finding is a false negative also when it is listed in `known_divergences`.

### Repositories

The list is in [`scripts/benchmark/repos.json`](../../scripts/benchmark/repos.json). It was chosen by hand, before the first scan, with these rules:

- well-known projects with committed lockfiles or manifests, at least one per supported package manager;
- about half at the state of 2026-12-25, about half at a release from the first half of 2024, because current projects have few known vulnerabilities;
- each at one commit. `nextcloud/server` was dropped before any scan because of its size.

No repository was added or removed after its result was known. This is not a random sample, so the rates do not carry over to other projects. The whole repository is scanned, including test fixtures; some findings and parse errors come from files that are broken or outdated on purpose.

### References

- [osv-scanner](https://github.com/google/osv-scanner), the official release, checked against its published checksum. It runs offline, without ignore rules and with every finding shown. It has its own parsers and its own version comparison; `antguard` shares no parsing or matching code with it.
- `api.osv.dev`, which compares versions on the server. It receives every package version that one of the tools or the text search below found, so it judges matching, not parsing.
- A search for files, independent of both tools: exact pins (`name==version`) in any `.txt` or `.in` file, the names of well-known manifests and lockfiles, `uses:` lines of workflows, and `FROM` and `image:` lines. It shows what both tools overlook.

`antguard` and osv-scanner read the same exports of OSV.dev; the script checks that they did not change in between. A second database adds the GitHub Advisory Database to show what that changes.

### Units

A unit is a package version in a repository together with one vulnerability. Records that name each other as aliases are one vulnerability. Units are counted per repository and not per file, because the tools attribute an included requirements file to different paths. The disadvantage: a file that is not read does not show up here when another file of the repository has the same packages. The table of files shows those.

### Classes

If all three agree that a version is affected, the unit is `agreed`. Every other unit was examined, and its cause is recorded in [`verdicts.json`](../../scripts/benchmark/verdicts.json) with the reason. A disagreement was not counted as an error of either side before the lockfile and the record had been read.

| Class | Meaning |
| --- | --- |
| Agreed | All three report it. Not a proof that it is right. |
| False positive | `antguard` reports it, and the evidence is against it. |
| Missed silent | Known vulnerability that `antguard` does not report, and the report does not mention the file. |
| Missed disclosed | Not reported either, but the report says that the file or version was not evaluated. |
| Undecided | `antguard` says that it cannot decide (exit code 3), `api.osv.dev` says that the version is not affected. |
| Reference error | `antguard` is right and osv-scanner is not. |
| Out of scope | One tool reads something on purpose that the other does not, and neither is wrong. |
| Unclassified | Not examined. After a new run these need a person. |

"Found, of all known here" divides the correct findings by all vulnerabilities that any of the methods found. It is an upper limit for the real rate, because what all of them miss is not in it.

### Sample

Agreement can mean that all three repeat the same wrong record. So 40 of the agreed units, drawn at random from the 3030 different ones of the first run, were checked against sources outside of the OSV data: the affected versions that NVD assigned itself, or the published code of the installed release compared with the fix. The code was read, never executed. With 40 units, a share of a few percent of wrong records can stay unnoticed.

### What this does not measure

- **Vulnerabilities that no advisory describes**, and records that are wrong in the same way everywhere. All methods depend on the OSV data.
- **Misses that all methods share**, except for the file names and pins that the text search knows. `setup.py`, `deno.lock` and `environment.yml` are listed as files, but nobody looked at the packages in them.
- **Whether a vulnerability matters**: reachability, severity and the policy were not compared.
- **Advisories for GitHub Actions on real projects.** The references do not match them, and no repository here uses an affected full version. Only the corpus covers a positive case.
- **Vulnerabilities in container images.** There is no advisory source for them; only the inventory was compared.
- **Most rules.** The findings of `AG-CI-001` were compared with a text search. The few findings of `AG-CI-003` and `AG-LOCK-005` were read by hand, those of the other rules were not.
- **Malicious packages** on real projects, beyond the one finding, which is false.

## Analysis

### The three runs

The runs used the commits `d6cab25`, `1c33560` and `91ad001`. The third was measured on that change before it was put on top of the newest `main`, so other changes that `91ad001` contains were not part of the run. The exit codes of every repository in each run are in the [results](#public-repositories-result-of-the-scan).

| | First run | Second run | Third run |
| --- | --- | --- | --- |
| Vulnerabilities reported | 4617 | 5005 | 5005 |
| Wrong | 4 | 4 | 4 |
| Missed without notice | 355 | 0 | 0 |
| Missed, the report said so | 34 | 1 | 1 |
| Found, of all known here | 92.2% | 5001 of 5002 | 5001 of 5002 |
| Undecided | 324 | 428 | 16 |
| Repositories with undecided advisories | 10 of 25 | 11 of 25 | 5 of 25 |
| Rule findings missed in the corpus | 1 | 0 | 0 |
| Repositories with exit code 3 | 20 of 25 | 20 of 25 | 20 of 25 |

The first run found these defects:

- **Names of requirements files.** `antguard` recognised only `requirements*.txt`. A directory `requirements/` with `dev.txt` and `prod.txt` is a common layout, and so are names like `dev_requirements.txt`. Such files were neither read nor reported as a gap. In Zulip that hid 355 known vulnerabilities in 43 packages, 291 of them in `requirements/prod.txt`. A project with only such files got "Coverage: complete", exit code 0 and no packages. This broke the promise that a scan says what it did not read, so it weighed more than any other result. osv-scanner does not read these files of Zulip either; only the text search showed the gap. The names are recognised now ([ADR-0051](../adr/0051-names-of-requirements-files.md)).
- **Yarn, version and resolution.** Both large `yarn.lock` files of JupyterLab were rejected as a whole, because the entry of `@lezer/highlight` has version `1.2.0` and the resolution `npm:1.2.1`. The scan said so and ended with exit code 3, but 33 vulnerabilities were not listed. `antguard` now follows the resolution.
- **Yarn, shared entries.** Yarn 1 stores an alias and the real package in one entry (`string-width-cjs` and `string-width`). `antguard` listed the package under the alias, reported two `critical` findings of `AG-LOCK-006` in Mastodon that were false, and did not look up advisories of the real package. It now uses the name of the real package.
- **Cargo, nested workspaces.** `packages/ai-rs/fuzz/Cargo.lock` of opencode failed to parse, because a path dependency inherits from a workspace of its own.
- **A missed finding of `AG-CI-003`** in the corpus, for a workflow that is started by a comment. The rule covers this now, and finds such workflows in Excalidraw and Astro.

The second run still did not mention `requirements/*.in` files. The report names them now. The third run also contains other changes made since the second one; where they change a number, the sections below say so.

### Undecided advisories

In the second run 428 units were undecided. 412 of them came from PyPI records that state the affected versions twice, as a range of releases and as a range of git commits. `antguard` does not evaluate commits and therefore stopped at "cannot decide". Now the range of releases decides if it can be read, and the report says how many git ranges were set aside ([ADR-0059](../adr/0059-git-ranges-next-to-release-ranges.md)). All 412 are now "not affected", and no finding was added or lost.

`api.osv.dev` says "not affected" for all 412 as well. **That is weak evidence**, because it reads the same ranges of releases. If such a range is wrong and only the git range is right, both miss the vulnerability, and this benchmark would not show it.

The repositories contain only some of the packages concerned. So up to 25 versions, drawn at random, of each of the 345 PyPI packages with a git range in a record were compared too, 7162 versions in total. This check was made once and is not part of the script. The old rule left 16,491 advisories undecided there that the new one calls "not affected". `api.osv.dev` contradicted none of them, and the findings of both rules were identical.

16 units are still undecided, in all of them `api.osv.dev` says "not affected":

- 7 come from records with a range of git commits and no range of releases (Pillow in Paperless-ngx and Zulip, orjson in Zulip). They also list versions, but `antguard` does not take such a list as complete.
- 9 come from bounds that are not valid versions, such as `19.03.9` for the Go module `github.com/docker/docker` (Prometheus and Traefik) and `13.0` for `next` (the FastAPI template). An upgrade of the package does not help here, because the record itself cannot be read.

### Exit code 3

No repository got another exit code through the new rule. Undecided advisories alone cause code 3 for Prometheus and Traefik, and those are the unreadable bounds described above. Everywhere else there are unsupported files or parse errors, so the scan would end with 3 without any undecided advisory too. The most frequent ones are not dependencies of the project: `.vscode/extensions.json` (24 files) and `.pre-commit-config.yaml` (8). Others are real gaps, for example the Ruby lockfile of Mastodon.

Of the 24 parse errors, 23 are in files of test suites that are empty, broken or computed by code on purpose. 16 of the 24 are `setup.py` files; `antguard` never executes them. The one file outside of tests is `internal/warpc/genwebp/go.mod` of Hugo. It is empty, a known way to keep a directory out of a Go module.

The second run had one more: `src/pdm/models/setup.py` of PDM, an ordinary module that happens to have this name. That was a mistake of `antguard` and is fixed.

### False positives

- `certifi` 2020.6.20 and 2020.12.5 with `PYSEC-2024-230` (3 units). The range of the record starts at 2021.5.30, as the maintainers state, but its list of versions also has older ones. osv-scanner is right here.
- `duo_web_sdk` in Bitwarden, reported as malware (`MAL-2022-2612`). The malicious package was on npm; the project takes the code from the git repository of the vendor, and the lockfile says so. A false malware alarm is worse than an ordinary false positive, because the advice is to rotate all secrets.

### Agreement is not proof

- 54 reported units rest on records that contradict each other: one record of the vulnerability includes the version, another one does not. `antguard` reports these. For most of them it is open who is right. An example from the sample is `aws-sdk-go` with `CVE-2020-8911`, which GitHub considers fixed in 1.34.0 and the Go database never.
- 45 reported units are notices, for instance that a crate is no longer maintained. The records are correct, but these are not vulnerabilities.
- In the sample, 35 of 40 units were confirmed by NVD or by the code. For 3 only the advisory of the maintainers was read, one is a maintenance notice, one is the disputed case above. None was refuted.

### Where antguard does better

osv-scanner does not list packages that a `pnpm-lock.yaml` of version 6.0 records only with a peer dependency suffix (155 packages, 33 vulnerabilities in Astro and Zulip) and leaves out a custom category of a `Pipfile.lock` (23 packages). It does not read the requirements files of Zulip described above. It also takes the lower bound of `mkdocs-traefiklabs>=100.0.7` as the installed version.

### GitHub Actions and images

The inventory of used actions is identical to the text search, and so are the findings of `AG-CI-001` outside of the one repository with an `actions.lock`. The differences for images are explained by what a text search cannot do: variables with a default, `# syntax` frontends and `COPY --from` on one side, names of images that the Compose file builds itself on the other.

### Rules

Prometheus has a `package-lock.json` without any integrity hash. That is one fact about one file, and `antguard` reported it as 1346 findings in the second run. Now it is one finding for the file.

In the second run `AG-LOCK-005` called `https://pypi.python.org/simple` in the lockfile of Paperless-ngx a registry that is not configured. It is the former address of PyPI and is accepted now. The three findings that remain are in test fixtures of PDM. The six findings of `AG-CI-003` (four in the first run) describe what is in the workflows; whether they can be exploited was not examined.

## Run it again

```sh
python3 -I scripts/benchmark/benchmark.py --workdir /path/outside/the/repository
```

It needs Go, git, Python 3.9 or later, about 6 GB of disk space and about 10 minutes. It builds `antguard`, downloads the release of osv-scanner that `repos.json` names and checks its checksum, downloads the advisories of the day, fetches the repositories at their commits, scans them, and rewrites the results below and [`phase1.json`](phase1.json), which lists every difference. No code of the repositories is executed and no database or configuration of the user is touched. Names and versions of the packages in these public repositories are sent to `api.osv.dev`.

The advisories of a later day give other numbers. To compare two versions of `antguard` on the same data, keep the directory and run `--steps corpus,tools,scan,api,compare,render`. The script stops if the new version cannot use the old database; then the step `data` is needed too.

After a run:

1. Examine the units of the class `unclassified` in `phase1.json` and add their cause to `verdicts.json`. The script also names causes that no longer occur; remove them.
2. Compare the hand-written part above with the new results. It is not updated by the script.
3. Before you replace published results, add their totals and the result of each repository to `earlier-runs.json`, so that the runs stay comparable.
4. The sample stays as it was drawn. The last column says whether `antguard` still reports the unit. To check a new one, take the list `sample` from `compare.json` in the work directory and replace `sample.json`.

## Results

<!-- generated: begin -->

This part is written by `scripts/benchmark/benchmark.py`. Do not edit it.

### Run

| Input | Version |
| --- | --- |
| antguard | commit `91ad0017e470` |
| osv-scanner | 2.8.1, offline, with the exports below |
| OSV export Go | published 2026-12-24T01:18:38Z, generation 1798075118558872 |
| OSV export npm | published 2026-12-25T07:49:04Z, generation 1798184943978587 |
| OSV export PyPI | published 2026-12-25T04:33:51Z, generation 1798173231350167 |
| OSV export crates.io | published 2026-12-24T12:33:35Z, generation 1798115615530018 |
| OSV export GitHub Actions | published 2026-12-18T18:18:33Z, generation 1797617913671339 |
| CISA KEV catalog | 2026.12.23, 1867 entries |
| GitHub Advisory Database (second database) | state of 2026-12-25T06:38:20Z |
| Database built | 2026-12-25T08:56:35Z |
| api.osv.dev asked | 2026-12-25T18:55:08Z |

antguard and osv-scanner used the same exports.

### Regression corpus

79 cases, 108 advisory records. One unit is a package version and a vulnerability. The known differences are counted like all others. 0 differences are not explained in the corpus.

| Vulnerabilities | Cases | True positive | False positive | False negative | True negative | Undecided | Not checked | Wrong exit |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| bun | 2 | 2 | 0 | 0 | 14 | 0 | 0 | 0 |
| cargo | 5 | 1 | 0 | 0 | 14 | 0 | 0 | 0 |
| docker | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| github-actions | 17 | 2 | 0 | 0 | 4 | 0 | 1 | 0 |
| go | 7 | 5 | 0 | 0 | 10 | 0 | 0 | 0 |
| npm | 19 | 26 | 0 | 0 | 76 | 0 | 0 | 0 |
| pnpm | 3 | 2 | 0 | 0 | 1 | 0 | 0 | 0 |
| pypi | 20 | 7 | 0 | 0 | 29 | 0 | 0 | 0 |
| yarn | 5 | 3 | 0 | 0 | 2 | 0 | 0 | 0 |
| Total | 79 | 48 | 0 | 0 | 150 | 0 | 1 | 0 |

| Rule | True positive | False positive | False negative | True negative |
| --- | --- | --- | --- | --- |
| AG-CI-001 | 8 | 0 | 0 | 2 |
| AG-CI-002 | 0 | 0 | 0 | 1 |
| AG-CI-003 | 4 | 0 | 0 | 1 |
| AG-CI-004 | 2 | 0 | 0 | 1 |
| AG-CI-005 | 2 | 0 | 0 | 1 |
| AG-DEPCONF-001 | 1 | 0 | 0 | 2 |
| AG-DEPCONF-002 | 1 | 0 | 0 | 1 |
| AG-LOCK-001 | 1 | 0 | 0 | 4 |
| AG-LOCK-002 | 1 | 0 | 0 | 2 |
| AG-LOCK-003 | 1 | 0 | 0 | 2 |
| AG-LOCK-004 | 1 | 0 | 0 | 3 |
| AG-LOCK-005 | 1 | 0 | 0 | 2 |
| AG-LOCK-006 | 1 | 0 | 0 | 2 |
| AG-REL-001 | 5 | 0 | 0 | 1 |
| Total | 29 | 0 | 0 | 25 |

All differences from the labels:

None.

### Public repositories: result of the scan

Exit code 3 means that the scan did not deliver a complete answer, also when it lists findings. The last column is the exit code if undecided advisories were left out.

| Repository | Packages | Compared | Vulnerabilities | Malicious | Undecided | Not checked | Unsupported files | Parse errors | Exit | Exit without undecided |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [prometheus/prometheus](https://github.com/prometheus/prometheus/tree/c05c15512acb675e3f6cd662a6727854e93fc024) v2.51.0 | 1586 | 1564 | 368 | 0 | 4 | 1 | 0 | 0 | **3** | 1 |
| [gohugoio/hugo](https://github.com/gohugoio/hugo/tree/6db7f67a95e7fe431df9c2b83e88aa4befdd832e) default branch | 208 | 180 | 0 | 0 | 0 | 2 | 0 | 1 | **3** | 3 |
| [caddyserver/caddy](https://github.com/caddyserver/caddy/tree/5d7ae8cad6598afddddab8fe68dcae058d67b0d6) default branch | 183 | 169 | 0 | 0 | 0 | 2 | 1 | 0 | **3** | 3 |
| [traefik/traefik](https://github.com/traefik/traefik/tree/d99d2f95e66a28ee8180634dc80fdf13ba68c62a) v3.0.0 | 1165 | 1147 | 328 | 0 | 4 | 2 | 0 | 0 | **3** | 1 |
| [mozilla/pdf.js](https://github.com/mozilla/pdf.js/tree/1086b4080466e160a1fe77fbc40b20575b061c3b) default branch | 841 | 826 | 20 | 0 | 0 | 5 | 1 | 0 | **3** | 3 |
| [bitwarden/clients](https://github.com/bitwarden/clients/tree/e7cd2503d25d70409c2c403a022d7bc2f87458b6) web-v2024.4.0 | 2655 | 2622 | 481 | 1 | 0 | 3 | 0 | 0 | **1** | 1 |
| [vuejs/core](https://github.com/vuejs/core/tree/b5448f0c6a6deac5307b09e012aeb035f277004f) default branch | 663 | 647 | 19 | 0 | 0 | 3 | 1 | 0 | **3** | 3 |
| [withastro/astro](https://github.com/withastro/astro/tree/0e074fb39073909b0e507f79a9bd8d22b28f6036) astro@4.5.0 | 1704 | 1688 | 465 | 0 | 0 | 1 | 18 | 0 | **3** | 3 |
| [excalidraw/excalidraw](https://github.com/excalidraw/excalidraw/tree/81046ccd6b5d7e81786df6e7c253be4b143fa3fd) v0.17.3 | 2168 | 2155 | 676 | 0 | 0 | 0 | 0 | 0 | **1** | 1 |
| [mastodon/mastodon](https://github.com/mastodon/mastodon/tree/bdb6650ebc73566a09482521a43b457270b3c44a) v4.2.8 | 1770 | 1744 | 307 | 0 | 0 | 2 | 2 | 0 | **3** | 3 |
| [jupyterlab/jupyterlab](https://github.com/jupyterlab/jupyterlab/tree/88e8203f85997960fa3f6f0a20b7eb7e6921bf49) default branch | 1579 | 1523 | 112 | 0 | 0 | 19 | 2 | 3 | **3** | 3 |
| [honojs/hono](https://github.com/honojs/hono/tree/4e045df87f25992af6ec0be559f1e372ca10a382) default branch | 1316 | 1301 | 173 | 0 | 0 | 1 | 2 | 0 | **3** | 3 |
| [anomalyco/opencode](https://github.com/anomalyco/opencode/tree/16cf4bee32b7d609fbd7e6116464d10e2fff60dc) default branch | 2414 | 2386 | 205 | 0 | 0 | 7 | 2 | 0 | **3** | 3 |
| [python-poetry/poetry](https://github.com/python-poetry/poetry/tree/c3e22d63f50256f588bd1438eedcd761a1507a43) 1.8.2 | 98 | 89 | 152 | 0 | 0 | 50 | 1 | 14 | **3** | 3 |
| [fastapi/full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template/tree/7578e890e346fad139e34ce8900fd6b72ef7ccb1) default branch | 667 | 658 | 42 | 0 | 1 | 0 | 2 | 0 | **3** | 3 |
| [pdm-project/pdm](https://github.com/pdm-project/pdm/tree/ce3973e925da47f16ad686c75a2082d81ac0984a) default branch | 132 | 128 | 197 | 0 | 0 | 14 | 1 | 5 | **3** | 3 |
| [litestar-org/litestar](https://github.com/litestar-org/litestar/tree/238b3c43740a9c93a1c4e60f18559709940b0ece) v2.8.0 | 231 | 213 | 183 | 0 | 0 | 4 | 1 | 0 | **3** | 3 |
| [paperless-ngx/paperless-ngx](https://github.com/paperless-ngx/paperless-ngx/tree/6b17ba29342469220f59abec658910535ff05476) v2.7.0 | 1444 | 1415 | 787 | 0 | 4 | 2 | 1 | 0 | **3** | 3 |
| [pypi/warehouse](https://github.com/pypi/warehouse/tree/7dc151045aed016c70239bed93aee5b565e17406) default branch | 1269 | 1241 | 42 | 0 | 0 | 6 | 2 | 0 | **3** | 3 |
| [zulip/zulip](https://github.com/zulip/zulip/tree/a17af4b1ea5398a193f9a9d00d82a1c6b9595440) 8.3 | 1975 | 1953 | 1010 | 0 | 3 | 4 | 1 | 0 | **3** | 3 |
| [BurntSushi/ripgrep](https://github.com/BurntSushi/ripgrep/tree/496a9db8afade4e21334133af92fabff15f7cf4e) default branch | 78 | 73 | 3 | 0 | 0 | 0 | 0 | 0 | **1** | 1 |
| [alacritty/alacritty](https://github.com/alacritty/alacritty/tree/bb8ea18ea848f67ce981b0c2446d1eee2c49eada) v0.13.2 | 250 | 249 | 10 | 0 | 0 | 0 | 0 | 0 | **1** | 1 |
| [denoland/deno](https://github.com/denoland/deno/tree/9c6eca1064de029e560377bef831e69d22c5c00b) v1.42.0 | 746 | 677 | 75 | 0 | 0 | 5 | 0 | 1 | **3** | 3 |
| [docker/awesome-compose](https://github.com/docker/awesome-compose/tree/2fee7d3e736cd8a6576bdbc8ac8b85508b5f5959) default branch | 2101 | 2055 | 345 | 0 | 0 | 6 | 6 | 0 | **3** | 3 |
| [nextcloud/docker](https://github.com/nextcloud/docker/tree/d4b0e03ac41ab20b301cbe0377d34333def83434) default branch | 21 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | **0** | 0 |

- Exit codes: 1 x 0, 4 x 1, 20 x 3 (25 repositories).
- Repositories per reason: `POLICY_FAIL` 22, `COVERAGE_UNSUPPORTED` 16, `MATCH_INCOMPLETE` 5, `PARSE_ERROR` 5.
- Reason for exit 3 is only `MATCH_INCOMPLETE`: prometheus/prometheus, traefik/traefik.
- With the GitHub Advisory Database as a second source: 0 findings added, 0 removed, 0 exit codes changed.
- Advisories decided by their ranges of releases, with a git range that was not evaluated: 412, in 10 repositories.

The same repositories in every run, the oldest first and this one last (`d6cab252858c`, `1c33560ee38b`, `91ad0017e470`):

| Repository | Exit | Undecided | Vulnerabilities |
| --- | --- | --- | --- |
| prometheus/prometheus | 3, 3, 3 | 4, 4, 4 | 368, 368, 368 |
| gohugoio/hugo | 3, 3, 3 | 0, 0, 0 | 0, 0, 0 |
| caddyserver/caddy | 3, 3, 3 | 0, 0, 0 | 0, 0, 0 |
| traefik/traefik | 3, 3, 3 | 16, 16, 4 | 328, 328, 328 |
| mozilla/pdf.js | 3, 3, 3 | 0, 0, 0 | 20, 20, 20 |
| bitwarden/clients | 1, 1, 1 | 0, 0, 0 | 481, 481, 481 |
| vuejs/core | 3, 3, 3 | 0, 0, 0 | 19, 19, 19 |
| withastro/astro | 3, 3, 3 | 0, 0, 0 | 465, 465, 465 |
| excalidraw/excalidraw | 1, 1, 1 | 0, 0, 0 | 676, 676, 676 |
| mastodon/mastodon | 3, 3, 3 | 0, 0, 0 | 307, 307, 307 |
| jupyterlab/jupyterlab | 3, 3, 3 | 8, 8, 0 | 32, 112, 112 |
| honojs/hono | 3, 3, 3 | 0, 0, 0 | 173, 173, 173 |
| anomalyco/opencode | 3, 3, 3 | 0, 0, 0 | 205, 205, 205 |
| python-poetry/poetry | 3, 3, 3 | 30, 30, 0 | 152, 152, 152 |
| fastapi/full-stack-fastapi-template | 3, 3, 3 | 25, 25, 1 | 42, 42, 42 |
| pdm-project/pdm | 3, 3, 3 | 46, 46, 0 | 176, 197, 197 |
| litestar-org/litestar | 3, 3, 3 | 34, 34, 0 | 183, 183, 183 |
| paperless-ngx/paperless-ngx | 3, 3, 3 | 97, 97, 4 | 787, 787, 787 |
| pypi/warehouse | 3, 3, 3 | 50, 58, 0 | 40, 42, 42 |
| zulip/zulip | 3, 3, 3 | 0, 96, 3 | 336, 1010, 1010 |
| BurntSushi/ripgrep | 1, 1, 1 | 0, 0, 0 | 3, 3, 3 |
| alacritty/alacritty | 1, 1, 1 | 0, 0, 0 | 10, 10, 10 |
| denoland/deno | 3, 3, 3 | 0, 0, 0 | 75, 75, 75 |
| docker/awesome-compose | 3, 3, 3 | 14, 14, 0 | 345, 345, 345 |
| nextcloud/docker | 0, 0, 0 | 0, 0, 0 | 0, 0, 0 |

| Coverage gap | Detail | Files |
| --- | --- | --- |
| unsupported | IDE extension recommendations | 24 |
| parse_error | the dependencies are set by code, which is never run; add a lockfile or a requirements file next to it | 16 |
| unsupported | pre-commit configuration | 8 |
| unsupported | Maven project file | 4 |
| parse_error | lockfile is empty | 3 |
| unsupported | Composer manifest | 2 |
| unsupported | C# project file | 2 |
| parse_error | no module directive | 1 |
| unsupported | MCP server configuration | 1 |
| unsupported | Bundler manifest | 1 |
| unsupported | Bundler lockfile | 1 |
| unsupported | Bun binary lockfile | 1 |
| parse_error | unsupported lock-version "999.0" (supported: 1.x, 2.x) | 1 |
| parse_error | toml: line 1: expected '.' or '=', but got 'l' instead | 1 |
| parse_error | build-system.requires: invalid distribution name in "<scripts>" | 1 |
| parse_error | unexpected EOF | 1 |

| Not checked, by reason | Entries |
| --- | --- |
| PyPI: version not known | 80 |
| npm: version not known | 17 |
| GitHub Actions: commit | 16 |
| GitHub Actions: tag_or_branch | 15 |
| crates.io: version not known | 11 |

| Findings of rules (not compared with a reference) | Findings | Repositories |
| --- | --- | --- |
| AG-CI-001 | 310 | 17 |
| AG-CI-003 | 6 | 4 |
| AG-CI-004 | 91 | 15 |
| AG-LOCK-001 | 3 | 1 |
| AG-LOCK-002 | 119 | 4 |
| AG-LOCK-004 | 2 | 2 |
| AG-LOCK-005 | 3 | 1 |

### Public repositories: vulnerabilities compared

One unit is a package version in a repository and a vulnerability, with all its identifiers. The classes are described under [method](#classes).

| Ecosystem | Agreed | False positive | Missed silent | Missed disclosed | Undecided | Reference error | Out of scope | Unclassified |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Go | 263 | 0 | 0 | 0 | 8 | 0 | 0 | 0 |
| npm | 3325 | 1 | 0 | 1 | 1 | 34 | 0 | 0 |
| PyPI | 912 | 3 | 0 | 0 | 7 | 355 | 56 | 0 |
| crates.io | 112 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Total | 4612 | 4 | 0 | 1 | 16 | 389 | 56 | 0 |

| Ecosystem | Reported and not refuted | Refuted | Found, of all known here | Missed, scan said so | Missed silently | Undecided |
| --- | --- | --- | --- | --- | --- | --- |
| Go | 100.0% (263 of 263) | 0 | 100.0% (263 of 263) | 0 | 0 | 8 |
| npm | 100.0% (3358 of 3359) | 1 | 100.0% (3358 of 3359) | 1 | 0 | 1 |
| PyPI | 99.8% (1268 of 1271) | 3 | 100.0% (1268 of 1268) | 0 | 0 | 7 |
| crates.io | 100.0% (112 of 112) | 0 | 100.0% (112 of 112) | 0 | 0 | 0 |
| **All** | 99.9% (5001 of 5005) | 4 | 100.0% (5001 of 5002) | 1 | 0 | 16 |

- 3037 different package versions and vulnerabilities are behind the agreed units.
- 54 reported units rest on records that contradict each other: another record of the same vulnerability names the package, but not this version.
- 45 reported units are notices about unmaintained or unsound packages (`informational` records of RustSec without a CVE).
- 54 agreed units join more than one CVE, because the records name each other as aliases. If a tool missed one of them, this comparison would not show it.
- Published after the snapshot and therefore known only to api.osv.dev: 0.

Every difference, by cause:

| Cause | Class | Units | Repositories | Explanation |
| --- | --- | --- | --- | --- |
| `git-range-only` | undecided | 7 | paperless-ngx/paperless-ngx (4), zulip/zulip (3) | The record states the affected versions only as a range of git commits and a list of releases, and the version is not in the list. antguard does not evaluate commits, so it does not take the list as complete (ADR-0059). osv-scanner and api.osv.dev do. |
| `unparsable-bound` | undecided | 9 | prometheus/prometheus (4), traefik/traefik (4), fastapi/full-stack-fastapi-template (1) | A bound in the record is not a valid version of the ecosystem, for example 19.03.9 for a Go module or 13.0 for an npm package. antguard refuses to compare it; the other two tools read it leniently. |
| `version-list-wider-than-range` | false positive | 3 | python-poetry/poetry (2), traefik/traefik (1) | The advisory of the maintainers (GHSA-248v-346w-9cwc) covers 2021.5.30 up to 2024.7.4, and so does the range of PYSEC-2024-230. The version list of that record also names older releases. antguard and api.osv.dev follow the list, osv-scanner does not report the version. |
| `malware-name-from-git` | false positive | 1 | bitwarden/clients (1) | The record is about a package with this name on the npm registry. The lockfile obtains it from the git repository of the vendor (github.com/duosecurity/duo_web_sdk). antguard reports it with the source as evidence, as ADR-0040 decided, and the policy fails the scan for malware. |
| `own-workspace-member` | reference error | 1 | jupyterlab/jupyterlab (1) | The package is a member of the scanned workspace. Yarn writes the placeholder version 0.0.0-use.local for it; it is not an installed release. |
| `pnpm-peer-suffix` | reference error | 33 | withastro/astro (27), zulip/zulip (6) | The lockfile (version 6.0) contains the package only with a peer dependency suffix, such as /drizzle-orm@0.29.5(@libsql/client@0.4.3). osv-scanner does not list these entries. |
| `requirements-directory` | reference error | 355 | zulip/zulip (355) | Pinned requirements files in the directory requirements/ (dev.txt, prod.txt). osv-scanner does not read files with these names; api.osv.dev confirms every one of these versions as affected. |
| `constraints-file` | out of scope | 55 | pdm-project/pdm (55) | A pip constraints file limits versions, it does not install packages. |
| `pyproject-pin` | out of scope | 1 | pdm-project/pdm (1) | An exact pin in pyproject.toml without a lockfile. antguard reads it as an installed version; osv-scanner does not read this file. |
| `manifest-without-lockfile` | missed disclosed | 1 | denoland/deno (1) | An exact version in a package.json without a lockfile. antguard treats all entries of such a file as unresolved and lists the advisories under not_checked; the exit code does not change. |

### Public repositories: packages and files compared

| Ecosystem | Files with packages in both | Packages in both | Only antguard | Only osv-scanner | Files only antguard | Files only osv-scanner |
| --- | --- | --- | --- | --- | --- | --- |
| Go | 8 | 963 | 0 | 0 | 0 | 0 |
| npm | 41 | 29963 | 158 | 191 | 41 | 1 |
| PyPI | 27 | 792 | 23 | 3 | 17 | 9 |
| crates.io | 14 | 2920 | 0 | 0 | 0 | 0 |
| Total | 90 | 34638 | 181 | 194 | 58 | 10 |

| Cause | Class | Units | Repositories | Explanation |
| --- | --- | --- | --- | --- |
| `pnpm-peer-suffix-package` | reference error | 155 | zulip/zulip (102), withastro/astro (53) | Entries with a peer dependency suffix in lockfile version 6.0; each was found in the file. |
| `pipenv-category` | reference error | 23 | paperless-ngx/paperless-ngx (23) | Packages of the custom category typing-dev of the lockfile; each was found in the file with this version. |
| `git-source` | out of scope | 1 | bitwarden/clients (1) | A package from git. osv-scanner lists it by commit instead of by name and version. |
| `workspace-member-placeholder` | first party | 130 | jupyterlab/jupyterlab (130) | Members of the scanned workspace, and node-gyp, which is linked to an empty directory of the repository. Yarn writes the placeholder version 0.0.0-use.local for them. antguard leaves them out as first-party code. |
| `yarn-resolution-mismatch` | reference error | 4 | jupyterlab/jupyterlab (4) | The entry has version 1.2.0 and the resolution npm:1.2.1. Yarn downloads what the resolution names, and antguard follows it; osv-scanner lists the version field. This counts once for each tool and file. |
| `own-package` | first party | 61 | anomalyco/opencode (36), bitwarden/clients (18), prometheus/prometheus (3), fastapi/full-stack-fastapi-template (3), python-poetry/poetry (1) | Packages of the scanned repository itself. antguard treats them as first-party code and leaves them out. |
| `lower-bound-as-version` | reference error | 1 | traefik/traefik (1) | The file says mkdocs-traefiklabs>=100.0.7. osv-scanner takes the lower bound as the version; antguard lists it as unresolved. |

| Files with packages only for osv-scanner | Packages | antguard |
| --- | --- | --- |
| `bitwarden/clients` apps/desktop/src/package-lock.json | 1 | read |
| `python-poetry/poetry` tests/fixtures/deleted_directory_dependency/poetry.lock | 1 | read |
| `python-poetry/poetry` tests/fixtures/deleted_file_dependency/poetry.lock | 1 | read |
| `python-poetry/poetry` tests/fixtures/missing_directory_dependency/poetry.lock | 1 | read |
| `python-poetry/poetry` tests/fixtures/missing_extra_directory_dependency/poetry.lock | 1 | read |
| `python-poetry/poetry` tests/fixtures/missing_file_dependency/poetry.lock | 1 | read |
| `python-poetry/poetry` tests/fixtures/old_lock_path_dependency/poetry.lock | 1 | read |
| `python-poetry/poetry` tests/utils/fixtures/setups/ansible/requirements.txt | 5 | read |
| `pdm-project/pdm` tests/fixtures/requirements-include.txt | 4 | read |
| `pypi/warehouse` requirements.txt | 265 | read |

Files that declare or lock dependencies and that the antguard report does not mention at all:

| File | Count | Repositories |
| --- | --- | --- |
| `deno.lock` | 10 | denoland/deno, honojs/hono |
| `.gitmodules` | 2 | denoland/deno, gohugoio/hugo |
| `vcpkg.json` | 2 | anomalyco/opencode |
| `environment.yml` | 1 | jupyterlab/jupyterlab |
| `flake.lock` | 1 | anomalyco/opencode |

### GitHub Actions and container images

- Used actions (repository and ref): antguard 329, text search 329, in both 329.
- Image references: antguard 131, text search 123, in both 118.
  - Only antguard: `prometheus/prometheus: quay.io/prometheus/busybox-linux-amd64@latest`, `gohugoio/hugo: docker.io/library/alpine@3.24`, `gohugoio/hugo: docker.io/library/golang@1.27-alpine3.24`, `traefik/traefik: docker.io/docker/dockerfile@1.2`, `mastodon/mastodon: docker.io/docker/dockerfile@1.4`, `mastodon/mastodon: docker.io/library/node@20.6-bookworm-slim`, `fastapi/full-stack-fastapi-template: ghcr.io/astral-sh/uv@0.9.26`, `litestar-org/litestar: docker.io/library/python@3-bookworm`, `paperless-ngx/paperless-ngx: docker.io/docker/dockerfile@1`, `pypi/warehouse: docker.io/docker/dockerfile@1`, `docker/awesome-compose: docker.io/docker/dockerfile@1`, `docker/awesome-compose: docker.io/docker/dockerfile@1.4`, `docker/awesome-compose: docker.io/gloursdocker/docker@latest`.
  - Only text search: `mastodon/mastodon: ghcr.io/mastodon/mastodon@v4.2.8`, `fastapi/full-stack-fastapi-template: docker.io/library/backend@latest`, `pypi/warehouse: docker.io/library/warehouse@docker-compose-static`, `docker/awesome-compose: docker.io/library/demo-microservice@latest`, `docker/awesome-compose: docker.io/library/etl-kafka@latest`.
- AG-CI-001 (action not pinned to a commit), per file and action: antguard 310, text search 310, in both 310. Left out because an actions.lock pins their actions: fastapi/full-stack-fastapi-template (antguard 0, text search 42).
- Refs of actions: commit 165, tag_or_branch 164.
- Actions used by a full version: 33. Of them affected by an advisory: antguard 0, second implementation 0.
- Image lines with a variable, left out of the text search: 10.

### Sample of agreed findings checked by hand

40 drawn from 3030 on 2026-12-25 with seed 20261225. 20 confirmed by NVD, 15 confirmed in the code, 3 advisory only, 1 maintenance notice, 1 disputed.

| Package | Vulnerability | Result | Evidence | Still reported |
| --- | --- | --- | --- | --- |
| decode-uri-component 0.4.1 | CVE-2026-45822 | confirmed in the code | The lines that the fix commit fa479da removes are in the release. | yes |
| djangorestframework 3.14.0 | CVE-2026-114136 | confirmed in the code | The lines that the fix commit removes from the parsers are in the release (codecs.getreader with the encoding of the client). | yes |
| instant 0.1.12 | RUSTSEC-2024-0384 | maintenance notice | The author stopped maintaining the crate. The record is correct, but it does not describe a vulnerability. | yes |
| pillow 10.3.0 | CVE-2026-55379 | confirmed by NVD | Range of NVD: before 12.3.0. | yes |
| @vitest/ui 5.0.1 | CVE-2026-112948 | advisory only | Only the advisory of the maintainers was read: 5.0.0-beta.6 up to 5.0.5. | yes |
| pillow 10.3.0 | CVE-2026-42308 | confirmed by NVD | Range of NVD: before 12.2.0. | yes |
| terser 5.18.0 | CVE-2026-140012 | confirmed in the code | The lines that the fix commits a63e814 and bab93bd remove are in the release. | yes |
| django 4.2.11 | CVE-2025-48432 | confirmed by NVD | Range of NVD: from 4.2 before 4.2.23. | yes |
| axios 1.6.2 | CVE-2025-62718 | confirmed by NVD | Range of NVD: from 1.0.0 before 1.15.0. | yes |
| rollup 2.79.1 | CVE-2024-47068 | confirmed by NVD | Range of NVD: from 0.59.0 before 2.79.2. | yes |
| crossbeam-epoch 0.9.17 | RUSTSEC-2026-0204 | confirmed in the code | src/atomic.rs of the release dereferences the pointer in fmt::Pointer for Atomic and Shared, as the RustSec advisory describes. | yes |
| tar 6.2.0 | CVE-2026-29786 | confirmed by NVD | Range of NVD: before 7.5.10. | yes |
| github.com/aws/aws-sdk-go 1.44.327 | CVE-2020-8911 | disputed | GitHub: fixed in 1.34.0. Go vulnerability database: every version. NVD: S3 Crypto SDK before 2.0. The finding follows the Go database. | yes |
| electron 28.2.8 | CVE-2026-102672 | confirmed by NVD | Range of NVD: before 39.8.10. | yes |
| follow-redirects 1.16.0 | CVE-2026-111755 | confirmed in the code | The regular expression that the fix commit 080a76d replaces is in the release. | yes |
| dompurify 3.0.3 | CVE-2026-41240 | confirmed by NVD | Range of NVD: before 3.4.0. | yes |
| djangorestframework 3.14.0 | CVE-2026-73229 | confirmed in the code | The lines that the fix commit 71f8194 removes are in the release. | yes |
| virtualenv 20.25.1 | CVE-2026-113720 | confirmed by NVD | Range of NVD: from 20.0.0 before 21.14.9. | yes |
| sanitize-html 2.11.0 | CVE-2026-113661 | confirmed in the code | index.js of the release has no check of meta refresh targets. | yes |
| vite-plus 1.0.0 | CVE-2026-137190 | advisory only | Only the advisory of the maintainers was read: 0.3.3 up to 1.5.0. | yes |
| setuptools 69.2.0 | CVE-2025-47273 | confirmed by NVD | Range of NVD: before 78.1.1. | yes |
| sigstore 2.2.2 | CVE-2026-48815 | confirmed in the code | The release declares the option certificateOIDs in config.d.ts and uses it nowhere. | yes |
| starlette 0.37.2 | CVE-2026-48817 | confirmed by NVD | Range of NVD: before 1.1.0. | yes |
| @angular/common 16.2.12 | CVE-2025-66035 | confirmed in the code | The lines that the fix commit 0276479 removes are in the release. | yes |
| decompress 4.2.1 | CVE-2026-39246 | confirmed by NVD | Range of NVD: up to 4.2.1. | yes |
| vite 8.3.0 | CVE-2026-112946 | confirmed in the code | The safeModulePaths line that the fix commit 170b927 removes is in the release. | yes |
| axios 1.5.0 | CVE-2026-42041 | confirmed by NVD | Range of NVD: from 1.0.0 before 1.15.1. | yes |
| eta 1.12.3 | CVE-2023-23630 | confirmed by NVD | Range of NVD: before 2.0.0. | yes |
| setuptools 39.2.0 | CVE-2025-47273 | confirmed by NVD | Range of NVD: before 78.1.1. | yes |
| glob 10.5.0 | CVE-2026-118773 | confirmed in the code | The five lines that the fix commit 4682e8c removes are in the release. | yes |
| github.com/golang-jwt/jwt/v5 5.2.0 | CVE-2025-30204 | confirmed in the code | The strings.Split call that the fix commit 0951d18 removes is in the release. | yes |
| sanitize-html 2.7.3 | CVE-2026-145156 | confirmed in the code | index.js of the release has no check of attributeName. The CVE text starts at 2.17.7, the advisory of the maintainers covers everything below 2.18.2. | yes |
| pymongo 4.6.1 | CVE-2026-96748 | confirmed in the code | uri_parser.py of the release decodes the host part before it splits it, as the advisory describes. | yes |
| form-data 3.0.1 | CVE-2026-12143 | confirmed in the code | lib/form_data.js of the release puts field and file names unescaped into the header. | yes |
| virtualenv 20.25.1 | CVE-2026-113721 | confirmed by NVD | Range of NVD: from 20.0.0 before 21.14.9. | yes |
| protobufjs 7.2.4 | CVE-2026-44293 | confirmed by NVD | Range of NVD: before 7.5.6. | yes |
| @astrojs/node 8.0.0 | CVE-2025-55303 | advisory only | Only the advisory of the maintainers was read: @astrojs/node up to 9.1.0. NVD names the package astro. | yes |
| vite 5.1.5 | CVE-2025-58752 | confirmed by NVD | Range of NVD: before 5.4.20. | yes |
| js-yaml 4.1.1 | CVE-2026-53550 | confirmed by NVD | Range of NVD: from 4.0.0 before 4.2.0. | yes |
| nth-check 1.0.2 | CVE-2021-3803 | confirmed by NVD | Range of NVD: before 2.0.1. | yes |

<!-- generated: end -->
