<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Exit codes: what to do next

English | [Bahasa Indonesia](exit-codes.id.md)

| Code | In short | What to do |
| --- | --- | --- |
| `0` | The scan completed and the policy accepts the result | Nothing urgent. Read the warnings |
| `1` | The scan completed and the policy failed | Fix the findings marked `FAILS the scan` |
| `2` | The command or the configuration is wrong; nothing was scanned | Correct what the error message names |
| `3` | **There is no complete answer** | Find the reason below. Look at the findings too: there can be some |

When several apply, the order is `2`, `3`, `1`, `0`. **So `3` can hide a failed policy.** The last lines of the report say both, and the JSON report lists every reason under `exit.reasons`.

These codes are for `antguard scan`. `explain` and `why` answer a question: they return `0` also when the project is affected. All reason codes are in the [reference](cli.md#exit-codes).

## 0: passed

No rule of the policy failed. This is not the same as "no findings" or "safe":

- Findings of medium and low risk are warnings and leave the code at `0`.
- Items marked `NOT CHECKED`, such as the age of npm packages, do not change the code.
- **A directory without any manifest or lockfile also gives `0`**, with the line "no manifests or lockfiles were found, so nothing was scanned". In CI, make sure that you scan the right directory.
- Container images are listed but not compared with advisories.

## 1: the policy failed

Every finding that counts has the line `policy: FAILS the scan` with the rule.

| Rule | What to do |
| --- | --- |
| `block-malware` | Stop. Follow [responding to a malicious package](incident-response.md) before you upgrade |
| `kev-block`, `kev-ransomware` | Upgrade first: the vulnerability is used in real attacks |
| `severity-threshold` | Upgrade as suggested, or fix the workflow or lockfile that the finding names. The threshold is a [setting](configuration.md#change-when-a-scan-fails) |
| `severity-unknown` | Read the advisory with `antguard explain <id>`; nobody has rated it |
| `release-cooldown` | Wait until the version is old enough, use an older one, or add an [exception](policy.md#settings) after checking the release |

A single vulnerability cannot be ignored through a setting yet. Upgrade, or replace the package.

## 2: the command is wrong

Typical causes: a misspelled flag, a target that does not exist or is a file, an invalid value in `.antguard.yaml`, an acknowledgement that expires more than 90 days from now, or `db update` in air-gapped mode. The message names the cause. Nothing is written to standard output, also with `--output json`.

## 3: no complete answer

`3` does **not** mean that the project is vulnerable. It means that `antguard` could not look at everything or could not decide everything, and refuses to call that a pass.

| The report says | Reason in JSON | What to do |
| --- | --- | --- |
| Database `missing`, or `no data for PyPI` | `DB_MISSING` | Run the `antguard db update` command that the report prints |
| Database `STALE: ...` | `DB_STALE` | Run `antguard db update` again for every source it names. Only in CI and air-gapped mode is this an error; elsewhere it is a warning |
| Database corrupt | `DB_UNVERIFIED` | Rebuild it: `antguard db update --source osv-direct --ecosystem <name> --fresh`, then import the other sources again |
| `unsupported` under "Coverage gaps" | `COVERAGE_UNSUPPORTED` | [Acknowledge the file](configuration.md#accept-a-file-that-antguard-cannot-read) after making sure that you do not need it checked |
| `parse error` under "Coverage gaps" | `PARSE_ERROR` | Repair or regenerate the file. If it is broken on purpose, such as a test fixture, [exclude it](configuration.md#leave-a-path-out). For a `setup.py`, commit a lockfile or requirements file next to it |
| "Advisories that could not be evaluated" | `MATCH_INCOMPLETE` | See [below](#undecided-advisories) |
| Error: invalid policy | `POLICY_INVALID` | Correct the `policy` section. Nothing was scanned |
| Error: could not update the vulnerability database | `DB_UPDATE_FAILED` | Check the network or proxy and try again. The previous database is unchanged |
| Error: the bundle ... was not imported | `DB_UNVERIFIED` | The file is damaged, was changed, or comes from a newer antguard. Compare its SHA-256 and export it again: see [offline bundle](cli.md#offline-bundle). The previous database is unchanged |
| Error: the bundle was not imported, because the current database is ahead of it | `DB_UPDATE_FAILED` | Export a newer bundle with all sources, or accept the loss with `--allow-older` |
| Error: interrupted | `INTERRUPTED` | Run it again |

`--allow-partial` accepts unsupported files for one run. It does not accept parse errors, a missing database or undecided advisories.

### How often this happens

Often. In the [benchmark of 2026-12-31](benchmarks/fresh-repositories.md), 10 of 24 public repositories ended with `3`, 7 with `1` and 7 with `0`. In the [first one](benchmarks/phase1.md), with larger projects, it was 20 of 25. A repository can have several reasons; these are the numbers of the newer benchmark:

- **Unsupported files: 7 repositories.** The most frequent ones are not dependencies at all: `.vscode/extensions.json` and `.pre-commit-config.yaml`. Others are real gaps, such as a Ruby lockfile.
- **Undecided advisories: 3 repositories,** all with Python packages. In one of them they are the only reason.
- **Files that failed to parse: 2 repositories.** One is a pnpm lockfile that records a Node.js runtime, which `antguard` cannot read yet.

24 repositories are few, so do not read this as a rate for your projects. But plan for `3` when you add `antguard` to CI: [Use antguard in CI](ci.md#when-every-scan-ends-with-3) shows how to do that without hiding other problems.

### Undecided advisories

```text
Advisories that could not be evaluated for the installed version (exit code 3):
  GHSA-6vhp-hp77-6w52  trac 1.6 (PyPI)
      GHSA-6vhp-hp77-6w52: range[0]: invalid-event-version: invalid PEP 440 version: "0.9-stable"
  OSV-2021-1809  ujson 5.11.0 (PyPI)
      OSV-2021-1809: range[0]: git-range-unsupported: GIT ranges need the repository commit graph
```

`antguard` does not guess when an advisory does not say clearly which versions are affected. There are three common causes:

- **The advisory contains a version that is not valid** in its ecosystem, as in the first example. Some of these can be read: `19.03.9` is 19.3.9, in Go, npm and crates.io `13.0` is the start of 13.0, and on PyPI `2.6.0-NA` is 2.6.0. Others say only which versions are older: with the fix `0.9-stable`, 0.8 is affected and 1.6 is undecided. When a version has more than one reading, `antguard` decides only if all of them give the same answer ([details](adr/0070-bounds-that-are-not-versions.md)).
- **The advisory names several last affected versions but only one start.** The named versions are affected. For a version between them, the advisory gives no answer.
- **The advisory gives only a range of git commits,** as in the second example. `antguard` does not evaluate commits. When the advisory also states the affected releases, those decide, and the report only mentions the git range ([details](cli.md#antguard-scan)).

The cause is in the advisory, so an upgrade often does not remove the message. In the two benchmarks there were 16 and 23 such cases, and for every one of them `api.osv.dev` said that the version is not affected. That makes a real problem unlikely, but it is no proof for your case. To check one yourself, open `https://osv.dev/vulnerability/<id>` and compare your version with the published releases.

No setting accepts an undecided advisory. The scan keeps ending with `3` until the advisory is corrected or the package is gone.

## In a script

```bash
antguard scan
case $? in
  0) echo "passed" ;;
  1) echo "policy failed" ;;
  2) echo "wrong command or configuration" ;;
  *) echo "no complete answer" ;;
esac
```

Treat every code other than `0` as a failure unless you decided otherwise. When you read the JSON report, check first that there is one: a run that stops early prints only an error on standard error.
