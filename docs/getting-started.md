<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Getting started

English | [Bahasa Indonesia](getting-started.id.md)

This page takes you from nothing to a first scan of your own project. `antguard` reads the lockfiles and manifests of a project, compares the packages in them with known vulnerabilities and malicious packages, and tells you what to upgrade. It never runs code of the project and never installs anything.

> **Pre-alpha.** There is no release yet: no download, package, container image or GitHub Action. You build `antguard` from source. Commands and output can still change.

## 1. Install

You need [Go](https://go.dev/dl/) 1.26 or newer. No C compiler is needed.

**With `go install`**, pinned to one commit:

```bash
go install github.com/ihfans/AntTechGuardian/cmd/antguard@b66c37a28beaf635943f59a81ca96e10164aae20
antguard version
```

Go puts the program in `$(go env GOPATH)/bin`; add that directory to your `PATH` if `antguard` is not found. Use a newer commit of [`main`](https://github.com/ihfans/AntTechGuardian/commits/main) if there is one. The case of the letters in the path matters.

**From a clone**, which you also need for the example below:

```bash
git clone https://github.com/ihfans/AntTechGuardian.git
cd AntTechGuardian
make build                # writes ./bin/antguard
./bin/antguard version
```

Without `make`, for example on Windows: `go build -o bin/ ./cmd/antguard`.

To remove `antguard`, delete the program and its [cache directory](cli.md#vulnerability-database), which holds the database.

## 2. Download the advisories

A scan compares packages with a database on your machine. Download the data for every ecosystem your project uses:

| Your project has | Import with `--ecosystem` |
| --- | --- |
| `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock` | `npm` |
| `requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock` and others | `PyPI` |
| `go.mod` | `Go` |
| `Cargo.lock` | `crates.io` |
| workflows in `.github/workflows` | `"GitHub Actions"` |

For an npm project on GitHub:

```bash
antguard db update --source osv-direct --ecosystem npm --ecosystem "GitHub Actions"
antguard db update --source cisa-kev      # which vulnerabilities are exploited in real attacks
```

`npm` is by far the largest: 215 MiB to download and almost 1 GiB on disk in December 2026, about one minute on a laptop. An update works on a copy, so it needs twice the space for a moment. The other ecosystems are below 40 MiB. If you forget one, the scan says so and prints the command.

By default only `db update` uses the network, and it sends no information about your project ([network behaviour](network.md)). Repeat it daily: new advisories, above all about malicious packages, are of little use when they arrive late.

## 3. Scan

```bash
cd path/to/your/project
antguard scan
```

To see a finding first, scan an example from the clone. It contains one old package:

```console
$ ./bin/antguard scan testdata/regression/cases/npm/minimist-vulnerable/project
AntTechGuardian: Security Report

Target           : testdata/regression/cases/npm/minimist-vulnerable/project
Files            : 2 found (2 scanned, 0 unsupported, 0 failed to parse)
Packages         : 1 (direct 1, transitive 0)
Coverage         : complete
Database         : 2026-12-25 08:56 UTC (fresh; oldest of 2 sources, 3h33m ago)
Matching         : 1 packages compared with 3 advisories: 1 findings, 0 undetermined
Package hashes   : 1 hashes compared with the malicious package files in 7259 advisories: 0 matches
Release cooldown : minimum age 3d: 0 too new, 0 exempt, 0 older per the index, 1 NOT CHECKED

Findings (1):
  [✖ CRITICAL] GHSA-xvch-5gv4-984h  minimist 1.2.5 (npm)
      in package-lock.json:14 (direct)
      aliases: CVE-2021-44906
      fixed in: 1.2.6, 0.2.4
      CVSS rating: critical; risk rules (risk-model/v0): base-cvss
      policy: FAILS the scan (severity-threshold)

Upgrades (packages with findings: 1):
  minimist 1.2.5 -> 1.2.6 (npm) package-lock.json:14 [release age NOT CHECKED]
      settles advisories (1): GHSA-xvch-5gv4-984h
      run: npm install minimist@1.2.6 --ignore-scripts
  ...

✔ Scan completed: every file found was parsed.
✖ Findings: 1 (1 fail the policy, 0 warnings, 0 accepted by exceptions). This is not a clean result.
✖ Policy: FAILED (severity-threshold)

by:sumberdev · https://sumberdev.com
Error: policy failed (exit code 1): severity-threshold; see the findings listed
```

The `...` stands for a part that is left out here.

## 4. Read the result

Read the closing lines first. They answer three separate questions:

1. **Did the scan see everything?** "Scan completed" or "Scan incomplete".
2. **Did it find something?** The number of findings, also those that are only warnings.
3. **Does the policy accept that?** Malicious packages, vulnerabilities known to be exploited, versions younger than 3 days, findings of high or critical risk and findings without a rating fail. The rest are warnings. See [policy](policy.md).

`NOT CHECKED` means what it says: it is neither a problem nor a pass. In the example the age of the version is unknown, because npm offers no list of publication dates.

The exit code sums it up: `0` passed, `1` the policy failed, `2` the command or configuration is wrong, `3` the answer is not complete.

> **Expect exit code `3` on real projects.** It does not mean "vulnerable". It means that something could not be read or decided, and the report lists what. In our benchmarks, [20 of 25](benchmarks/phase1.md) and [10 of 24](benchmarks/fresh-repositories.md) public repositories ended with `3`. Most often the cause is a file that `antguard` does not support. [Exit codes](exit-codes.md) says what to do for each reason.

## 5. Act on a finding

Ask why the package is there and what the advisory says:

```bash
antguard why minimist               # which dependency brings it in
antguard explain CVE-2021-44906     # evidence, fixed versions, risk
```

Then run the suggested upgrade command, test your project, and scan again. When a package is reported as **malicious**, an upgrade is not enough: follow [responding to a malicious package](incident-response.md).

"No known advisory matched" is not proof that a package is safe. Only published advisories are compared, and `antguard` does not check whether your code uses the vulnerable part.

## Next steps

- [Use antguard in CI](ci.md)
- [Exit codes](exit-codes.md): what to do for `1`, `2` and `3`
- [Configuration](configuration.md): accept a file that cannot be read, change the threshold, use a private registry
- [Release cooldown](release-cooldown.md): also check Python, Go and Rust packages for versions that are only hours old
- [Command-line reference](cli.md): every command, flag, file format and JSON field

The interface is available in Indonesian: `antguard scan --lang id`.
