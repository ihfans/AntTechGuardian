<div align="center">
  <img src="assets/logo/AntTechGuardian-512.webp" alt="AntTechGuardian logo" width="180">
  <h1>AntTechGuardian</h1>
  <p><strong>Discover. Understand. Secure.</strong></p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0"></a>
    <a href="go.mod"><img src="https://img.shields.io/badge/go-1.26%2B-00ADD8.svg?logo=go&amp;logoColor=white" alt="Go 1.26+"></a>
    <img src="https://img.shields.io/badge/status-pre--alpha-orange.svg" alt="Status: pre-alpha">
    <a href="https://sumberdev.com"><img src="https://img.shields.io/badge/by-sumberdev-0A7B83.svg" alt="by:sumberdev"></a>
  </p>
</div>

<p align="center">

English | [Bahasa Indonesia](README.id.md)

</p>

AntTechGuardian is an open-source **software supply chain security** tool: a **software composition analysis (SCA)** and **vulnerability scanner** for open-source dependencies, designed around explainable findings. It aims to match dependencies against **CVE** and OSV advisories, prioritise them with **CISA KEV** and EPSS context, detect **malicious packages**, harden **GitHub Actions security** and CI/CD pipelines, and produce and consume **SBOM** and VEX documents. It is **local-first**: a single Go binary (`antguard`) with no telemetry and no account.

> **Status: pre-alpha.** There is no usable release yet. The repository currently contains the project skeleton, design documents and the build/test tooling only. The capabilities described below are goals, not features you can use today. Nothing here should be relied on for security decisions.

## What works today

- `antguard version` (text or `--output json`), `antguard completion` and `antguard help`.
- `antguard scan` for npm: `package-lock.json` and `npm-shrinkwrap.json` (lockfile versions 1-3, workspaces) and, without a lockfile, the direct dependencies of `package.json` (unresolved, low confidence).
- pnpm: `pnpm-lock.yaml` (lockfileVersion 5.4, 6.0 and 9.0), including workspaces, peer dependency variants, aliases and git or tarball dependencies.
- Bun: `bun.lock` (lockfileVersion 0 to 3), including workspaces, nested copies, aliases and git, GitHub or tarball dependencies; the binary `bun.lockb` is reported as unsupported.
- Yarn: `yarn.lock` in the Yarn 1 format and the Yarn 2 to 4 format (`__metadata.version` 4 to 10), including workspaces, `resolutions`, catalogs, aliases, patches and git or tarball dependencies; the project's `package.json` files give the direct dependencies and their dev, optional and peer scopes.
- Python: `requirements*.txt` and other common names of pip requirements files such as `requirements/prod.txt`, `requirements.in` and `deps/prod.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`, `pylock.toml`, the PyPI packages of `pixi.lock`, the dependencies in the files of Hatch, Pixi, Rye and tox, and `pyproject.toml` and `setup.cfg` without a lockfile, with direct/transitive and dev/prod information; unpinned requirements are reported with low confidence, never given a guessed version.
- Container images: base images and other image references in `Dockerfile`, `Containerfile` and Compose files (registry, repository, tag and digest, multi-stage builds, `ARG` defaults); references that depend on build arguments or environment variables are reported as unresolved. Image contents are not scanned yet.
- GitHub Actions: the actions and reusable workflows used by `.github/workflows` and composite `action.yml` files, with the line and the kind of ref (full commit SHA, or a name that can move), and the images of jobs, services and Docker actions. An action used by a complete version (`v45.0.7`) is compared with its advisories; one pinned to a commit or to a moving name is listed as not checked when advisories exist for it.
- Rust: `Cargo.lock` (versions 1-4) and `Cargo.toml`, with workspaces, direct/transitive and dev/prod information; a `Cargo.toml` without a lockfile is reported as unresolved requirements, never given a guessed version.
- Layered configuration (`.antguard.yaml`, `ANTGUARD_*` environment variables, flags), stable exit codes 0/1/2/3, and an English and Bahasa Indonesia interface (`--lang`).
- `antguard scan` parses Go modules (`go.mod`, `go.sum`).
- Lockfile integrity: `antguard scan` reports packages that a lockfile takes from an unknown host, from git, over plain HTTP, without a hash or from the URL of another package, and lists what a format does not record.
- Dependency confusion: `antguard scan` reports packages declared as internal in `.antguard.yaml` that a file takes from, or also looks up in, a public registry (npm, PyPI, crates.io).
- CI hardening: `antguard scan` checks GitHub Actions workflows for unpinned actions, pull request code run with access to secrets, missing token permissions and script injection (rules `AG-CI-001` to `AG-CI-005`), and lists what the files alone cannot show.
- Vulnerability matching: `antguard scan` compares every package with a known version against the OSV advisories in the local database (fill it with `antguard db update --source osv-direct --ecosystem <name>`, optionally also `--source ghsa` for GitHub's own copy), merges records of the same vulnerability through their aliases and explains each finding with its evidence. A missing or stale database and advisories that cannot be evaluated fail closed (exit code 3).
- `antguard explain <id>` explains how an advisory (CVE, GHSA, PYSEC, GO, RUSTSEC or MAL) or a finding concerns the project: evidence, dependency paths, fixed versions, risk context and confidence, and why there is no match when there is none. `antguard why <package>` shows how a package enters the project.
- [Upgrade suggestions](docs/cli.md#upgrade-suggestions): the lowest published fixed version that no advisory in the database affects and that passes the release cooldown, with a command that keeps install scripts from running where the package manager allows it, or the reason why there is none.
- [Release cooldown](docs/release-cooldown.md): `antguard scan` fails on package versions published less than `minimum_release_age` ago (default 3 days), using a local release index (Go, PyPI and crates.io so far); versions whose age is unknown are listed as not checked.
- [Policy](docs/policy.md): malicious packages, exploited vulnerabilities (CISA KEV), versions inside the cooldown and findings of high or critical risk fail the scan (exit code 1); lower risk is a warning. The threshold and expiring cooldown exceptions are set in `.antguard.yaml`.
- [Guidance for malicious packages](docs/incident-response.md): since when the version is in the lockfile (from the git history, without running git), which kinds of secrets to rotate and which recorded traces are in the project.
- Build, test, lint and fuzz tooling (`make build test lint fuzz`).

## Roadmap (planned, not implemented)

- Project scanning for Go, npm and PyPI first, then more ecosystems.
- More advisory sources (for example EPSS) and severity ratings.
- A transparent, rule-based risk model using CVSS, CISA KEV and EPSS ([draft](docs/risk-model.md)).
- A signed, TUF-verified offline vulnerability database distributed as an OCI artifact.
- Malicious package detection and software supply chain defences.
- More CI/CD hardening rules (credential persistence, caches, artifacts, self-hosted runners).
- SBOM (CycloneDX, SPDX) and VEX input and output; SARIF and JSON reports.
- Policy expressions, presets and organisation policies.
- English and Bahasa Indonesia user interface.

Priorities and scope may change. Design decisions are recorded in [docs/adr](docs/adr/README.md).

## Building from source

Requires Go 1.26 or newer.

```bash
make build          # builds ./bin/antguard
./bin/antguard version
make test lint      # tests (with -race) and golangci-lint
```

## Documentation

- [Command-line reference](docs/cli.md) ([Bahasa Indonesia](docs/cli.id.md)): global flags, configuration, exit codes and shell completion.
- [Attribution notice](docs/attribution.md) ([Bahasa Indonesia](docs/attribution.id.md)): where `by:sumberdev` appears and how new outputs must include it.
- [JSON report format](api/README.md) with its JSON Schema
- [Threat model](docs/threat-model.md)
- [Network behaviour](docs/network.md): the current binary makes no network connections.
- [Risk model (draft)](docs/risk-model.md)
- [Accuracy benchmark](docs/benchmarks/phase1.md): what `antguard` finds, misses and leaves open on a labelled corpus and on 25 public repositories.
- [Architecture decision records](docs/adr/README.md)
- [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md), [Governance](GOVERNANCE.md)

## License

AntTechGuardian is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE), with [additional terms under Section 7(b)](LICENSE-ADDITIONAL-TERMS.md) (draft, pending legal review). The intended commercial licensing model is described in [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md) (draft; no commercial agreement has been published yet). The report formats in [`api/`](api/README.md) are licensed under [Apache-2.0](api/LICENSE).

[by:sumberdev](https://sumberdev.com)
