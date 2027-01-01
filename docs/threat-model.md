# Threat model

This document describes what AntTechGuardian defends against, the assumptions it makes, and the controls it requires. It covers the whole planned product; each control is marked with its current state.

> **Project status: pre-alpha.** Today the `antguard` binary prints build information, inventories the manifests and lockfiles of a project (`antguard scan`) and can download OSV and GitHub advisory data and the CISA KEV catalog into a local database (`antguard db update --source osv-direct` / `--source ghsa` / `--source cisa-kev`); it parses Go, npm and Python dependency files and matches them against the local OSV data. Most controls below are design requirements that new code must meet, not features that already exist. "Implemented" is only used for things that are in the repository now.

## 1. Core assumption

**Any repository, file, image or feed being scanned may be hostile.** A scanner is run by developers and CI systems that hold credentials, on code written by strangers. The scanner itself is therefore an attractive target, and it must never become the way an attacker gets code execution, data, or a false "clean" result.

## 2. Assets

| Asset | Why it matters |
| --- | --- |
| The user's machine and CI runner | Holds source code, credentials, signing keys. |
| Scan results | Decide whether a build ships; a false "clean" result is a security failure. |
| The vulnerability database | If tampered with, every user is silently blind to selected vulnerabilities. Most critical asset. |
| AntTechGuardian release artifacts | A compromised release would attack every user. |
| Server data (planned self-hosted server) | A map of every known weakness in an organisation. |
| Sensitive local data (proxy logs, CI egress reports, asset inventories) | Reveal internal packages, pipeline behaviour and infrastructure. |

## 3. Threats

### 3.1 Hostile input during scanning

| Threat | Required control | State |
| --- | --- | --- |
| Malicious manifests or lockfiles crafted to crash or exhaust the parser | Size limits per file, depth and count limits, context timeouts, fuzzing of every parser | Implemented for the scan walk and the file system handed to parsers: 64 MiB per file (also enforced while reading), 64 directory levels, one million entries, a timeout per parsed file, panics in a parser contained as a parse error, bounded parallelism. Fuzzing of every parser: planned with the parsers (path classification is fuzzed; harness: `make fuzz`). YAML lockfiles (`pnpm-lock.yaml`, `yarn.lock` of Yarn 2 and later) are limited to 32 MiB and rejected when they use anchors, aliases, tags or merge keys, so alias expansion cannot exhaust memory. Bun lockfiles (`bun.lock`) are limited to 32 MiB and 32 levels of JSON nesting |
| Path traversal and symlink attacks (reading outside the project, writing outside the workspace) | Resolve and confine paths to the scan root, do not follow symlinks out of it, never write outside allowed directories | Implemented for `antguard scan`: every read goes through an `os.Root` handle on the target, so `../` and absolute links cannot escape; symbolic links are never followed (not even inside the target) and a link named like a lockfile is reported as an unsupported file; named pipes and devices are never opened; parsers only receive a read-only file system with these checks; the scan writes nothing. Archive extraction: planned |
| Hiding dependencies from the scanner to get a false "clean" result (unsupported or malformed files, a lockfile behind a symbolic link, very deep nesting) | Fail-closed coverage: every well-known manifest or lockfile is reported as scanned, unsupported or failed; unsupported files, parse errors and walk limits exit with code `3`. `--allow-partial` accepts unsupported files and walk limits, which the report shows prominently, but never parse errors. An unsupported file can be accepted only by exact path in the configuration file, with a reason and an expiry of at most 90 days; it stays listed in the report, and parse errors cannot be accepted this way. A file or directory can be excluded under the same conditions; patterns and the whole project are rejected, the report names every manifest and lockfile left out and never calls the coverage complete, and a scan with nothing left to read exits with code `3`. A pull request can still add such an entry to `.antguard.yaml`: reading the configuration from the base branch is planned | Implemented (`antguard scan`) |
| A malicious version published moments ago, before any advisory exists | Release cooldown: versions younger than `minimum_release_age` fail the scan; versions of unknown age are shown as not checked; an emergency fix is exempt only with verified provenance ([ADR-0022](adr/0022-release-cooldown.md)) | Partly implemented (`antguard scan`): only ecosystems with a release index are covered, and because signatures of attestations are not verified, the exemption is never granted: what a registry says about provenance is only shown ([ADR-0069](adr/0069-provenance-claims.md)). A pull request can lower the setting in `.antguard.yaml` |
| Lockfile injection: a known name and version that is downloaded from another host, from git, without encryption, without a hash, from the URL of another package or as an alias that the project does not declare | Compare every recorded source with the configured registries and with the package it is recorded for, using a strict URL parser; compare aliases with the manifests of the project; report what a format does not record instead of passing it; never let the settings files of npm, pnpm, Yarn or Bun widen trust, only report the registries they name; never print credentials from URLs | Implemented (`antguard scan`, rules `AG-LOCK-001` to `AG-LOCK-006`, [ADR-0023](adr/0023-lockfile-integrity.md), [ADR-0053](adr/0053-packages-under-another-name.md)). Not detected: a wrong hash. Listed as not checkable: an alias that a published package could have declared. A pull request can still add a registry to `.antguard.yaml`: reading the configuration from the base branch is planned |
| Dependency confusion: a public package with the name of an internal one | Compare the declared internal names (`internal_packages`) with the registry each file records or searches; list entries whose registry is not recorded instead of passing them; reject patterns that are too broad or can never match | Implemented (`antguard scan`, rules `AG-DEPCONF-001` and `AG-DEPCONF-002`, [ADR-0027](adr/0027-dependency-confusion.md)). Not detected: a private registry that passes on public packages, index settings outside the scanned files. A pull request can still remove a declaration from `.antguard.yaml` or add an exception for one version, which the report lists ([ADR-0032](adr/0032-dependency-confusion-exceptions.md)) |
| Vulnerable or malicious package hidden by its source: a registry is wrongly declared as a mirror, or a lookalike URL passes for one | Accept declarations (`public_mirrors`) only from the configuration of antguard, never from `.npmrc` or other files that package managers read; compare host, port and path strictly and require https; keep the lockfile and dependency confusion rules in force for mirrors; list every declaration in the report | Implemented (`antguard scan`, [ADR-0045](adr/0045-declared-public-mirrors.md)). Not detected: a declared mirror that serves other content than the public registry. A pull request can add a declaration to `.antguard.yaml`; the report shows it |
| Pipeline takeover through the workflows of the project: moved action tags, privileged builds of pull requests, script injection, a token with too many permissions | Check the workflow files without running them; mark what the file does not settle as possible and list what cannot be checked; bound the work per file and fail closed above it | Implemented for GitHub Actions (`antguard scan`, rules `AG-CI-001` to `AG-CI-005`, [ADR-0035](adr/0035-ci-hardening-rules.md), [ADR-0048](adr/0048-checkout-after-a-comment.md)). Not detected: impostor commits (listed as not checked), poisoned caches and artifacts. A pull request can exclude a workflow from the scan; the report shows it |
| Terminal escape sequences in file names or parser errors | Print untrusted names quoted, strip control characters from diagnostics | Implemented (`antguard scan`). `antguard explain` and `antguard why` also print advisory text and escape every non-printable character (control, ANSI, bidirectional, zero-width) in text and JSON output |
| Archive bombs and huge files (zip/tar/gzip, container layers) | Limit extracted size, file count and compression ratio | Implemented for OSV export archives (download size, per-record size, total size, entry count, compression ratio, flat entry names; nothing is extracted to disk). Planned for scanned archives and images |
| Code execution through the project | Never run project code or package manager install scripts during a normal scan | Implemented for `antguard scan`: it starts no processes. Remains a design rule for every parser |
| Code execution, false dates or reads of other repositories through a crafted `.git` directory or file | Read the history without running git; never read its hooks, attributes or alternates, and of its config only `core.worktree`; follow a `.git` file only when the directory it names points back; limit objects, commits and time; report what cannot be determined as unknown | Implemented (`antguard scan` and `antguard explain`, [ADR-0028](adr/0028-compromise-guidance.md), [ADR-0049](adr/0049-worktrees-and-submodules.md)). A path in a `.git` file is looked up before it is proven, which can make an automounter of the system contact a server. Commit dates can still be forged by whoever wrote the commit, and the output names git as their source |
| Command injection | Avoid running external processes; where unavoidable (for example an explicit `fix` mode), pass arguments as a list, never through a shell | Planned (no command runs external processes today) |
| A suggested command that does something else when it is pasted, through a crafted package name, version or manifest | Use names and versions only when they consist of harmless characters, never escape them; no command otherwise | Implemented (`antguard scan` and `antguard explain`, [ADR-0042](adr/0042-upgrade-suggestions.md)). The command itself runs a package manager, which reads the configuration of the project |
| Untrusted container images | Read layers as data only, with the same limits as archives | Planned |
| Malicious plugins | Signed plugins, sandbox preferred (see [ADR-0004](adr/0004-plugin-system-direction.md)) | Planned |
| Malicious IDE extensions, MCP server configs, ML model files | Static analysis only; model files are parsed as opcodes and never loaded or deserialised | Planned |
| Manipulated third-party scanner exports (XML/JSON from Nmap, Nikto, Amass, nuclei) | Strict parsers, no external entity expansion, size limits, unknown format is an error | Planned |
| Prompt injection against an optional AI assistant | Treat scanned content as data; assistant output never triggers actions on its own | Planned |

### 3.2 Advisory data and database updates

| Threat | Required control | State |
| --- | --- | --- |
| Tampered database in transit or at rest | Verify signatures before use; HTTPS for all remote sources | Partly implemented: `db update --source osv-direct` uses HTTPS only (TLS 1.2+, verified certificates, HTTPS-only redirects) and checks the CRC32C/MD5 checksums reported by the storage service. These protect against transport errors and network attackers without a trusted certificate, not against a compromised source; the output states that the data is not signed. `db update --source cisa-kev` uses the same HTTPS client rules; CISA publishes no checksum, so HTTPS is the only protection and the output says so. `db update --source ghsa` / `ghsa-malware` also rely on HTTPS alone, follow redirects only on the same host and never unpack the archive to disk ([ADR-0031](adr/0031-github-advisory-database.md)). `db update --source release-index` (Go module index, PyPI changelog, crates.io database dump) uses the same rules with HTTPS as the only protection, and rejects feeds whose times go backwards, whose serials do not grow or that date a release in the future ([ADR-0021](adr/0021-release-index.md)); a crates.io version published after the dump was made is reported as unknown, not as old ([ADR-0025](adr/0025-crates-io-release-index.md)). Signatures are planned ([ADR-0002](adr/0002-tuf-and-db-distribution.md)) |
| Manipulated offline bundle: false data, SQL hidden in the database, links or paths that leave the directory, a decompression bomb | Verify a signature before use; treat the file as hostile until every check passed; never damage the current database | Partly implemented (`antguard db import`, [ADR-0067](adr/0067-offline-database-bundle.md)): only two known regular files are accepted and no name in the archive is used as a path; the unpacked size is bounded before writing; the schema must equal the one antguard creates, so there are no foreign triggers, views or expressions; integrity and constraints are checked; the database is replaced atomically at the end. **Not signed:** false data and false fetch times are not detected unless the user compares the SHA-256 over another channel (`--sha256`). Bundles with signed metadata are refused until they can be verified |
| Rollback (serving an old but validly signed database) | TUF metadata; the client refuses a database version lower than one already used | Planned for the database. Implemented for the CISA KEV catalog (a catalog whose `dateReleased` is older than the stored one is refused, [ADR-0016](adr/0016-cisa-kev-provider.md)) and the GitHub Advisory Database archive (by commit time, [ADR-0031](adr/0031-github-advisory-database.md)), without a signature. `antguard db import` refuses a bundle in which any source is older than in the current database, unless `--allow-older` is given |
| Freeze (withholding updates so new CVEs are never seen) | Short-lived TUF timestamp metadata (for example 24 hours); stale data is reported | Planned |
| Compromise of one signing key | TUF roles with offline, threshold-signed root keys; online keys short-lived and rotatable | Planned |
| Compromise of the database build pipeline (silently dropping advisories) | Separate signing identity, isolated runners, no long-lived secrets, transparency log entries for every build, automatic block and two-maintainer review when advisories disappear without an upstream withdrawal record, user-side cross-check by rebuilding from original sources | Planned |
| Poisoned upstream advisory feeds | Validate advisory IDs and schema, record provenance per source, keep multiple sources | Partly implemented: OSV records are validated (IDs, timestamps, ranges, package URLs); a malformed record is skipped and counted, never stored partially; the original record, source URL, fetch time and data license are stored with every advisory. The CISA KEV catalog is validated as a whole (schema fields, count, unique CVE IDs, dates, ransomware flag, duplicate JSON keys) and rejected entirely on any violation. KEV text fields are stored as published and must be escaped by every report that prints them |
| Corrupted local database | Integrity checks on open; refuse to use a database that fails them | Implemented: a corrupt or unsupported file fails with `DB_UNVERIFIED`/`DB_MISSING` (exit 3). Updates work on a copy that must pass `PRAGMA integrity_check` before it atomically replaces the file, so a failed or interrupted update never damages the database in use |
| Missing data treated as "no risk" | Missing inputs produce `Unknown`, never `Low` ([risk model](risk-model.md)) | Planned |

### 3.3 Policy and CI

| Threat | Required control | State |
| --- | --- | --- |
| Policy weakened in the same pull request it is supposed to check | Malware and KEV findings cannot be relaxed; exceptions need one exact version, a reason and an expiry; the report shows the threshold and every exception ([ADR-0026](adr/0026-built-in-policy.md)). Planned: read policy from the base branch in CI, organisation-level enforced policies | Partial |
| Forged scan results uploaded to a server | Per-project, write-only upload tokens; signed attestations that prove origin only; the server recomputes findings from the SBOM itself | Planned |

### 3.4 Network

| Threat | Required control | State |
| --- | --- | --- |
| Hidden or unexpected network traffic | No telemetry; every outbound connection documented in [network.md](network.md); offline mode | Implemented for the current binary: the only connections are those of `antguard db update`, `antguard db build` and `antguard scan --registry-lookup`, which is off by default, documented in [network.md](network.md). Air-gapped mode refuses them |
| Leaking project identity or package lists to third parties | Database downloads carry no project data; features that send package names are off by default | Implemented for `db update`: requests name an ecosystem (OSV), a time or serial number (release index) or nothing at all (KEV) and carry a generic `antguard/<version>` User-Agent |
| Oversized or malicious responses from remote services | Response size limits, timeouts, schema validation | Implemented for the OSV exports and the CISA KEV feed (see [network.md](network.md) for the limits) |
| SSRF through webhooks (planned server) | Block internal and cloud metadata addresses by default; HMAC-signed payloads | Planned |

### 3.5 Planned network-facing components

| Component | Main threat | Required control |
| --- | --- | --- |
| Registry firewall (pull-through proxy) | Bypassed or compromised proxy serves malicious packages to a whole organisation | Verify tarball integrity against upstream hashes and lockfiles, content-addressed cache, never modify package contents, client authentication, TLS, append-only audit log, refuse redirects to hosts outside the configured upstream |
| CI egress guard | Runs with elevated rights on the runner | Minimal code, audited separately, rules read from the base branch only, audit mode before block mode |
| Self-hosted server | High-value target | Authentication and authorisation on every endpoint, RBAC, rate limiting, CSRF protection, strict security headers, encryption at rest, encrypted backups, append-only audit log, MFA, short sessions |
| Exposure module | Misuse for reconnaissance against third parties | Import only, no active scanning, explicit scope statement required |
| Optional deception features (canary secrets, decoy endpoints) | Harming legitimate users or attacking back | Off by default, passive content only on the user's own infrastructure, no hack-back, decoy data is always fake, run decoys on a separate instance |

### 3.6 AntTechGuardian's own supply chain

A compromised release of a security scanner is one of the worst outcomes for its users. Required controls:

- Immutable releases (tags cannot be force-pushed).
- All artifacts signed with Sigstore cosign (keyless) and SLSA provenance (target: Build Level 3).
- Branch protection, two-person review for releases, MFA for all maintainers, short-lived CI credentials (OIDC), no long-lived personal access tokens.
- All GitHub Actions used by the project pinned to a commit SHA.
- User documentation recommends pinning actions by SHA and verifying binary signatures.
- An incident response plan for a compromised release (revocation and user notification).
- A small, reviewed dependency set; every dependency must have an AGPL-3.0-compatible license ([ADR-0001](adr/0001-package-extraction-osv-scalibr.md) shows how this affects library choices).

State: planned. The repository currently has no release pipeline.

## 4. Out of scope

- AntTechGuardian is not an anti-ransomware product and does not claim that a scan proves software is safe.
- An installed dependency is never claimed to be exploitable just because it is present.
- A compromised developer machine or CI runner that already controls the scanner process cannot be defended against by the scanner itself.
- Reachability "not demonstrated" does not mean "safe".

## 5. Reporting security issues

See [SECURITY.md](../SECURITY.md).
