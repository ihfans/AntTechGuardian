# Network behaviour

English | [Bahasa Indonesia](network.id.md)

AntTechGuardian is local-first. This page lists every outbound network connection of the `antguard` binary, what it sends, and how to work without a network. Any change to network behaviour must update this page in the same pull request.

## In short

- **By default only `antguard db update` and `antguard db build` use the network,** and only while they run. `db build` contacts the hosts of the sources `osv-direct` and `cisa-kev`. `scan`, `explain`, `why`, `db status`, `db export`, `db import`, `version`, `completion` and `help` work offline.
- **By default nothing about your project is sent:** no code, package names, file names or identifiers. No account, token or cookie is used.
- **One option changes that:** `antguard scan --registry-lookup` sends names of public packages to the npm registry, and for a few versions asks npm or PyPI about their provenance. It is off until you turn it on, and the scanned project cannot do that. See [registry lookups](#registry-lookups).
- **No telemetry,** no update check, no analytics, no crash reports. None is planned.

What the servers can see is what every web server sees: your IP address, the time, the version of `antguard` (header `User-Agent: antguard/<version>`), and the file that was requested. With `osv-direct` the file names show which ecosystems you use, for example `npm`.

## Connections

All connections use HTTPS on port 443. Allow these hosts in a firewall, depending on the sources you use:

| `--source` | Host | Request |
| --- | --- | --- |
| `osv-direct` | `storage.googleapis.com` | `GET /osv-vulnerabilities/ecosystems.txt` once, to check the names you gave; then `GET /osv-vulnerabilities/<ECOSYSTEM>/all.zip` for every `--ecosystem` |
| `ghsa` | `codeload.github.com` | `GET /github/advisory-database/tar.gz/refs/heads/main` once |
| `ghsa-malware` | `api.github.com` | `GET /advisories?type=malware&...` with a change time and page position, 100 advisories per request, at most 50 requests |
| `cisa-kev` | `www.cisa.gov` | `GET /sites/default/files/feeds/known_exploited_vulnerabilities.json` once |
| `release-index`, `Go` | `index.golang.org` | `GET /index?since=<time>&limit=2000`, repeated until the present |
| `release-index`, `PyPI` | `pypi.org` | `POST /pypi`, the XML-RPC calls `changelog_last_serial` and `changelog_since_serial(<serial>)` |
| `release-index`, `crates.io` | `static.crates.io`, which redirects to a CDN host such as `cloudfront-static.crates.io` | `GET /db-dump.zip` with a `Range` header: 7 requests for a new dump, 3 for a known one |

Besides the URL and the `User-Agent`, a request carries only the headers that the protocol needs: `If-None-Match` or `If-Modified-Since` with the values of the previous download, so that unchanged data is not sent again, `Accept`, `Range`, and for the GitHub API its version. A GitHub token in the environment or of the `gh` tool is never read.

### Amount of data

| Source | Typical, December 2026 | Limits |
| --- | --- | --- |
| `osv-direct` | npm 215 MiB, PyPI 37 MiB, Go 13 MiB, crates.io 4 MiB, GitHub Actions 0.1 MiB; nothing when unchanged | 2 GiB per archive, 16 GiB uncompressed, 2,000,000 records of at most 16 MiB, compression ratio of large records 200 |
| `ghsa` | 152 MiB; nothing when unchanged | 1 GiB, 16 GiB uncompressed, 10,000,000 entries, 16 MiB per advisory |
| `ghsa-malware` | about 10 requests the first time (the last 14 days), then only changes. GitHub allows 60 requests per hour and address without an account | 64 MiB per response |
| `cisa-kev` | 2 MiB; nothing when unchanged | 64 MiB |
| `release-index`, `Go` | about 7,000 requests for 30 days, a quarter of that for the default 7 days; then only new entries | 16 MiB per response, 64 KiB per line |
| `release-index`, `PyPI` | about 25 small requests to find the start, then one per 50,000 events | 256 MiB and 1,000,000 events per response |
| `release-index`, `crates.io` | about 1.8 GiB for every new daily dump, 64 KiB when unchanged | 16 GiB archive, 32 GiB per uncompressed file, 30,000,000 versions, 5,000,000 crates |

The archives of `osv-direct` and `ghsa` are written to a temporary file next to the database and deleted afterwards. Everything else is processed in memory or as a stream.

### Rules for every connection

| | |
| --- | --- |
| Encryption | TLS 1.2 or later with certificate verification. Other URLs, also in redirects, are refused. At most 5 redirects; `ghsa` and `ghsa-malware` follow them only on the same host |
| Retries | Network errors, incomplete responses and the statuses 408, 429 and 5xx: up to 3 times, after 1, 2 and 4 seconds or the server's `Retry-After` (at most 1 minute). An exhausted GitHub quota is not retried. A crates.io download continues where it stopped, at most 20 times per file |
| Timeouts | 15 seconds for the TLS handshake, 1 minute until the response starts. For one download, 30 minutes (`osv-direct`, `ghsa`) or 5 minutes (`cisa-kev`). Ctrl+C stops at once |
| Failure | Exit code `3` with `DB_UPDATE_FAILED`. The existing database stays as it was. Exception: when the GitHub quota ends a `ghsa-malware` run halfway, what was read is stored and counts as current only up to that point |
| Concurrency | The update locks `<database>.lock` before its first request. A second update of the same database fails before it contacts the network |

### Integrity

**None of these sources is signed.** You rely on HTTPS and on the operator of the source, and there is no protection against an old copy being served, except where noted. `db update` says so in its output. A signed distribution is planned ([ADR-0002](adr/0002-tuf-and-db-distribution.md)). What is checked in addition:

- `osv-direct`: the CRC32C and MD5 checksums that the storage service reports.
- `ghsa`: length and CRC-32 of the archive. An archive that is older than the stored one, or dated in the future, is refused.
- `cisa-kev`: the published schema. A catalog that is older than the stored one is refused.
- `release-index`: times that go backwards, serial numbers that do not grow and releases in the future are refused; for crates.io also the sizes and CRC-32 values in the archive.

These checks find damage and mistakes, not a compromised source.

### Proxies and certificates

antguard uses the proxy in `HTTPS_PROXY`, except for hosts in `NO_PROXY`. If the proxy replaces certificates, its certificate authority must be trusted by the operating system; on Linux, `SSL_CERT_FILE` or `SSL_CERT_DIR` can name it. Certificate verification cannot be turned off.

## Registry lookups

`antguard scan --registry-lookup`, or `ANTGUARD_REGISTRY_LOOKUP=true`, asks the public npm registry when the npm packages of the project were published, because there is no [release index](cli.md#release-index) for npm. The [release cooldown](release-cooldown.md) then covers npm. It also asks npm and PyPI for the provenance of versions that are too new but fix an exploited (CISA KEV) or critical vulnerability. Without the option the scan makes no request.

| Host | Request | What it reveals |
| --- | --- | --- |
| `registry.npmjs.org` | `GET /<package>`, once per package name, with `Accept` and `Accept-Encoding: gzip`. Not made when the database has a release index for npm | The **name** of the package, not its version. Together the requests show which public npm packages the project uses, with your IP address and the time |
| `registry.npmjs.org` | `GET /-/npm/v1/attestations/<package>@<version>`, only for versions that are too new and fix such a vulnerability | The **name and version** of the package |
| `pypi.org` | `GET /integrity/<package>/<version>/<file>/provenance`, only for such versions, once for each file in the lockfile until one does not fit | The **name and version** of the package and the **names of its published files** |

**What is never sent:** hashes, names or content of your own files, the name of your project, credentials of any kind. Settings of npm on your machine are not read.

**Which names are never sent.** This holds for all three requests. A name is only sent when the scanned files show that the package comes from the public registry. One reason against it, in any file and for any version, is enough:

| The package | Reason in the report |
| --- | --- |
| is declared under [`internal_packages`](cli.md#dependency-confusion) | `internal_package` |
| comes from another registry, a mirror (also a declared or a public one), git, a file or a URL | `other_registry` |
| has a scope for which a [settings file](cli.md#lockfile-integrity) of npm, pnpm, Yarn or Bun in the project names another registry, or that file names another one for all packages, or cannot be read | `other_registry` |
| is in a file that does not record where packages come from, such as `pnpm-lock.yaml`, `bun.lock` and the `yarn.lock` of Yarn 2 and later | `registry_not_recorded` |

If all npm packages of the project come from the public registry, say so with `registries: {npm: ["https://registry.npmjs.org"]}` in `.antguard.yaml`. Names of the last row are then sent too. The same holds for PyPI: `poetry.lock` and `pdm.lock` can leave the index out, and `registries: {pypi: ["https://pypi.org/simple"]}` states it. If a scanned file names another index as well, such names are still not sent.

> **Limit:** antguard does not read your personal `~/.npmrc` or the environment variables of npm. If only those name a private registry, a lockfile can still show the public host. Declare private names under `internal_packages`.

**Who can turn it on.** Only the flag and the environment variable. The key `registry_lookup` in `.antguard.yaml` has no effect and causes a warning, because that file is usually part of the scanned project. Air-gapped mode refuses the option with exit code `2` before any request. Other commands never look anything up. The report has a line for each kind of lookup that says how much was sent.

**Limits.** At most 5,000 package names, 8 at a time, 5 minutes and 1 GiB for one scan; 32 MiB per response, 128 MiB after decompression, 1 minute per attempt and at most 3 attempts. Redirects to other hosts are refused. After 5 failures in a row the registry is not asked again. Most responses have 3 to 50 KiB, those of packages with thousands of versions 1 to 3 MiB. Whatever fails or is left out is reported as not checked and does not change the exit code. For provenance: 300 requests and 2 minutes for one scan, 100 files per version, 4 MiB per response.

**Stored answers.** Publication times are kept in `npm-release-times.json` next to the database, readable for your user only, so that a package version is asked about once. They do not expire: npm never allows a version number to be used again. Missing versions are not stored. The file lists package names; you can delete it at any time.

Answers about provenance are not stored.

The registry does not sign publication times. You rely on HTTPS and on the npm registry. Attestations are signed, but antguard does not verify the signatures yet: what they say is shown as a claim and [never exempts a version](release-cooldown.md#emergency-exemption).

## Working without a network

A scan needs no network, only a database. To make sure that nothing connects, turn on **air-gapped mode**: `--airgapped`, `db.mode: airgapped` or `ANTGUARD_DB_MODE=airgapped`, together with a `db.max_age`. Then `db update`, `db build` and registry lookups are refused with exit code `2` before any request. An automated test checks that no request arrives. You bring in the database as a file, with `db export` on a connected machine and `db import` on the other: see [offline bundle](cli.md#offline-bundle). The bundle is not signed.

## Check it yourself

Run a scan while the operating system blocks the network. The result is the same:

```bash
# macOS
sandbox-exec -p '(version 1)(allow default)(deny network*)' antguard scan
# Linux
unshare --map-root-user --net antguard scan
```

In the source code, `net/http` is used only below `internal/intelligence` and by test helpers, and no other program is started.

## Not made by antguard

- **Building from source** lets the `go` command download modules, by default from `proxy.golang.org` and `sum.golang.org`, and possibly a Go toolchain.
- **Suggested upgrade commands** such as `npm install` are printed, never run. When you run them, the package manager contacts its registry.
- **Links** in a report are text.

## Principles

These apply to every network feature, also future ones:

- No telemetry, no background tracking, no account required.
- No source code is ever uploaded by default.
- HTTPS only for remote intelligence sources; responses are size-limited, time-limited and validated.
- Database downloads never include the user's project identity or package list.
- Any feature that sends package names to a third party is **off by default** and must be enabled explicitly.
- Air-gapped mode guarantees that no database network access happens. A `doctor --network` check that shows what the tool would contact is planned.
- Local processing, advisory database synchronisation, and optional external integrations are kept clearly separate.

## Planned connections

None of the following exists yet. They are listed so that users and reviewers know what to expect and can hold the project to it. Hosts may change before release; this table will be updated when each feature lands. (Downloading the OSV exports, the GitHub Advisory Database, the CISA KEV catalog and the release feeds directly is implemented, see above.)

| Purpose | Destination (planned) | Data sent | Default |
| --- | --- | --- | --- |
| Vulnerability database download and update verification | OCI registry hosting the signed database (for example `ghcr.io`) and its TUF metadata, see [ADR-0002](adr/0002-tuf-and-db-distribution.md) | Standard HTTPS/OCI requests; no project or package data | On when the user runs a scan or `db update`; disabled with `--airgapped` |
| More sources for a locally built database (`antguard db build`) | FIRST EPSS data, NVD and other public advisory sources | Requests for bulk public data only; no project data | Only when the user runs this command |
| Container image scanning from a registry | The registry the user names | Image reference and the user's registry credentials (if configured) | Only when the user scans a remote image |
| Third-party canary services | The service the user configures | Canary identifiers | **Off**, explicit opt-in |
| Uploading results to a self-hosted AntTechGuardian server | The server URL the user configures | Scan results / SBOM for that project | **Off**, explicit configuration |
| Webhooks and integrations | Endpoints the user configures | Findings or alerts | **Off**, explicit configuration |

Network-facing components that receive connections (registry proxy, self-hosted server, canary endpoint) are also planned; their listening behaviour will be documented here when they exist.

## Sensitive local data

Registry proxy access logs, CI egress reports and asset inventories (all planned) are stored locally only, with configurable retention, and are never sent anywhere by AntTechGuardian.
