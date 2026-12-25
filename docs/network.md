# Network behaviour

AntTechGuardian is local-first. This document lists every outbound network connection the `antguard` binary makes. Any change to network behaviour must update this file in the same pull request.

## Current state

`antguard` makes outbound connections in exactly one situation: when you run `antguard db update` (with `--source osv-direct`, `ghsa`, `ghsa-malware`, `cisa-kev` or `release-index`) outside air-gapped mode. Every other command (`scan`, `version`, `db status`, `completion`, `help`) works entirely offline; checking the freshness of the database reads only the local file. There is no telemetry, no update check, no analytics and no crash reporting, and none is planned.

### `antguard db update --source osv-direct`

| | |
| --- | --- |
| When | Only while `antguard db update --source osv-direct` runs. Nothing runs in the background and nothing is scheduled. |
| Host | `storage.googleapis.com` (HTTPS, port 443): the public OSV.dev export bucket `osv-vulnerabilities`, documented at <https://google.github.io/osv.dev/data/#data-dumps>. Standard proxy environment variables (`HTTPS_PROXY`, `NO_PROXY`) are honoured. |
| Requests | `GET https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt` once per run, to check the ecosystem names you gave; then `GET https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip` once for every `--ecosystem`. Failed requests and truncated responses are retried up to 3 times with exponential backoff (1 s, 2 s, 4 s, or the server's `Retry-After`, at most 1 minute). |
| Data sent | Only what any HTTP client sends: the URL above (which names the ecosystem, never a package), a `User-Agent: antguard/<version>` header, and `If-None-Match` with the ETag of the previous download of that export so an unchanged export is not downloaded again. No project data, package names, file paths, identifiers, cookies or credentials. |
| Data received | `ecosystems.txt` (at most 1 MiB) and one zip archive per ecosystem (at most 2 GiB; each record at most 16 MiB, at most 2,000,000 records and 16 GiB uncompressed per archive, compression ratio of large records at most 200). Archives are written to a temporary file next to the database and deleted afterwards. |
| Integrity | HTTPS with certificate verification (TLS 1.2 or later), plus the `x-goog-hash` CRC32C and MD5 checksums the storage service reports for the file. Redirects are only followed to HTTPS URLs. This mode has **no signature, rollback or freeze protection**; the output says so. The signed database distribution ([ADR-0002](adr/0002-tuf-and-db-distribution.md)) is not available yet. |
| Timeouts | 15 s TLS handshake, 1 minute until response headers, 30 minutes for one complete download. Ctrl+C stops the download immediately. |
| Failure | If a source cannot be reached, answers with an error or serves invalid data, the command exits with code `3` and reason `DB_UPDATE_FAILED`, and the existing database is left exactly as it was. |
| Concurrency | The update takes a lock on `<database>.lock` before its first request. A second update of the same database fails at once, before contacting the network. |

### `antguard db update --source ghsa`

| | |
| --- | --- |
| When | Only while `antguard db update --source ghsa` runs. Nothing runs in the background and nothing is scheduled. |
| Host | `codeload.github.com` (HTTPS, port 443): the public repository [github/advisory-database](https://github.com/github/advisory-database). Standard proxy environment variables are honoured. |
| Requests | One `GET https://codeload.github.com/github/advisory-database/tar.gz/refs/heads/main` per run. Failed requests and truncated responses are retried up to 3 times with exponential backoff (1 s, 2 s, 4 s, or the server's `Retry-After`, at most 1 minute). |
| Data sent | Only what any HTTP client sends: the URL above, `User-Agent: antguard/<version>`, and `If-None-Match` with the ETag of the previous download. No project data, package names, file paths, cookies or credentials. A GitHub token in the environment or of the `gh` tool is never read or sent. |
| Data received | One archive, about 152 MiB (December 2026), at most 1 GiB; at most 16 GiB uncompressed, 10,000,000 entries and 16 MiB per advisory. It is written to a temporary file next to the database and deleted afterwards. Its content is read as a stream and never unpacked to disk; an unsafe path in it rejects the archive. |
| Integrity | HTTPS with certificate verification (TLS 1.2 or later); redirects are only followed on the same host. GitHub publishes no checksum or signature for the archive; the output says so. The length and CRC-32 of the archive are checked, which finds damage, not a compromised source. An archive whose commit is older than the stored one, or dated in the future, is refused. |
| Timeouts | 15 s TLS handshake, 1 minute until response headers, 30 minutes for one complete download. Ctrl+C stops it immediately. |
| Failure | Unreachable host, HTTP error or invalid archive: exit code `3`, reason `DB_UPDATE_FAILED`, and the existing database is left exactly as it was. |
| Concurrency | The same update lock as `osv-direct`, taken before the request. |

### `antguard db update --source ghsa-malware`

| | |
| --- | --- |
| When | Only while `antguard db update --source ghsa-malware` runs. Nothing runs in the background and nothing is scheduled. |
| Host | `api.github.com` (HTTPS, port 443): the public [global security advisories API](https://docs.github.com/en/rest/security-advisories/global-advisories). Standard proxy environment variables are honoured. |
| Requests | `GET https://api.github.com/advisories?type=malware&...` with a change time, 100 advisories per request, at most 50 requests per run. The first run reads the last 14 days (9 requests in December 2026), later runs the changes since the last one. GitHub allows 60 requests per hour and address without an account; when they are used up the update stops early and says so. Other failed requests are retried as above. |
| Data sent | Only what any HTTP client sends: the URL above (which carries a time and a page position, never a package name), `Accept`, `X-GitHub-Api-Version` and `User-Agent: antguard/<version>`. No project data, package names, file paths, cookies or credentials. A GitHub token in the environment or of the `gh` tool is never read or sent. |
| Data received | JSON lists, at most 64 MiB per response, validated before anything is stored. |
| Integrity | HTTPS with certificate verification (TLS 1.2 or later); redirects and links to the next page are only followed on the same host. There is no checksum or signature; the output says so. |
| Timeouts | 15 s TLS handshake, 1 minute until response headers. Ctrl+C stops it immediately. |
| Failure | Unreachable host, HTTP error, invalid response or no request left at the start: exit code `3`, reason `DB_UPDATE_FAILED`, and the existing database is left exactly as it was. When the quota ends a run halfway, what was read is stored and the source counts as current only up to that point. |
| Concurrency | The same update lock as `osv-direct`, taken before the first request. |

### `antguard db update --source cisa-kev`

| | |
| --- | --- |
| When | Only while `antguard db update --source cisa-kev` runs. Nothing runs in the background and nothing is scheduled. |
| Host | `www.cisa.gov` (HTTPS, port 443): the official JSON feed of the CISA Known Exploited Vulnerabilities catalog, linked from <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>. Standard proxy environment variables are honoured. |
| Requests | One `GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` per run. Failed requests and truncated responses are retried up to 3 times with exponential backoff (1 s, 2 s, 4 s, or the server's `Retry-After`, at most 1 minute). |
| Data sent | Only what any HTTP client sends: the URL above, `User-Agent: antguard/<version>`, `Accept: application/json`, and `If-None-Match` / `If-Modified-Since` with the validators of the previous download when a catalog is already stored. No project data, package names, file paths, cookies or credentials. |
| Data received | One JSON document, at most 64 MiB (the catalog is about 2 MiB), read into memory and validated against the published schema before anything is stored. |
| Integrity | HTTPS with certificate verification (TLS 1.2 or later); redirects are only followed to HTTPS URLs. CISA publishes no checksum or signature for the feed, so there is nothing else to verify; the output says so. A catalog older than the stored one (by its `dateReleased`) is refused. |
| Timeouts | 15 s TLS handshake, 1 minute until response headers, 5 minutes for the whole request. Ctrl+C stops it immediately. |
| Failure | Unreachable host, HTTP error, oversized or invalid catalog: exit code `3`, reason `DB_UPDATE_FAILED`, and the existing database is left exactly as it was. |
| Concurrency | The same update lock as `osv-direct`, taken before the request. |

### `antguard db update --source release-index`

| | |
| --- | --- |
| When | Only while `antguard db update --source release-index` runs. Nothing runs in the background and nothing is scheduled. |
| Hosts | `index.golang.org` for `--ecosystem Go` (the Go module index), `pypi.org` for `--ecosystem PyPI` (the PyPI XML-RPC interface), and `static.crates.io` for `--ecosystem crates.io` (the daily database dump, documented at <https://crates.io/data-access>; it redirects to a CDN host such as `cloudfront-static.crates.io`), HTTPS on port 443. Standard proxy environment variables are honoured. |
| Requests | Go: `GET https://index.golang.org/index?since=<time>&limit=2000`, repeated from the start of the window (or the last stored position) until the present; a first run over 30 days makes about 7,000 requests, over the default 7 days about a quarter of that. PyPI: `POST https://pypi.org/pypi` with the XML-RPC calls `changelog_last_serial` once and `changelog_since_serial(<serial>)` per page of about 50,000 events; a first run adds about 25 `changelog_since_serial` probes, each closed after the first event, to find the starting serial. crates.io: `GET https://static.crates.io/db-dump.zip` with a `Range` header, 7 requests for a new dump (the directory of the archive, then `metadata.json`, `data/versions.csv` and `data/crates.csv`, each preceded by its small header) and 3 when the dump is the one already stored, each redirected to the CDN. A download that breaks off or receives nothing for 1 minute is continued where it stopped, at most 20 times per file; if the dump is replaced meanwhile it is started over, at most twice. The crates.io API is not used. Failed requests and truncated responses are retried up to 3 times with exponential backoff (1 s, 2 s, 4 s, or the server's `Retry-After`, at most 1 minute). |
| Data sent | Only what any HTTP client sends: the URLs above (which carry a time, a serial number or nothing specific, never a package name), the XML-RPC call body with the same, and `User-Agent: antguard/<version>`. No project data, package names, file paths, cookies or credentials. |
| Data received | Go: JSON lines of module path, version and time, at most 16 MiB per response and 64 KiB per line. PyPI: XML-RPC responses read with a streaming decoder, at most 256 MiB and 1,000,000 events per response, 4 KiB per value. crates.io: about 1.7 GiB per new dump (December 2026) and about 64 KiB when it is unchanged; at most 16 GiB for the archive, 32 GiB per decompressed file, 30,000,000 versions, 5,000,000 crates, 256 bytes per value that is used and 64 MiB per value that is read over. It is processed as a stream and not written to disk. Everything is validated before it is stored. |
| Integrity | HTTPS with certificate verification (TLS 1.2 or later); redirects are only followed to HTTPS URLs. The feeds carry no signature; the output says so. The files of the crates.io dump are checked against the sizes and CRC-32 values in the archive, and all parts must carry the same ETag; that finds damage, not a compromised source. Times that go backwards, serials that do not grow and releases dated in the future reject the update. |
| Timeouts | 15 s TLS handshake, 1 minute until response headers; bodies are streamed. Ctrl+C stops the update immediately. |
| Failure | Unreachable host, HTTP error or invalid feed: exit code `3`, reason `DB_UPDATE_FAILED`, and the existing database is left exactly as it was. |
| Concurrency | The same update lock as `osv-direct`, taken before the first request. |

### Air-gapped mode

With `--airgapped`, `db.mode: airgapped` in the configuration or `ANTGUARD_DB_MODE=airgapped`, antguard makes **no** network connection for the vulnerability database: `antguard db update` is refused (exit code `2`) before the provider is even created, and there is no online freshness or delta check. The database is copied in as a file, and its age is enforced against the explicit `db.max_age` limit (see [cli.md](cli.md#air-gapped-mode)). An automated test runs `db update` in this mode against a local server and asserts that the server received no request.

You can verify this yourself: `net/http` is only used by `internal/intelligence/osv`, `internal/intelligence/ghsa`, `internal/intelligence/kev`, `internal/intelligence/inet` and `internal/intelligence/releases`, and every other command can be run with networking disabled (for example inside `unshare -n` on Linux or a sandbox with no network).

## Principles

These apply to all future network features:

- No telemetry, no background tracking, no account required.
- No source code is ever uploaded by default.
- HTTPS only for remote intelligence sources; responses are size-limited, time-limited and validated.
- Database downloads never include the user's project identity or package list.
- Any feature that sends package names to a third party is **off by default** and must be enabled explicitly.
- Air-gapped mode (`--airgapped`) guarantees that no database network access happens (implemented, see above). A `doctor --network` check will let users confirm what the tool would contact. (Planned.)
- Local processing, advisory database synchronisation, and optional external integrations are kept clearly separate.

## Planned connections

None of the following exists yet. They are listed so that users and reviewers know what to expect and can hold the project to it. Hosts may change before release; this table will be updated when each feature lands. (Downloading the OSV exports, the GitHub Advisory Database, the CISA KEV catalog and the release feeds directly is implemented, see above.)

| Purpose | Destination (planned) | Data sent | Default |
| --- | --- | --- | --- |
| Vulnerability database download and update verification | OCI registry hosting the signed database (for example `ghcr.io`) and its TUF metadata, see [ADR-0002](adr/0002-tuf-and-db-distribution.md) | Standard HTTPS/OCI requests; no project or package data | On when the user runs a scan or `db update`; disabled with `--airgapped` |
| Building the database locally from original sources (`antguard db build`) | OSV data exports, the GitHub Advisory Database and the CISA KEV catalog (as above), FIRST EPSS data, NVD and other public advisory sources | Requests for bulk public data only; no project data | Only when the user runs this command |
| Registry lookups for release age (cooldown) and provenance | Package registries (for example npm, PyPI) | Package names and versions | **Off**, explicit opt-in |
| Container image scanning from a registry | The registry the user names | Image reference and the user's registry credentials (if configured) | Only when the user scans a remote image |
| Third-party canary services | The service the user configures | Canary identifiers | **Off**, explicit opt-in |
| Uploading results to a self-hosted AntTechGuardian server | The server URL the user configures | Scan results / SBOM for that project | **Off**, explicit configuration |
| Webhooks and integrations | Endpoints the user configures | Findings or alerts | **Off**, explicit configuration |

Network-facing components that receive connections (registry proxy, self-hosted server, canary endpoint) are also planned; their listening behaviour will be documented here when they exist.

## Sensitive local data

Registry proxy access logs, CI egress reports and asset inventories (all planned) are stored locally only, with configurable retention, and are never sent anywhere by AntTechGuardian.
