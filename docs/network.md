# Network behaviour

AntTechGuardian is local-first. This document lists every outbound network connection the `antguard` binary makes. Any change to network behaviour must update this file in the same pull request.

## Current state

**The current `antguard` binary makes no outbound network connections.** It only supports `antguard version`, which prints build information. There is no telemetry, no update check, no analytics and no crash reporting, and none is planned.

You can verify this yourself: the source in `cmd/` and `internal/` does not import `net/http` or open sockets, and the binary can be run with networking disabled (for example inside `unshare -n` on Linux or a sandbox with no network).

## Principles

These apply to all future network features:

- No telemetry, no background tracking, no account required.
- No source code is ever uploaded by default.
- HTTPS only for remote intelligence sources; responses are size-limited, time-limited and validated.
- Database downloads never include the user's project identity or package list.
- Any feature that sends package names to a third party is **off by default** and must be enabled explicitly.
- An `--offline` mode and a `doctor --network` check will let users confirm what the tool would contact. (Planned.)
- Local processing, advisory database synchronisation, and optional external integrations are kept clearly separate.

## Planned connections

None of the following exists yet. They are listed so that users and reviewers know what to expect and can hold the project to it. Hosts may change before release; this table will be updated when each feature lands.

| Purpose | Destination (planned) | Data sent | Default |
| --- | --- | --- | --- |
| Vulnerability database download and update verification | OCI registry hosting the signed database (for example `ghcr.io`) and its TUF metadata, see [ADR-0002](adr/0002-tuf-and-db-distribution.md) | Standard HTTPS/OCI requests; no project or package data | On when the user runs a scan or `db update`; disabled with `--offline` |
| Building the database locally from original sources (`antguard db build`) | OSV data exports, GitHub Security Advisories, CISA KEV catalog, FIRST EPSS data, NVD and other public advisory sources | Requests for bulk public data only; no project data | Only when the user runs this command |
| Registry lookups for release age (cooldown) and provenance | Package registries (for example npm, PyPI) | Package names and versions | **Off**, explicit opt-in |
| Container image scanning from a registry | The registry the user names | Image reference and the user's registry credentials (if configured) | Only when the user scans a remote image |
| Third-party canary services | The service the user configures | Canary identifiers | **Off**, explicit opt-in |
| Uploading results to a self-hosted AntTechGuardian server | The server URL the user configures | Scan results / SBOM for that project | **Off**, explicit configuration |
| Webhooks and integrations | Endpoints the user configures | Findings or alerts | **Off**, explicit configuration |

Network-facing components that receive connections (registry proxy, self-hosted server, canary endpoint) are also planned; their listening behaviour will be documented here when they exist.

## Sensitive local data

Registry proxy access logs, CI egress reports and asset inventories (all planned) are stored locally only, with configurable retention, and are never sent anywhere by AntTechGuardian.
