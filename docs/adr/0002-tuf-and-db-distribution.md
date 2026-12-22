# ADR-0002: TUF library and vulnerability database distribution format

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

AntTechGuardian will ship a prebuilt vulnerability database (advisories from OSV, GitHub Security Advisories, CISA KEV, EPSS and other sources) that the CLI downloads and uses locally. This database is the most security-critical artifact of the project: whoever controls it can silently hide vulnerabilities from every user.

Requirements:

- Signature verification before the database is ever used.
- Protection against **rollback** (serving an older, validly signed database), **freeze** (withholding updates so new CVEs are never seen), and compromise of a single signing key.
- The client refuses a database with a lower version than one it has already accepted.
- Offline / air-gapped use: a bundle must carry enough metadata to be verified without network access.
- Downloads must not reveal the user's project identity or package list.
- Pure Go, no CGO, AGPL-3.0-compatible licenses, minimal dependencies.
- Hosting on commodity infrastructure (a public OCI registry such as GHCR) without running our own server.

The Update Framework (TUF) is designed exactly for rollback, freeze and key-compromise resilience. OCI registries are a widely used distribution channel for non-container artifacts (Trivy distributes its database as an OCI artifact on ghcr.io, for example).

### Evaluation (performed 2026-12-22)

Measured in throwaway modules with Go 1.27.5, `CGO_ENABLED=0`, stripped binaries (`-ldflags='-s -w'`); an empty program is 1.6 MB.

| Candidate | Version / license | Notes |
| --- | --- | --- |
| `github.com/theupdateframework/go-tuf/v2` | v2.6.0 (2026-11-27), Apache-2.0, `go 1.27` | Implements TUF specification 1.0.37: metadata read/write, signing and verification, client `updater`, consistent snapshots, delegations, multi-repository client (TAP 4). Importing `metadata/updater` and `metadata/config` links 12 third-party modules (go-securesystemslib, sigstore/sigstore, go-containerregistry via sigstore, protobuf, x/crypto, x/sys, x/term, backoff, pkcs8, go-digest, protobuf-specs, genproto). Binary 5.8 MB. Licenses: Apache-2.0 and MIT. Builds without CGO. Used by Sigstore clients. |
| `github.com/theupdateframework/go-tuf` (v0.x, "v1") | v0.7.x | Legacy API, superseded by v2. Rejected. |
| `sigstore-go` TUF client | Apache-2.0 | Wraps go-tuf v2 for the Sigstore public-good root. Brings in the whole Sigstore verification stack; useful only if we chose to trust the Sigstore TUF root instead of our own. |
| Own TUF implementation | n/a | Security-critical code with a well specified but subtle client workflow. Rejected. |
| Plain signatures (cosign / minisign) without TUF | n/a | Verifies origin but does not prevent rollback or freeze by itself and has no key rotation or threshold model. Rejected as the only mechanism; cosign signatures and Rekor entries are still produced in addition. |
| OCI client: `oras.land/oras-go/v2` | v2.7.1, Apache-2.0 | `registry/remote` links 4 third-party modules (go-digest, image-spec, x/sync, oras-go). Binary 4.0 MB. |
| OCI client: `github.com/google/go-containerregistry` | v0.22.1, Apache-2.0 | `pkg/v1/remote` links 9 third-party modules (including docker/cli and logrus). Binary 3.9 MB. Already needed later for container image scanning and already present transitively through go-tuf v2. |

## Decision

1. **TUF library:** use `github.com/theupdateframework/go-tuf/v2` for the client (and for the database signing pipeline). The project operates its own TUF repository with its own root of trust; the TUF root metadata is embedded in the binary and can be overridden for mirrors.
2. **Distribution format:** the database is published as an **OCI artifact** in a public registry (for example `ghcr.io/<org>/antguard-db`), with:
   - a versioned artifact media type (for example `application/vnd.antguard.db.v1+...`) and a schema version tag so incompatible clients never pull a database they cannot read;
   - the compressed database as a single content-addressed layer;
   - TUF `targets` metadata that lists the database file with its length and hashes; the client verifies the downloaded blob against TUF targets, not against the registry tag.
3. **TUF metadata transport:** TUF metadata (`root`, `timestamp`, `snapshot`, `targets`) is fetched over HTTPS from a static location (initially the same registry as an OCI artifact or a static HTTPS mirror). The exact transport is an implementation detail of the database client, as long as verification is done by go-tuf.
4. **Offline bundles** contain the database blob plus a full copy of the TUF metadata, so `antguard` can verify them on an air-gapped machine with the embedded root.
5. **OCI client library:** decide between `oras-go/v2` (smaller) and `go-containerregistry` (needed later for image scanning anyway) when the database client is implemented; both are Apache-2.0 and pure Go. Prefer reusing a module that is already in the graph.
6. Each database build is additionally signed with Sigstore and recorded in a transparency log, but the client's trust decision is TUF.

## Consequences

- Positive: rollback, freeze and single-key compromise are handled by a maintained, spec-compliant library; hosting stays cheap and cacheable; mirrors can be run with standard OCI tooling (`oras pull`); offline verification is possible.
- Negative: we must run TUF key management (offline root keys, threshold signing, short-lived timestamp metadata with frequent re-signing). The timestamp role must be re-signed on a schedule (for example daily) or every client will report the database as expired; this is an operational duty.
- go-tuf v2 declares `go 1.27`, so adopting it raises the module's minimum Go version from 1.26 to 1.27 when the database client lands.
- Public registries apply rate limits; clients must cache and back off, and the CLI must support a configurable mirror.
- Registry access logs reveal the downloader's IP address, but no project or package information is sent.

## Alternatives considered

- **Static HTTPS file hosting only** (no OCI): simpler, but loses content-addressed caching, mirroring tooling and free hosting on GHCR. Still acceptable as a mirror transport because TUF verification is independent of the transport.
- **Download upstream sources directly on every client** (OSV zip exports, KEV JSON, EPSS CSV): no central database to compromise, but slower, heavier on upstream services, and inconsistent between users. Kept as the `antguard db build` cross-check path rather than the default.
- See the evaluation table above for library alternatives.

## Sources

- go-tuf v2 repository and README: https://github.com/theupdateframework/go-tuf (accessed 2026-12-22)
- go-tuf v2.6.0 module source (LICENSE, go.mod, `metadata/types.go` specification version) from the Go module proxy (accessed 2026-12-22)
- TUF specification: https://theupdateframework.github.io/specification/latest/ (accessed 2026-12-22)
- oras-go v2: https://github.com/oras-project/oras-go and https://pkg.go.dev/oras.land/oras-go/v2 (accessed 2026-12-22)
- go-containerregistry: https://github.com/google/go-containerregistry (accessed 2026-12-22)
- Trivy database distribution as an OCI artifact: https://trivy.dev/docs/dev/configuration/db/ and https://github.com/aquasecurity/trivy-db (accessed 2026-12-22)
- Local measurements with Go 1.27.5 (`go list -deps`, `go build`), performed 2026-12-22
