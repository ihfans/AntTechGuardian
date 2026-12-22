# ADR-0001: Package extraction with osv-scalibr vs own ecosystem adapters

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

The scanner must turn manifests and lockfiles (go.mod, package-lock.json, requirements.txt, pom.xml, Cargo.lock, and so on) into a list of packages with exact versions and Package URLs. Writing a correct parser for every ecosystem is a large amount of work, and mature open-source extractors already exist. The most complete one written in Go is [google/osv-scalibr](https://github.com/google/osv-scalibr) (the extraction library behind OSV-Scanner).

Constraints that apply to AntTechGuardian:

- The CLI is pure Go and is always built with `CGO_ENABLED=0`, so it cross-compiles to a static binary.
- Every dependency must be under a license compatible with AGPL-3.0-or-later (MIT, BSD, Apache-2.0, MPL-2.0).
- The dependency footprint should stay small: every module we import is part of our own supply chain attack surface, and is something we must scan, update and trust.
- The minimum Go version in `go.mod` is currently `go 1.26.0`.
- Repositories being scanned may be hostile, so parsers must be hardened (size limits, no code execution, no network).

### Evaluation (performed 2026-12-22)

We added osv-scalibr to an empty throwaway module with `go get github.com/google/osv-scalibr@latest` and measured it with Go 1.27.5 on darwin/arm64. Commands used: `go mod graph`, `go list -m all`, `go list -deps`, and `CGO_ENABLED=0 go build -trimpath -ldflags='-s -w'`.

| Question | Finding |
| --- | --- |
| Latest version | `v0.5.4`, published 2026-11-26 (module proxy timestamp). Still a `v0.x` module, so the Go API carries no compatibility promise. |
| License | Apache-2.0 (LICENSE file in the module). Compatible with AGPL-3.0-or-later. |
| Minimum Go version | Its `go.mod` declares `go 1.27.1`. Adopting it would force our minimum Go version from 1.26 up to 1.27.1. |
| CGO | No file in the module contains `import "C"`. A program importing the whole extractor list built successfully with `CGO_ENABLED=0` for linux/amd64, windows/amd64 and darwin/arm64. |
| Module graph size | After `go get`, the temporary `go.mod` listed 136 indirect requirements; `go list -m all` reports 434 modules and `go mod graph` reports 1,332 edges. |
| Narrow import (3 extractors: `gomod`, `packagelockjson`, `requirements`) | 45 third-party modules linked (425 packages), including go-git, logrus, zap, protobuf, disk image readers (go-diskfs, ext4, NTFS, exFAT) and compression libraries. Stripped binary: 8.5 MB vs 1.6 MB for an empty program. |
| Full import (`osv-scalibr` + `extractor/filesystem/list`) | 129 third-party modules linked (1,244 packages). Stripped binary: 41 MB. |
| Ecosystem coverage | Very broad. Language extractors for Go, JavaScript (npm, pnpm, yarn, bun, deno), Python (requirements, Pipfile.lock, poetry, pdm, uv, pylock, wheels), Java (pom.xml, Gradle lockfiles, archives), .NET, PHP, Ruby, Rust, Dart, Elixir, Erlang, Haskell, Swift, R, and more; OS package databases (dpkg, rpm, apk, pacman, portage, Homebrew, snap, flatpak, winget, and others). |
| `semantic` package | `github.com/google/osv-scalibr/semantic` (per-ecosystem version comparison) imports only the standard library. See ADR-0003. |

Observation: even a narrow import pulls in many unrelated modules because extractors share packages (filesystem abstraction, inventory, purl, metadata protobufs) that depend on container and disk image support.

## Decision

1. **Write our own ecosystem adapters** for the ecosystems in scope for the first releases (Go, npm, PyPI first), behind a small internal `Extractor` interface that we control. Each adapter is pure Go, fuzzed, and enforces our own size and depth limits.
2. **Do not import osv-scalibr as a runtime dependency of the CLI** at this time. The cost (roughly 45 extra modules for three extractors, a forced Go 1.27.1 minimum, and an unstable `v0.x` API) is too high for a security tool whose own supply chain is part of its threat model.
3. **Use osv-scalibr as a reference and test oracle**: its Apache-2.0 test fixtures and behaviour may be used (with attribution and license notice preserved) to cross-check our parsers in tests or in a separate differential test harness that is not linked into the released binary.
4. **Revisit** this decision when we add ecosystems with complex formats (OS package databases, container layers, binaries), when osv-scalibr reaches `v1`, or if its extractors become importable without the heavy shared dependencies. Long-tail ecosystems can also be served by out-of-process plugins (ADR-0004).

## Consequences

- Positive: small, auditable dependency tree; the CLI keeps a low Go version floor; we control the extractor interface, error handling, resource limits and Package URL generation; no exposure to upstream API churn.
- Negative: we must write and maintain parsers ourselves, and may miss edge cases that osv-scalibr already handles. Mitigation: golden tests, fuzzing, and differential tests against osv-scalibr output.
- Coverage will grow more slowly than if we adopted osv-scalibr wholesale, so the documentation must state exactly which ecosystems and files are supported.

## Alternatives considered

- **Import osv-scalibr fully** (all extractors): maximum coverage immediately, but 129 third-party modules and a 41 MB binary. Rejected for now.
- **Import selected osv-scalibr extractors only**: still about 45 third-party modules for three extractors (measured above). Rejected for now.
- **Vendor or copy selected osv-scalibr parser files** (allowed by Apache-2.0 with notices): avoids the module graph but creates an unmaintained fork. Kept as an option for individual parsers if writing our own proves impractical; each copy would need the NOTICE/attribution and a recorded upstream commit.
- **Shell out to an external tool** (OSV-Scanner, Syft): adds a runtime requirement and process boundary, breaks the single-binary goal. Rejected.

## Sources

- google/osv-scalibr repository and README: https://github.com/google/osv-scalibr (accessed 2026-12-22)
- osv-scalibr v0.5.4 module source, LICENSE and go.mod as downloaded from the Go module proxy (proxy.golang.org) (accessed 2026-12-22)
- Local measurements with Go 1.27.5 (`go mod graph`, `go list -deps`, `go build`), performed 2026-12-22
