# ADR-0003: Per-ecosystem version comparison strategy

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

Deciding whether an installed package version is affected by an advisory requires comparing that version with the advisory's affected ranges. Every ecosystem has its own version syntax and ordering rules:

- Go modules and npm use Semantic Versioning (with differences: Go requires a `v` prefix and has pseudo-versions; npm has its own range grammar).
- PyPI uses PEP 440 (epochs, pre/post/dev releases, local versions).
- Maven has its own ordering (qualifiers such as `alpha`, `beta`, `rc`, `sp`).
- RubyGems, NuGet, Packagist, Pub, crates.io (SemVer), Debian (`epoch:upstream-revision` with `~` ordering), RPM, Alpine, and others each differ.

A single generic parser gives wrong answers, and wrong answers here mean either false negatives (missed vulnerabilities) or false positives (noise). The OSV schema expresses affected ranges as `SEMVER`, `ECOSYSTEM` (compare with the ecosystem's own rules) or `GIT` events, so the matcher needs ecosystem-aware comparison anyway.

### Evaluation (performed 2026-12-22)

| Candidate | License | Notes |
| --- | --- | --- |
| `golang.org/x/mod/semver` and `module` | BSD-3-Clause | Official Go rules, including pseudo-versions. Maintained by the Go team. |
| `github.com/Masterminds/semver/v3` v3.5.0 | MIT | Mature SemVer parser and constraint library. Useful for SemVer-based ecosystems, but its constraint grammar is not npm's. |
| `github.com/google/osv-scalibr/semantic` (in osv-scalibr v0.5.4) | Apache-2.0 | Comparators for Alpine, CRAN, Debian, Hackage, Maven, NuGet, Packagist, Pub, PyPI, Red Hat, RubyGems, SemVer and more, keyed by OSV ecosystem name. Imports only the Go standard library, but importing it means requiring the whole osv-scalibr module (Go 1.27.1 minimum, large module graph in `go.sum`, see ADR-0001). Ships large test vector files per ecosystem (`semantic/testdata/*-versions.txt`). |
| `github.com/aquasecurity/go-pep440-version` v0.0.1 | Apache-2.0 | PEP 440 only, depends on `go-version`, `xerrors` and testify. |
| `github.com/knqyf263/go-deb-version` | MIT | Debian only, untagged pseudo-version. |
| Own implementation per ecosystem | n/a | Full control; must be tested against reference vectors. |

## Decision

1. Define one internal interface (in a package such as `internal/version`) with an implementation **per ecosystem**: parse, compare, and evaluate OSV range events. An unknown ecosystem or an unparsable version is an explicit error, never a silent "not affected".
2. **Go:** use `golang.org/x/mod` (official semantics, pseudo-versions).
3. **SemVer ecosystems** (npm, crates.io, and others that follow SemVer): our own SemVer comparator, or `Masterminds/semver/v3` where its behaviour matches; npm range syntax is parsed by our own code because no library implements npm's grammar exactly.
4. **Other ecosystems** (PyPI, Maven, RubyGems, NuGet, Debian, RPM, Alpine, ...): our own comparators written to the ecosystem specification, added only when the ecosystem itself is supported.
5. **Test vectors:** reuse public reference vectors (for example the Apache-2.0 osv-scalibr `semantic/testdata` files, copied with attribution, and the upstream specification examples) as table and golden tests, plus fuzz tests that check ordering properties (antisymmetry, transitivity, parse/format round trips).
6. Re-evaluate importing `osv-scalibr/semantic` directly if osv-scalibr is adopted for other reasons (ADR-0001) or if it becomes a separate small module.

## Consequences

- Positive: correct semantics per ecosystem, explicit "unknown" handling, small dependency footprint (only `x/mod` and possibly `Masterminds/semver`).
- Negative: more code to own and test; comparison bugs are high impact. Mitigated by reference vectors, fuzzing and differential tests against osv-scalibr in a test-only harness.
- Each newly supported ecosystem must ship with its comparator and tests; an ecosystem without a comparator cannot be marked supported.

## Alternatives considered

- **One generic version parser for everything:** simple but demonstrably wrong for PEP 440, Maven and Debian ordering. Rejected.
- **Import `osv-scalibr/semantic`:** the best coverage available in Go, but it pulls the full osv-scalibr module requirements into `go.mod`/`go.sum` and raises the minimum Go version. Deferred (see Decision 6).
- **Many single-ecosystem libraries** (go-pep440-version, go-deb-version, ...): uneven maintenance and test-only dependencies such as testify leaking into the graph. Rejected as a general approach; individual libraries may still be adopted case by case through a new ADR.

## Sources

- OSV schema, affected ranges and ecosystems: https://ossf.github.io/osv-schema/ (accessed 2026-12-22)
- PEP 440: https://peps.python.org/pep-0440/ (accessed 2026-12-22)
- Semantic Versioning 2.0.0: https://semver.org/ (accessed 2026-12-22)
- Go module version numbering: https://go.dev/ref/mod#versions (accessed 2026-12-22)
- osv-scalibr v0.5.4 `semantic` package, Masterminds/semver v3.5.0, go-pep440-version v0.0.1, go-deb-version source and licenses from the Go module proxy (accessed 2026-12-22)
