<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR 0005: Finding identity

- Status: Accepted
- Date: 2026-12-22

## Context

Baselines, `antguard compare`, pull request mode (report only findings
introduced by a change), policy exceptions and VEX statements all need to
recognize "the same finding" across scans. If the identifier changes when
nothing meaningful changed, old findings reappear as new ones and exceptions
silently stop applying; if it stays the same when something meaningful
changed, a new problem hides behind an old exception.

Inputs that change often without the finding changing:

- line numbers in lockfiles (any unrelated dependency update shifts them),
- the order in which sources list aliases,
- which source record matched (an OSV `GO-` record and a `GHSA-` record can
  describe the same vulnerability),
- risk, severity, EPSS, KEV status, evidence wording and scan time.

## Decision

A finding is identified by `agf1-` followed by the first 128 bits of a
SHA-256 hash, in lower-case hexadecimal. The hash covers, in order and each
prefixed with its length as an unsigned varint:

1. the domain separator `antguard/finding-id/v1`,
2. the package PURL with version, normalized by the PURL rules, without
   qualifiers and subpath (empty for rule findings that concern no package),
3. the subject: the canonical advisory identifier of the alias group, or the
   rule identifier for rule findings (for example `AG-CI-001`),
4. the slash-separated path of the manifest or lockfile, relative to the scan
   root,
5. an optional discriminator for findings that share all of the above (for
   example the job and step of a CI rule); it must itself be stable.

The canonical advisory identifier is chosen from the advisory ID and all of
its aliases: a CVE identifier first, then GHSA, EUVD, MAL, and any other
identifier last; ties are broken by the lexically smallest value. The choice
depends only on the set, not on its order. Identifiers are normalized before
comparison (upper-case CVE, EUVD and MAL; GHSA with an upper-case prefix and
lower-case body).

Line numbers, risk, severity, confidence, evidence, dependency paths and fix
versions are explicitly excluded. Length prefixes prevent two different
identities from producing the same byte stream. A golden test pins the hash of
a known identity, so any accidental change to the scheme fails the build.

## Consequences

- Two source records of the same alias group for the same package and
  lockfile produce one finding, which also deduplicates results across
  intelligence sources.
- The same vulnerable package in two lockfiles of a monorepo yields two
  findings, because they are fixed independently.
- Upgrading the package changes the version and therefore the identity: the
  old finding is resolved and, if the new version is still affected, a new
  finding appears. Exceptions are tied to a package version on purpose.
- If an upstream source later adds an alias that ranks higher (typically a
  CVE assigned after a GHSA was published), the identity changes. Comparison
  tooling should treat a resolved and a new finding for the same package and
  location with overlapping aliases as the same finding. This is the price of
  a deterministic, self-contained identifier and is expected to be rare.
- Moving a lockfile to another directory changes the identity.
- Changing any rule above requires a new scheme version (`agf2-`), never a
  silent change of `agf1-` values.
