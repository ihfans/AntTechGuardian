# ADR-0022: Release cooldown and its emergency exemption

- **Status:** Accepted
- **Date:** 2026-12-24
- **Extended by:** [ADR-0069](0069-provenance-claims.md) (what the registries say about provenance)

## Context

[ADR-0021](0021-release-index.md) stores when recent package versions were published. The release cooldown uses it: a version published less than `minimum_release_age` ago (3 days by default) should fail a scan, because malicious releases are usually removed within days. Two things make this harder than a date comparison. The index does not know every version (npm has none, Go pseudo-versions are left out, an index can be old), and a cooldown can hold back exactly the release that repairs a vulnerability under attack.

## Decision

1. **Setting.** `minimum_release_age` is a top-level key like the other scalar settings, with the environment variable `ANTGUARD_MINIMUM_RELEASE_AGE`. Only an explicit zero turns the cooldown off, and the report then says so; an absent or empty value means `3d`. Numbers without a unit and values above 90 days, the longest index window, are configuration errors.
2. **Outcomes.** `internal/engine/cooldown` gives every package version one of: violation, exempt, older, unknown (with a reason) or not applicable. Unknown is counted and shown per ecosystem and reason in text and JSON as "not checked". It does not change the exit code: npm has no index and the first Go index takes hours, so failing would make the default configuration unusable.
3. **Rule finding.** A violation is a finding of kind `rule` with the ID `AG-REL-001`, one per package version and file, with the publication time and index window as evidence (new evidence kind `release_age`). It has no risk level, because being new is not a vulnerability. Violations are reported in the `cooldown` object of the JSON report, and each version adds one `POLICY_FAIL` reason.
4. **Old indexes.** The cooldown judges the freshness of the release indexes of ecosystems in use with the common policy: `DB_STALE` in CI and air-gapped mode, a warning otherwise. In addition, a version that is absent from an index fetched more than 24 hours ago is unknown (`index_outdated`), not older, even when `db.max_age` relaxes the limit: relaxing a limit does not tell what was published in the meantime. A version that is present still has a known time.
5. **Sources other than the public registry.** Git, URL and path dependencies are not registry releases and are reported as not applicable. Packages that a lockfile attributes to another registry, and Python local versions (`+cu118`), which PyPI does not accept, are unknown. First-party packages are never reported by the adapters.
6. **Emergency exemption.** A violation becomes a warning labelled `cooldown-emergency-exempt` when all of these are established:
   - The version fixes a KEV-listed or critical (CVSS) vulnerability of the same package. `matching.Fixes` decides this from the ranges: every record of the alias group evaluates to not affected, and a range that covers earlier versions ends with a fixed version at or below the installed one. A record that only names the last affected version proves no fix.
   - That fixed version is itself inside the cooldown according to the index.
   - The advisory data is complete and fresh, there is no malware match and no undetermined advisory for the version.
   - Its provenance is verified.
7. **Provenance is an interface without a real source.** The database has no provenance data, and registry lookups are off by default. The production source answers "unknown" for every package, so in production the exemption is never granted and an emergency patch still fails. The report names the vulnerability and each unmet condition. Tests use a source that answers "verified".

### Why the fix itself must be recent

Without that condition, any new release of a package that ever had a critical advisory "fixes" it, and would be exempt. Measured on 2026-12-23 with the real PyPI index and advisories: of 163 packages with an advisory and a stable release in the previous three days, 41 releases fix a KEV-listed or critical vulnerability by range, and for all 41 the fixed version was older than the cooldown. None of them was an emergency patch.

## Consequences

- Positive: the cooldown works offline for every indexed ecosystem, and what it could not check is visible. [ADR-0025](0025-crates-io-release-index.md) adds crates.io, whose index lists every version: there an absent version is `not_listed`, and `index_outdated` does not apply.
- Negative: until a provenance source exists, the only way to accept an emergency patch is to lower `minimum_release_age` for that run, which affects every package.
- Negative: a private package that the lockfile does not mark as private is absent from the public index and counted as older. The report therefore says "older per the index".
- Negative: a default scan without a release index shows every package as not checked.

## Alternatives considered

- **Fail on unknown ages.** Rejected for now, see decision 2. It can become an option once every main ecosystem has an index.
- **Treat a missing index like a missing database (exit code 3).** Rejected for the same reason.
- **Grant the exemption without provenance.** Rejected: an attacker who takes over a maintainer account can publish a "security fix".
- **Treat other registries as public because many are mirrors.** Rejected: a private package with the same name would get a wrong age. A project can declare its mirrors since [ADR-0045](0045-declared-public-mirrors.md).
- **Ask the registry for the age or provenance during the scan.** Rejected as a default: it sends the dependency list to a third party.
