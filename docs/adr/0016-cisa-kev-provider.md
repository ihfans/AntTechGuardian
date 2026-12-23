# ADR-0016: CISA KEV catalog provider

- **Status:** Accepted
- **Date:** 2026-12-23

## Context

The risk model treats a vulnerability that is known to be exploited as a strong priority signal, and one known to be used in ransomware campaigns as critical. The authoritative public source is the CISA Known Exploited Vulnerabilities (KEV) catalog. Facts checked on 2026-12-23:

- CISA publishes the catalog as one JSON document at `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (catalog version `2026.12.22`, 1,863 entries, about 2 MiB) with a JSON schema at `.../known_exploited_vulnerabilities_schema.json`. The server sends `ETag` and `Last-Modified` headers. No checksum or signature is published.
- The schema requires `catalogVersion`, `dateReleased`, `count` and `vulnerabilities`, and per entry `cveID` (pattern `^CVE-[0-9]{4}-[0-9]{4,19}$`), `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, `shortDescription`, `requiredAction` and `dueDate`. `knownRansomwareCampaignUse` (`Known` or `Unknown`), `forensicTriage` (`Yes` or `No`, added in 2026), `notes` and `cwes` (pattern `^CWE-[0-9]+$`) are optional. Additional fields are not forbidden. Every entry of the real catalog carries all twelve fields.
- The license statement linked from the catalog page (`https://www.cisa.gov/sites/default/files/licenses/kev/license.txt`) says that the KEV database is distributed under Creative Commons 0 1.0, that third-party links in it keep their own terms, and that use of the data does not authorize use of the CISA logo or DHS seal or imply an endorsement.
- KEV identifies vendors and products, not packages. Most entries are commercial products and network devices.

## Decision

1. **Provider** `internal/intelligence/kev` downloads the feed with the same client rules as the OSV provider: HTTPS only (loopback HTTP for tests), TLS 1.2 or later, HTTPS-only redirects, bounded handshake, header and request times, a 64 MiB size limit checked against `Content-Length` and while reading, retries with exponential backoff and `Retry-After` for network errors, truncated bodies, 408, 429 and 5xx, and conditional requests (`If-None-Match`, `If-Modified-Since`). The HTTP helpers are duplicated from the OSV provider rather than shared, to keep this change independent; a shared package can follow.
2. **Strict parsing, whole catalog or nothing.** The document must be valid UTF-8 with no trailing data and no duplicate JSON keys; keys are matched exactly (not case-insensitively); every required field must be present with the right JSON type; IDs and CWEs must match the schema patterns; dates must be `YYYY-MM-DD` and `dateReleased` RFC 3339; `count` must equal the number of entries; CVE IDs must be unique; an empty catalog is rejected. One rule is stricter than the schema: `knownRansomwareCampaignUse` is required and must be exactly `Known` or `Unknown`, because a missing value would silently downgrade every entry. Unknown fields are allowed, as the schema allows them, and logged. Any violation rejects the update (exit 3, `DB_UPDATE_FAILED`) and leaves the database unchanged.
3. **Storage.** A new migration adds `kev_catalog` (one row: version, release time, count, title, URL, fetch time), `kev_entries` keyed by CVE ID with every field as published, and `kev_cwes`. An update replaces the whole catalog in one transaction, so entries CISA removed disappear. The migration is independent of the advisory tables; it only reads them through queries.
4. **Mapping through CVE IDs.** An advisory has a KEV entry when its own ID or one of its aliases is a CVE ID in the catalog (`Store.KEVForAdvisory`); `Store.KEVByCVE` looks up one CVE. The mapping is computed at query time, so importing more ecosystems after KEV (or KEV after them) needs no re-processing.
5. **Coverage metric.** A KEV CVE is *mapped* when at least one advisory that is not withdrawn has it as ID or alias. `db update --source cisa-kev` prints, and `db status` shows, mapped and unmapped counts, the same for entries with known ransomware use, and mapped CVEs per ecosystem (text and JSON). The output also states that KEV mostly covers vendor products, so a missing KEV flag is not evidence of safety.
6. **Anti-rollback.** A downloaded catalog whose `dateReleased` is older than the stored one is refused. This is the only rollback protection this path has; there is no freeze protection beyond the freshness limit.
7. **Freshness and license.** The source is recorded as `cisa-kev` with fetch time and `dateReleased` as upstream time; `internal/freshness` already classifies `cisa-kev` as the KEV feed with the 24 hour limit. The data license is recorded as `CC0-1.0` with the attribution "CISA Known Exploited Vulnerabilities Catalog" and the license statement URL.
8. **CLI.** `antguard db update --source cisa-kev` shares the update lock, the copy-then-rename update and the air-gapped refusal with `osv-direct`; `--ecosystem` and `--fresh` are usage errors with this source.

## Consequences

- Positive: KEV status and the ransomware flag are available offline for every advisory with a CVE alias, with provenance and license, ready for the matcher and the risk model. The coverage metric makes the limits of KEV for dependency scanning visible instead of implied.
- Negative: integrity rests on HTTPS alone. Mapping only goes through CVE IDs: KEV entries whose open-source package has no OSV advisory with that CVE alias stay unmapped, and CPE-based mapping does not exist yet. The KEV feed has to be updated at least daily in CI (24 hour limit), like the osv-direct sources.
- The stored KEV text (descriptions, notes) comes from a remote source and must be escaped by every report that prints it.

## Alternatives considered

- **Follow the schema exactly and accept a missing `knownRansomwareCampaignUse`.** Rejected: the field exists in every current entry and is the signal the risk model depends on; storing "absent" would make ransomware findings silently disappear if the feed format changed.
- **Use the CSV feed or the GitHub mirror (`cisagov/kev-data`).** Rejected: the JSON feed is the documented machine-readable format with a schema, and the mirror adds another party without adding integrity.
- **Store KEV flags on the advisory rows during import.** Rejected: the mapping would go stale whenever either side is updated alone; a query-time join through the alias index is cheap (about 2,000 entries).
- **Share the OSV HTTP code now.** Deferred to keep this change self-contained while other providers are developed in parallel.

## Sources

- CISA KEV catalog: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- JSON feed and schema: <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>, <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json>
- License statement: <https://www.cisa.gov/sites/default/files/licenses/kev/license.txt>
