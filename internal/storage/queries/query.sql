-- SPDX-License-Identifier: AGPL-3.0-or-later

-- name: DeleteAdvisory :exec
DELETE FROM advisories WHERE id = ?;

-- name: InsertAdvisory :exec
INSERT INTO advisories (id, summary, details, published, modified, withdrawn, data_license, malicious, raw)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: InsertPublisherRating :exec
INSERT INTO publisher_ratings (advisory_id, rating) VALUES (?, ?);

-- name: InsertAlias :exec
INSERT INTO advisory_aliases (advisory_id, ord, alias) VALUES (?, ?, ?);

-- name: InsertCWE :exec
INSERT INTO advisory_cwes (advisory_id, ord, cwe) VALUES (?, ?, ?);

-- name: InsertReference :exec
INSERT INTO advisory_references (advisory_id, ord, type, url) VALUES (?, ?, ?, ?);

-- name: InsertAffected :exec
INSERT INTO affected (advisory_id, ord, ecosystem, name, name_key, purl, last_known_affected)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: InsertAffectedVersion :exec
INSERT INTO affected_versions (advisory_id, affected_ord, ord, version) VALUES (?, ?, ?, ?);

-- name: InsertRange :exec
INSERT INTO affected_ranges (advisory_id, affected_ord, ord, type, repo) VALUES (?, ?, ?, ?, ?);

-- name: InsertRangeEvent :exec
INSERT INTO range_events (advisory_id, affected_ord, range_ord, ord, kind, version)
VALUES (?, ?, ?, ?, ?, ?);

-- name: InsertSeverity :exec
INSERT INTO severities (advisory_id, ord, type, vector, score, source) VALUES (?, ?, ?, ?, ?, ?);

-- name: InsertProvenance :exec
INSERT INTO provenance (advisory_id, source, url, fetched_at, upstream_modified) VALUES (?, ?, ?, ?, ?);

-- name: GetAdvisory :one
SELECT advisory_id, summary, details, published, modified, withdrawn, data_license, malicious
FROM advisories WHERE id = ?;

-- name: ListPublisherRatings :many
-- At most one row: the rating of the record with this key.
SELECT rating FROM publisher_ratings WHERE advisory_id = ?;

-- name: ListRecordKeys :many
-- The records of every source with this advisory ID.
SELECT id FROM advisories WHERE advisory_id = ? ORDER BY id;

-- name: ListRecordKeysBySource :many
SELECT advisory_id FROM provenance WHERE source = ?;

-- name: CountLinkedRecords :one
-- Records of a source that share an identifier with a record of the OSV
-- exports: the same ID, or either one names the other as an alias.
SELECT count(*) FROM provenance p JOIN advisories a ON a.id = p.advisory_id
WHERE p.source = ? AND (
    EXISTS (SELECT 1 FROM advisories o WHERE o.id = a.advisory_id)
    OR EXISTS (SELECT 1 FROM advisory_aliases al
               WHERE al.alias = a.advisory_id AND instr(al.advisory_id, '/') = 0)
    OR EXISTS (SELECT 1 FROM advisory_aliases al JOIN advisories o ON o.id = al.alias
               WHERE al.advisory_id = a.id));

-- name: GetAdvisoryRaw :one
SELECT raw FROM advisories WHERE id = ?;

-- name: ListAdvisoryIDsByPackage :many
SELECT DISTINCT advisory_id FROM affected
WHERE ecosystem = ? AND name_key = ?
ORDER BY advisory_id;

-- name: ListAdvisoryIDsByAlias :many
SELECT DISTINCT advisory_id FROM advisory_aliases
WHERE alias = ?
ORDER BY advisory_id;

-- name: ListAliases :many
SELECT alias FROM advisory_aliases WHERE advisory_id = ? ORDER BY ord;

-- name: ListCWEs :many
SELECT cwe FROM advisory_cwes WHERE advisory_id = ? ORDER BY ord;

-- name: ListReferences :many
SELECT type, url FROM advisory_references WHERE advisory_id = ? ORDER BY ord;

-- name: ListAffected :many
SELECT ord, ecosystem, name, purl, last_known_affected FROM affected WHERE advisory_id = ? ORDER BY ord;

-- name: ListAffectedVersions :many
SELECT affected_ord, version FROM affected_versions
WHERE advisory_id = ? ORDER BY affected_ord, ord;

-- name: ListRanges :many
SELECT affected_ord, ord, type, repo FROM affected_ranges
WHERE advisory_id = ? ORDER BY affected_ord, ord;

-- name: ListRangeEvents :many
SELECT affected_ord, range_ord, kind, version FROM range_events
WHERE advisory_id = ? ORDER BY affected_ord, range_ord, ord;

-- name: ListSeverities :many
SELECT type, vector, score, source FROM severities WHERE advisory_id = ? ORDER BY ord;

-- name: GetProvenance :one
SELECT source, url, fetched_at, upstream_modified FROM provenance WHERE advisory_id = ?;

-- name: CountAdvisories :one
SELECT count(DISTINCT advisory_id) FROM advisories;

-- name: SetMetadata :exec
INSERT INTO db_metadata (key, value) VALUES (?, ?)
ON CONFLICT (key) DO UPDATE SET value = excluded.value;

-- name: GetMetadata :one
SELECT value FROM db_metadata WHERE key = ?;

-- name: UpsertSourceFreshness :exec
INSERT INTO source_freshness (source, fetched_at, upstream_modified, origin) VALUES (?, ?, ?, ?)
ON CONFLICT (source) DO UPDATE SET
    fetched_at = excluded.fetched_at,
    upstream_modified = excluded.upstream_modified,
    origin = excluded.origin;

-- name: ListSourceFreshness :many
SELECT source, fetched_at, upstream_modified, origin FROM source_freshness ORDER BY source;

-- name: UpsertDataLicense :exec
INSERT INTO data_licenses (source, license, attribution, url) VALUES (?, ?, ?, ?)
ON CONFLICT (source, license) DO UPDATE SET
    attribution = excluded.attribution,
    url = excluded.url;

-- name: ListDataLicenses :many
SELECT source, license, attribution, url FROM data_licenses ORDER BY source, license;
