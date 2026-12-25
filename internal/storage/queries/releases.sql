-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Queries of the release index tables.

-- name: UpsertRelease :exec
-- A version keeps the earliest publication time it was ever seen with.
INSERT INTO release_versions (ecosystem, name, version, published_at)
VALUES (?, ?, ?, ?)
ON CONFLICT (ecosystem, name, version) DO UPDATE SET
    published_at = min(release_versions.published_at, excluded.published_at);

-- name: DeleteReleasesBefore :execrows
DELETE FROM release_versions WHERE ecosystem = ? AND published_at < ?;

-- name: DeleteReleasesOf :exec
DELETE FROM release_versions WHERE ecosystem = ?;

-- name: DeleteReleaseCoverage :exec
DELETE FROM release_coverage WHERE ecosystem = ?;

-- name: UpsertReleaseCoverage :exec
INSERT INTO release_coverage (ecosystem, source, covered_from, covered_to, cursor, scope, listed, window_seconds, yanked_listed)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (ecosystem) DO UPDATE SET
    source = excluded.source,
    covered_from = excluded.covered_from,
    covered_to = excluded.covered_to,
    cursor = excluded.cursor,
    scope = excluded.scope,
    listed = excluded.listed,
    window_seconds = excluded.window_seconds,
    yanked_listed = excluded.yanked_listed;

-- name: GetReleaseCoverage :one
SELECT ecosystem, source, covered_from, covered_to, cursor, scope, listed, window_seconds, yanked_listed
FROM release_coverage WHERE ecosystem = ?;

-- name: ListReleaseCoverage :many
SELECT ecosystem, source, covered_from, covered_to, cursor, scope, listed, window_seconds, yanked_listed
FROM release_coverage ORDER BY ecosystem;

-- name: GetRelease :one
SELECT published_at FROM release_versions
WHERE ecosystem = ? AND name = ? AND version = ?;

-- name: CountReleases :one
SELECT count(*) FROM release_versions WHERE ecosystem = ?;

-- name: InsertReleaseListing :exec
INSERT INTO release_listings (ecosystem, name, versions, yanked) VALUES (?, ?, ?, ?);

-- name: DeleteReleaseListingsOf :exec
DELETE FROM release_listings WHERE ecosystem = ?;

-- name: GetReleaseListing :one
SELECT versions, yanked FROM release_listings WHERE ecosystem = ? AND name = ?;
