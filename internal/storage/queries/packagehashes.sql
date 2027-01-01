-- SPDX-License-Identifier: AGPL-3.0-or-later

-- name: InsertPackageHash :exec
INSERT INTO package_hashes (algorithm, digest, advisory_id, ecosystem, name, file)
VALUES (?, ?, ?, ?, ?, ?);

-- name: InsertPackageHashUnread :exec
INSERT INTO package_hashes_unread (advisory_id) VALUES (?);

-- name: DeletePackageHashes :exec
DELETE FROM package_hashes;

-- name: DeletePackageHashesUnread :exec
DELETE FROM package_hashes_unread;

-- name: ListMaliciousWithPackageHashes :many
-- Records that mention the field with the hashes of package files.
SELECT id FROM advisories
WHERE malicious = 1 AND instr(raw, CAST('"package_integrity"' AS BLOB)) > 0
ORDER BY id;

-- name: ListPackageHashes :many
-- The records that were not withdrawn with one of the digests.
SELECT h.digest, h.advisory_id, h.ecosystem, h.name, h.file
FROM package_hashes h JOIN advisories a ON a.id = h.advisory_id
WHERE h.algorithm = sqlc.arg(algorithm) AND h.digest IN (sqlc.slice('digests')) AND a.withdrawn IS NULL
ORDER BY h.digest, h.advisory_id, h.ecosystem, h.name, h.file;

-- name: CountPackageHashRecords :one
SELECT count(*) FROM advisories
WHERE withdrawn IS NULL AND id IN (SELECT advisory_id FROM package_hashes);

-- name: CountPackageHashUnread :one
SELECT count(*) FROM advisories
WHERE withdrawn IS NULL AND id IN (SELECT advisory_id FROM package_hashes_unread);
