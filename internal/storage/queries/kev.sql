-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Queries of the CISA KEV catalog tables.

-- name: DeleteKEVEntries :exec
DELETE FROM kev_entries;

-- name: InsertKEVEntry :exec
INSERT INTO kev_entries (
    cve_id, vendor_project, product, vulnerability_name, date_added, short_description,
    required_action, due_date, ransomware_use, forensic_triage, notes
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: InsertKEVCWE :exec
INSERT INTO kev_cwes (cve_id, ord, cwe) VALUES (?, ?, ?);

-- name: UpsertKEVCatalog :exec
INSERT INTO kev_catalog (id, catalog_version, date_released, entry_count, title, url, fetched_at)
VALUES (1, ?, ?, ?, ?, ?, ?)
ON CONFLICT (id) DO UPDATE SET
    catalog_version = excluded.catalog_version,
    date_released = excluded.date_released,
    entry_count = excluded.entry_count,
    title = excluded.title,
    url = excluded.url,
    fetched_at = excluded.fetched_at;

-- name: GetKEVCatalog :one
SELECT catalog_version, date_released, entry_count, title, url, fetched_at FROM kev_catalog WHERE id = 1;

-- name: GetKEVEntry :one
SELECT cve_id, vendor_project, product, vulnerability_name, date_added, short_description,
       required_action, due_date, ransomware_use, forensic_triage, notes
FROM kev_entries WHERE cve_id = ?;

-- name: ListKEVCWEs :many
SELECT cwe FROM kev_cwes WHERE cve_id = ? ORDER BY ord;

-- name: ListKEVIDsForAdvisory :many
SELECT k.cve_id FROM kev_entries k
WHERE k.cve_id = sqlc.arg(advisory_id)
   OR k.cve_id IN (
        SELECT al.alias FROM advisory_aliases al JOIN advisories a ON a.id = al.advisory_id
        WHERE a.advisory_id = sqlc.arg(advisory_id))
ORDER BY k.cve_id;

-- name: CountKEVEntries :one
SELECT count(*) FROM kev_entries;

-- name: CountKEVRansomware :one
SELECT count(*) FROM kev_entries WHERE ransomware_use = 'Known';

-- name: ListKEVMapped :many
-- KEV entries with at least one advisory in the database that is not
-- withdrawn, linked by alias or by the advisory's own ID.
SELECT k.cve_id, k.ransomware_use FROM kev_entries k
WHERE EXISTS (
        SELECT 1 FROM advisory_aliases al JOIN advisories a ON a.id = al.advisory_id
        WHERE al.alias = k.cve_id AND a.withdrawn IS NULL)
   OR EXISTS (SELECT 1 FROM advisories a WHERE a.advisory_id = k.cve_id AND a.withdrawn IS NULL)
ORDER BY k.cve_id;

-- name: ListKEVMappedEcosystems :many
-- Pairs of KEV CVE and ecosystem of an advisory (not withdrawn) that
-- carries the CVE.
SELECT DISTINCT al.alias AS cve_id, af.ecosystem
FROM kev_entries k
JOIN advisory_aliases al ON al.alias = k.cve_id
JOIN advisories a ON a.id = al.advisory_id AND a.withdrawn IS NULL
JOIN affected af ON af.advisory_id = a.id
UNION
SELECT DISTINCT a.advisory_id AS cve_id, af.ecosystem
FROM kev_entries k
JOIN advisories a ON a.advisory_id = k.cve_id AND a.withdrawn IS NULL
JOIN affected af ON af.advisory_id = a.id
ORDER BY 1, 2;
