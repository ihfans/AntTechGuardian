-- SPDX-License-Identifier: AGPL-3.0-or-later

-- CISA Known Exploited Vulnerabilities (KEV) catalog.
--
-- The catalog is replaced as a whole on every update: kev_catalog holds
-- the header of the stored catalog (at most one row) and kev_entries its
-- entries, keyed by CVE ID. Values are stored exactly as published; dates
-- are YYYY-MM-DD text as in the catalog. Entries reach advisories through
-- advisory_aliases (or an advisory whose own ID is the CVE ID).

-- +goose Up
CREATE TABLE kev_catalog (
    id              INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    catalog_version TEXT    NOT NULL,
    date_released   TEXT    NOT NULL,
    entry_count     INTEGER NOT NULL CHECK (entry_count >= 0),
    title           TEXT    NOT NULL DEFAULT '',
    url             TEXT    NOT NULL,
    fetched_at      TEXT    NOT NULL
) STRICT;

CREATE TABLE kev_entries (
    cve_id             TEXT NOT NULL PRIMARY KEY,
    vendor_project     TEXT NOT NULL,
    product            TEXT NOT NULL,
    vulnerability_name TEXT NOT NULL,
    date_added         TEXT NOT NULL,
    short_description  TEXT NOT NULL,
    required_action    TEXT NOT NULL,
    due_date           TEXT NOT NULL,
    ransomware_use     TEXT NOT NULL CHECK (ransomware_use IN ('Known', 'Unknown')),
    -- '' when the catalog does not state it.
    forensic_triage    TEXT NOT NULL DEFAULT '' CHECK (forensic_triage IN ('', 'Yes', 'No')),
    notes              TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE kev_cwes (
    cve_id TEXT    NOT NULL REFERENCES kev_entries (cve_id) ON DELETE CASCADE,
    ord    INTEGER NOT NULL,
    cwe    TEXT    NOT NULL,
    PRIMARY KEY (cve_id, ord)
) STRICT;

-- +goose Down
DROP TABLE kev_cwes;
DROP TABLE kev_entries;
DROP TABLE kev_catalog;
