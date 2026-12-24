-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Several sources can publish a record under the same advisory ID. The
-- primary key therefore identifies a record, not an advisory: records of
-- the OSV exports keep the bare advisory ID as key, so existing rows stay
-- as they are, and records of any other source use "<advisory ID>/<source>"
-- (an advisory ID never contains a slash). Every source replaces only its
-- own records, with their own original data and provenance.
--
-- advisory_id is the ID the source published. It is computed, not stored,
-- so that this migration does not rewrite a large table.

-- +goose Up
ALTER TABLE advisories ADD COLUMN advisory_id TEXT
    GENERATED ALWAYS AS (CASE instr(id, '/') WHEN 0 THEN id ELSE substr(id, 1, instr(id, '/') - 1) END) VIRTUAL;
CREATE INDEX advisories_advisory_id ON advisories (advisory_id);

-- +goose Down
-- Older versions know one record per advisory ID: the records of other
-- sources are removed together with their freshness, so that no source
-- looks current without its data.
DELETE FROM source_freshness WHERE source LIKE 'ghsa%' OR source IN (
    SELECT p.source FROM provenance p WHERE instr(p.advisory_id, '/') > 0);
DELETE FROM data_licenses WHERE source IN (
    SELECT p.source FROM provenance p WHERE instr(p.advisory_id, '/') > 0);
DELETE FROM advisories WHERE instr(id, '/') > 0;
DROP INDEX advisories_advisory_id;
ALTER TABLE advisories DROP COLUMN advisory_id;
