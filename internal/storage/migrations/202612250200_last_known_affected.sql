-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The GitHub Advisory Database publishes the affected versions it knows of
-- next to the ranges of an entry, for example "< 3.0.0". It is the only upper
-- bound of some entries. New rows get it from the application; existing rows
-- are filled from the stored original records, because an update skips an
-- export that did not change and would never store the value.
--
-- Entries without a package are not stored, so the position of an entry in
-- the table counts only those that have one. The names are compared as well:
-- a value never moves to another package.

-- +goose Up
ALTER TABLE affected ADD COLUMN last_known_affected TEXT NOT NULL DEFAULT '';

CREATE TABLE published_bounds (
    advisory_id TEXT NOT NULL,
    ord INTEGER NOT NULL,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    bound TEXT,
    PRIMARY KEY (advisory_id, ord)
) WITHOUT ROWID;

INSERT INTO published_bounds (advisory_id, ord, ecosystem, name, bound)
SELECT rec.id,
    row_number() OVER (PARTITION BY rec.id ORDER BY entry.key) - 1,
    json_extract(entry.value, '$.package.ecosystem'),
    json_extract(entry.value, '$.package.name'),
    CASE json_type(entry.value, '$.database_specific.last_known_affected_version_range')
        WHEN 'text' THEN json_extract(entry.value, '$.database_specific.last_known_affected_version_range')
    END
FROM (
    SELECT id, CASE WHEN json_valid(CAST(raw AS TEXT)) THEN CAST(raw AS TEXT) ELSE '{}' END AS doc
    FROM advisories
    WHERE instr(CAST(raw AS TEXT), '"last_known_affected_version_range"') > 0
) AS rec, json_each(rec.doc, '$.affected') AS entry
WHERE json_extract(entry.value, '$.package.ecosystem') > '' AND json_extract(entry.value, '$.package.name') > '';

UPDATE affected SET last_known_affected = coalesce((
    SELECT b.bound FROM published_bounds b
    WHERE b.advisory_id = affected.advisory_id AND b.ord = affected.ord
        AND b.ecosystem = affected.ecosystem AND b.name = affected.name
), '')
WHERE advisory_id IN (SELECT b.advisory_id FROM published_bounds b WHERE b.bound IS NOT NULL);

DROP TABLE published_bounds;

-- +goose Down
ALTER TABLE affected DROP COLUMN last_known_affected;
