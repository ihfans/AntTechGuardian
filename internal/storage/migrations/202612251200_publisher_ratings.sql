-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The GitHub Advisory Database rates every advisory in
-- database_specific.severity, also those without a CVSS vector. The rating is
-- kept as published, separate from the severities table: it is a word chosen
-- by the publisher, not a score. New rows come from the application; existing
-- records are filled from their stored originals, because an update skips an
-- export that did not change and would never store the value.
--
-- A table of its own, because a column behind advisories.raw could only be
-- read by walking through the whole original record.

-- +goose Up
CREATE TABLE publisher_ratings (
    advisory_id TEXT NOT NULL PRIMARY KEY REFERENCES advisories (id) ON DELETE CASCADE,
    rating      TEXT NOT NULL
) STRICT, WITHOUT ROWID;

-- 64 is the longest rating that the application stores, in bytes.
INSERT INTO publisher_ratings (advisory_id, rating)
SELECT rec.id, json_extract(rec.doc, '$.database_specific.severity')
FROM (
    SELECT id, CASE WHEN json_valid(CAST(raw AS TEXT)) THEN CAST(raw AS TEXT) ELSE '{}' END AS doc
    FROM advisories
    WHERE substr(id, 1, 5) = 'GHSA-' AND instr(CAST(raw AS TEXT), '"database_specific"') > 0
) AS rec
WHERE json_type(rec.doc, '$.database_specific.severity') = 'text'
    AND length(CAST(json_extract(rec.doc, '$.database_specific.severity') AS BLOB)) BETWEEN 1 AND 64;

-- +goose Down
DROP TABLE publisher_ratings;
