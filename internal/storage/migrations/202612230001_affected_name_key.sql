-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Package names are compared through a lookup key, while the name keeps the
-- spelling of the source. For PyPI the key is the PEP 503 normalized name
-- (ASCII lower case, every run of "-", "_" and "." replaced by one "-"); for
-- every other ecosystem it is the name itself. New rows get the key from
-- the application (domain.PackageNameKey); existing rows are filled here
-- with the same rules. Repeating replace('--', '-') six times collapses
-- separator runs of up to 64 characters, far beyond any published name.

-- +goose Up
ALTER TABLE affected ADD COLUMN name_key TEXT NOT NULL DEFAULT '';

UPDATE affected SET name_key = name WHERE ecosystem <> 'PyPI';

UPDATE affected SET name_key =
    replace(replace(replace(replace(replace(replace(
        replace(replace(lower(name), '_', '-'), '.', '-'),
    '--', '-'), '--', '-'), '--', '-'), '--', '-'), '--', '-'), '--', '-')
WHERE ecosystem = 'PyPI';

DROP INDEX affected_package;
CREATE INDEX affected_package_key ON affected (ecosystem, name_key);

-- +goose Down
DROP INDEX affected_package_key;
CREATE INDEX affected_package ON affected (ecosystem, name);
ALTER TABLE affected DROP COLUMN name_key;
