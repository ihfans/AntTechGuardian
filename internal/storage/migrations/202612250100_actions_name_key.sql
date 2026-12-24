-- SPDX-License-Identifier: AGPL-3.0-or-later

-- GitHub does not distinguish the letter case of repositories, and some
-- advisories name an action inside a repository ("owner/repo/path") or the
-- URL of one. The lookup key of a GitHub Actions advisory is therefore the
-- repository in lower case, "owner/repo". New rows get it from the
-- application (domain.PackageNameKey); existing rows are filled here with the
-- same rules, one step per statement. 19 is the length of
-- "https://github.com/".

-- +goose Up
UPDATE affected SET name_key = lower(name) WHERE ecosystem = 'GitHub Actions';

UPDATE affected SET name_key = substr(name_key, 20)
WHERE ecosystem = 'GitHub Actions' AND substr(name_key, 1, 19) = 'https://github.com/';

UPDATE affected SET name_key = substr(name_key, 1,
    instr(name_key, '/') + instr(substr(name_key, instr(name_key, '/') + 1), '/') - 1)
WHERE ecosystem = 'GitHub Actions' AND instr(name_key, '/') > 0
    AND instr(substr(name_key, instr(name_key, '/') + 1), '/') > 0;

-- +goose Down
UPDATE affected SET name_key = name WHERE ecosystem = 'GitHub Actions';
