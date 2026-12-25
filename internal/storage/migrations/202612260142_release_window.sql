-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The window of the last completed update of a release index, in seconds.
--
-- It cannot be derived from the other columns: covered_from is counted from
-- the start of an update, and when that was is not recorded. NULL means that
-- it is not known, which is so for every index that was written before this
-- column existed.

-- +goose Up
ALTER TABLE release_coverage ADD COLUMN window_seconds INTEGER CHECK (window_seconds > 0);

-- +goose Down
ALTER TABLE release_coverage DROP COLUMN window_seconds;
