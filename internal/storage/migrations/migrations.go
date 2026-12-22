// SPDX-License-Identifier: AGPL-3.0-or-later

// Package migrations embeds the SQL schema migrations of the local
// vulnerability database. Files are named YYYYMMDDHHMM_<name>.sql; the
// timestamp is the migration version, which keeps concurrently written
// migrations from colliding.
package migrations

import "embed"

// FS holds the migration files at its root.
//
//go:embed *.sql
var FS embed.FS
