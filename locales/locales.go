// SPDX-License-Identifier: AGPL-3.0-or-later

// Package locales embeds the antguard message catalogs.
//
// Catalogs live in one directory per language (en, id, ...) and one TOML
// file per feature (cli.toml, version.toml, ...). Every official language
// must define exactly the same message IDs; a test enforces this.
package locales

import "embed"

// FS holds every catalog as <lang>/<feature>.toml.
//
//go:embed */*.toml
var FS embed.FS
