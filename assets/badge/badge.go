// SPDX-License-Identifier: AGPL-3.0-or-later

// Package badge embeds the "by:sumberdev" attribution badges so that
// reporters can inline them without fetching anything over the network.
package badge

import "embed"

// File names of the badge variants.
const (
	Light = "by-sumberdev-light.svg"
	Dark  = "by-sumberdev-dark.svg"
)

// FS holds the badge SVG files.
//
//go:embed *.svg
var FS embed.FS
