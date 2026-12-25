// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "path"

// IsPylock reports whether base, a file name without directory, is that of a
// standard Python lockfile: pylock.toml, or one with a name of its own such
// as pylock.dev.toml.
func IsPylock(base string) bool {
	ok, err := path.Match("pylock.*.toml", base)
	return base == "pylock.toml" || err == nil && ok
}
