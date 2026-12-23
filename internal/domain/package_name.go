// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "strings"

// PackageNameKey returns the form of a package name under which two names
// of ecosystem e denote the same package. Advisories and scanned packages
// are compared by this key, while both keep their original spelling.
//
// For PyPI it is the normalized name of PEP 503: ASCII letters lowered and
// every run of "-", "_" and "." replaced by one "-", so "Django",
// "django" and "zope.interface"/"zope_interface" compare equal. Only ASCII
// is lowered, since valid PyPI names are ASCII; the database computes the
// same key with SQLite's lower(), which is ASCII-only too.
//
// Every other ecosystem compares names exactly: npm, Go module paths,
// crates.io, Pub and the rest publish one canonical spelling, which both
// lockfiles and advisories use.
func PackageNameKey(e Ecosystem, name string) string {
	if e != EcosystemPyPI {
		return name
	}
	var b strings.Builder
	b.Grow(len(name))
	sep := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c == '-' || c == '_' || c == '.':
			if !sep {
				b.WriteByte('-')
			}
			sep = true
			continue
		case 'A' <= c && c <= 'Z':
			c += 'a' - 'A'
		}
		sep = false
		b.WriteByte(c)
	}
	return b.String()
}
