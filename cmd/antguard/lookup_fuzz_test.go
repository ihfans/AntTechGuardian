// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"
	"unicode/utf8"
)

// FuzzParsePackageQuery checks that arbitrary package arguments never
// panic, yield a name when accepted, and print safely.
func FuzzParsePackageQuery(f *testing.F) {
	for _, s := range []string{"lodash", "@babel/core@7.0.0", "pkg:npm/%40babel/core@7.0.0", "pkg:golang/github.com/a/b@v1", "@", "a@", "pkg:", hostile} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		q, err := parsePackageQuery(s)
		if err == nil && q.Name == "" {
			t.Fatalf("%q accepted without a name", s)
		}
		p := prose(s)
		assertPrintable(t, "prose", p)
		if !utf8.ValidString(p) {
			t.Fatalf("prose(%q) is not UTF-8", s)
		}
		_ = rangeText(s)
	})
}
