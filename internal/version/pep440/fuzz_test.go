// SPDX-License-Identifier: AGPL-3.0-or-later

package pep440

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// seedVersions returns version strings from the differential table (valid
// and invalid) for fuzz corpora.
func seedVersions(f *testing.F) []string {
	f.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "differential.json"))
	if err != nil {
		f.Fatal(err)
	}
	var d struct {
		Versions   []diffVersion `json:"versions"`
		Specifiers []diffSpec    `json:"specifiers"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		f.Fatal(err)
	}
	var out []string
	for i, v := range d.Versions {
		if i%7 == 0 { // a representative subset keeps the seed run short
			out = append(out, v.In)
		}
	}
	for _, s := range d.Specifiers {
		out = append(out, s.In)
	}
	return out
}

// FuzzParse checks that parsing never panics and that normalization is
// idempotent and order-preserving.
func FuzzParse(f *testing.F) {
	for _, s := range seedVersions(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := Parse(s)
		if err != nil {
			return
		}
		norm := v.String()
		w, err := Parse(norm)
		if err != nil {
			t.Fatalf("normalized form %q of %q does not parse: %v", norm, s, err)
		}
		if w.String() != norm {
			t.Fatalf("Normalize not idempotent: %q -> %q -> %q", s, norm, w.String())
		}
		if v.Compare(w) != 0 || w.Compare(v) != 0 {
			t.Fatalf("%q and its normalized form %q compare unequal", s, norm)
		}
		pub, err := Parse(v.Public())
		if err != nil {
			t.Fatalf("public part %q of %q does not parse: %v", v.Public(), s, err)
		}
		// Dropping the local label never moves a version up.
		if c := pub.Compare(v); c > 0 || (c == 0) == v.HasLocal() {
			t.Fatalf("public %q compares %d to %q", v.Public(), c, s)
		}
		if _, err := Parse(v.BaseVersion()); err != nil {
			t.Fatalf("base version %q of %q does not parse: %v", v.BaseVersion(), s, err)
		}
	})
}

// FuzzCompare checks the total order properties of Compare: reflexivity,
// antisymmetry, transitivity, and agreement with normalized strings.
func FuzzCompare(f *testing.F) {
	seeds := seedVersions(f)
	for i := 0; i+2 < len(seeds); i += 3 {
		f.Add(seeds[i], seeds[i+1], seeds[i+2])
	}
	f.Add("1.0", "1.0.0", "1.0+0")
	f.Add("1.0.dev0", "1.0a0", "1.0a0.post0.dev0")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		va, errA := Parse(a)
		vb, errB := Parse(b)
		vc, errC := Parse(c)
		if errA != nil || errB != nil || errC != nil {
			return
		}
		if va2 := MustParse(a); va.Compare(va2) != 0 {
			t.Fatalf("%q != itself", a)
		}
		ab, ba := va.Compare(vb), vb.Compare(va)
		if ab != -ba {
			t.Fatalf("antisymmetry: Compare(%q,%q)=%d, Compare(%q,%q)=%d", a, b, ab, b, a, ba)
		}
		if va.String() == vb.String() && ab != 0 {
			t.Fatalf("%q and %q normalize equally but compare %d", a, b, ab)
		}
		bc, ac := vb.Compare(vc), va.Compare(vc)
		if ab <= 0 && bc <= 0 && ac > 0 {
			t.Fatalf("transitivity: %q <= %q <= %q but %q > %q", a, b, c, a, c)
		}
		if ab == 0 && bc == 0 && ac != 0 {
			t.Fatalf("transitivity of equality: %q == %q == %q but Compare(%q,%q)=%d", a, b, c, a, c, ac)
		}
		if got, err := (Comparator{}).Compare(a, b); err != nil || got != ab {
			t.Fatalf("Comparator.Compare(%q,%q) = %d, %v; want %d", a, b, got, err, ab)
		}
	})
}

// FuzzSpecifierSet checks that specifier parsing and matching never panic
// and that the string form round-trips.
func FuzzSpecifierSet(f *testing.F) {
	seeds := seedVersions(f)
	for i, s := range seeds {
		f.Add(s, seeds[(i*31)%len(seeds)])
	}
	f.Fuzz(func(t *testing.T, spec, ver string) {
		set, err := ParseSpecifierSet(spec)
		if err != nil {
			return
		}
		again, err := ParseSpecifierSet(set.String())
		if err != nil {
			t.Fatalf("String() %q of %q does not parse: %v", set.String(), spec, err)
		}
		if !again.Equal(set) || again.String() != set.String() {
			t.Fatalf("round trip of %q: %q -> %q", spec, set.String(), again.String())
		}
		v, err := Parse(ver)
		if err != nil {
			return
		}
		for _, opts := range []MatchOptions{{}, {Prereleases: Bool(true)}, {Prereleases: Bool(false), Installed: true}} {
			_, _ = set.Contains(v, opts)
		}
		_, _ = set.Filter([]Version{v}, nil)
	})
}
