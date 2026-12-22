// SPDX-License-Identifier: AGPL-3.0-or-later

package semver

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestParseValid(t *testing.T) {
	tests := []struct {
		in   string
		want Version
	}{
		// semver.org item 2, 9 and 10 examples.
		{"1.9.0", Version{Major: 1, Minor: 9}},
		{"1.10.0", Version{Major: 1, Minor: 10}},
		{"1.11.0", Version{Major: 1, Minor: 11}},
		{"1.0.0-alpha", Version{Major: 1, Prerelease: []string{"alpha"}}},
		{"1.0.0-alpha.1", Version{Major: 1, Prerelease: []string{"alpha", "1"}}},
		{"1.0.0-0.3.7", Version{Major: 1, Prerelease: []string{"0", "3", "7"}}},
		{"1.0.0-x.7.z.92", Version{Major: 1, Prerelease: []string{"x", "7", "z", "92"}}},
		{"1.0.0-x-y-z.--", Version{Major: 1, Prerelease: []string{"x-y-z", "--"}}},
		{"1.0.0-alpha+001", Version{Major: 1, Prerelease: []string{"alpha"}, Build: []string{"001"}}},
		{"1.0.0+20130313144700", Version{Major: 1, Build: []string{"20130313144700"}}},
		{"1.0.0-beta+exp.sha.5114f85", Version{Major: 1, Prerelease: []string{"beta"}, Build: []string{"exp", "sha", "5114f85"}}},
		{"1.0.0+21AF26D3----117B344092BD", Version{Major: 1, Build: []string{"21AF26D3----117B344092BD"}}},
		// Ported from the semver crate (Cargo) tests/test_version.rs, MIT
		// license, see internal/version/cargo/testdata/README.md.
		{"1.2.3", Version{Major: 1, Minor: 2, Patch: 3}},
		{"1.2.3-alpha1", Version{Major: 1, Minor: 2, Patch: 3, Prerelease: []string{"alpha1"}}},
		{"1.2.3+build5", Version{Major: 1, Minor: 2, Patch: 3, Build: []string{"build5"}}},
		{"1.2.3+5build", Version{Major: 1, Minor: 2, Patch: 3, Build: []string{"5build"}}},
		{"1.2.3-alpha1+build5", Version{Major: 1, Minor: 2, Patch: 3, Prerelease: []string{"alpha1"}, Build: []string{"build5"}}},
		{"1.2.3-1.alpha1.9+build5.7.3aedf", Version{Major: 1, Minor: 2, Patch: 3, Prerelease: []string{"1", "alpha1", "9"}, Build: []string{"build5", "7", "3aedf"}}},
		{"1.2.3-0a.alpha1.9+05build.7.3aedf", Version{Major: 1, Minor: 2, Patch: 3, Prerelease: []string{"0a", "alpha1", "9"}, Build: []string{"05build", "7", "3aedf"}}},
		{"0.4.0-beta.1+0851523", Version{Minor: 4, Prerelease: []string{"beta", "1"}, Build: []string{"0851523"}}},
		{"1.1.0-beta-10", Version{Major: 1, Minor: 1, Prerelease: []string{"beta-10"}}},
		{"18446744073709551615.0.0", Version{Major: 18446744073709551615}},
	}
	for _, tt := range tests {
		got, err := Parse(tt.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", tt.in, err)
			continue
		}
		if diff := cmp.Diff(tt.want, got); diff != "" {
			t.Errorf("Parse(%q) mismatch (-want +got):\n%s", tt.in, diff)
		}
		if s := got.String(); s != tt.in {
			t.Errorf("Parse(%q).String() = %q", tt.in, s)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	for _, in := range []string{
		"", "1", "1.2", "1.2.3.4", "v1.2.3", "=1.2.3", " 1.2.3", "1.2.3 ",
		"01.2.3", "1.02.3", "1.2.03", "1.2.3-01", "1.2.3-", "1.2.3+", "1.2.3-a..b",
		"1.2.3+a..b", "1.2.3-a_b", "1.2.3+a b", "1.2.3-+", "a.b.c", "1.2.c",
		"18446744073709551616.0.0", "1.2.3\x00", "1.2.3-alpha+build+more",
		"-1.2.3", "1.-2.3", "1.2.-3", "1..3", "1.2.3-ÿ",
	} {
		_, err := Parse(in)
		if err == nil {
			t.Errorf("Parse(%q) succeeded, want error", in)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%q) error %v does not wrap ErrInvalid", in, err)
		}
	}
}

// ascending lists versions in strictly increasing precedence.
var ascending = []string{
	// semver.org item 11.
	"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
	"1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "2.0.0",
	"2.1.0", "2.1.1",
	// Numeric identifiers compare numerically at any length.
	"2.1.2-1", "2.1.2-2", "2.1.2-10", "2.1.2-18446744073709551616",
	"2.1.2-99999999999999999999999", "2.1.2-100000000000000000000000",
	"2.1.2-A", "2.1.2-a", "2.1.2-a.0", "2.1.2-b",
	"2.1.2", "10.0.0", "18446744073709551615.0.0",
}

func TestCompareOrder(t *testing.T) {
	for i, a := range ascending {
		for j, b := range ascending {
			got, err := Compare(a, b)
			if err != nil {
				t.Fatal(err)
			}
			want := cmpInt(i, j)
			if got != want {
				t.Errorf("Compare(%q, %q) = %d, want %d", a, b, got, want)
			}
		}
	}
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func TestCompareIgnoresBuild(t *testing.T) {
	for _, p := range [][2]string{
		{"1.0.0+a", "1.0.0+b"},
		{"1.0.0", "1.0.0+20130313144700"},
		{"1.0.0-rc.1+x", "1.0.0-rc.1"},
	} {
		got, err := Compare(p[0], p[1])
		if err != nil || got != 0 {
			t.Errorf("Compare(%q, %q) = %d, %v; want 0, nil", p[0], p[1], got, err)
		}
	}
}

func TestCompareInvalid(t *testing.T) {
	if _, err := Compare("1.0.0", "1.0"); err == nil {
		t.Error("Compare with invalid b succeeded")
	}
	if _, err := Compare("x", "1.0.0"); err == nil {
		t.Error("Compare with invalid a succeeded")
	}
}

func TestMustParsePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("MustParse did not panic")
		}
	}()
	MustParse("nope")
}

func FuzzParse(f *testing.F) {
	for _, s := range ascending {
		f.Add(s, "1.0.0", "1.0.0-alpha")
	}
	f.Add("1.0.0+build", "1.0.0", "01.0.0")
	f.Add("1.2.3-a.b-c.0", "1.2.3-a.b-c.00", "")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		var vs []Version
		for _, s := range []string{a, b, c} {
			v, err := Parse(s)
			if err != nil {
				continue
			}
			// Strict parsing round-trips exactly.
			if v.String() != s {
				t.Fatalf("Parse(%q).String() = %q", s, v.String())
			}
			vs = append(vs, v)
		}
		checkTotalOrder(t, vs, Version.Compare)
	})
}

// checkTotalOrder verifies reflexivity, antisymmetry and transitivity of
// compare over every combination of vs.
func checkTotalOrder[V any](t *testing.T, vs []V, compare func(V, V) int) {
	t.Helper()
	for _, x := range vs {
		if compare(x, x) != 0 {
			t.Fatalf("compare(%v, %v) != 0", x, x)
		}
		for _, y := range vs {
			if sign(compare(x, y)) != -sign(compare(y, x)) {
				t.Fatalf("not antisymmetric: %v, %v", x, y)
			}
			for _, z := range vs {
				xy, yz, xz := compare(x, y), compare(y, z), compare(x, z)
				if xy <= 0 && yz <= 0 && xz > 0 {
					t.Fatalf("not transitive: %v <= %v <= %v but %v > %v", x, y, z, x, z)
				}
				if xy == 0 && yz == 0 && xz != 0 {
					t.Fatalf("equality not transitive: %v, %v, %v", x, y, z)
				}
			}
		}
	}
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func TestStringWithoutParts(t *testing.T) {
	v := Version{Major: 1, Minor: 2, Patch: 3}
	if v.IsPrerelease() || !strings.HasPrefix(v.String(), "1.2.3") {
		t.Errorf("unexpected %v", v)
	}
}
