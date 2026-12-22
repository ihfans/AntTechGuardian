// SPDX-License-Identifier: AGPL-3.0-or-later

package pep440

import (
	"errors"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// pythonWhitespace lists the code points for which Python 3.9's
// str.isspace() (and the regular expression class \s) is true.
var pythonWhitespace = []rune{
	0x9, 0xa, 0xb, 0xc, 0xd, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x85, 0xa0, 0x1680,
	0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008,
	0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
}

func TestIsPySpace(t *testing.T) {
	want := map[rune]bool{}
	for _, r := range pythonWhitespace {
		want[r] = true
	}
	for r := rune(0); r <= 0x10ffff; r++ {
		if isPySpace(r) != want[r] {
			t.Errorf("isPySpace(%U) = %v", r, isPySpace(r))
		}
	}
}

func TestComparator(t *testing.T) {
	var c domain.VersionComparator = Comparator{}
	if c.Ecosystem() != domain.EcosystemPyPI {
		t.Errorf("Ecosystem() = %q", c.Ecosystem())
	}
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0.0", 0},
		{"1.0.dev0", "1.0a0", -1},
		{"1.0a0", "1.0a0.post0.dev0", -1},
		{"1.0a0.post0.dev0", "1.0a0.post0", -1},
		{"1.0", "1.0.post0.dev0", -1},
		{"1.0+abc", "1.0+1", -1},
		{"1.0+1.a", "1.0+1", 1},
		{"1.0", "1.0+0", -1},
		{"2!0.1", "1!99", 1},
		{"V1.0RC1", "1.0c1", 0},
		{"99999999999999999999999999999", "99999999999999999999999999998", 1},
		{"1.0.post00000000000000000000000000001", "1.0.post1", 0},
		{"1.0+000000000000000000000000000002", "1.0+10", -1},
	} {
		got, err := c.Compare(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", tc.a, tc.b, got, err, tc.want)
		}
	}
	for _, bad := range [][2]string{{"1.0", "foo"}, {"", "1.0"}, {"1.0poſt1", "1.0"}, {"1.0+\u212a", "1.0"}} {
		if _, err := c.Compare(bad[0], bad[1]); !errors.Is(err, ErrInvalidVersion) {
			t.Errorf("Compare(%q, %q) error = %v, want ErrInvalidVersion", bad[0], bad[1], err)
		}
	}
}

func TestAccessors(t *testing.T) {
	v := MustParse("  V1!02.0.3-RC.4_rev5.DEV-6+Ubuntu-1.007 \t")
	if got := v.String(); got != "1!2.0.3rc4.post5.dev6+ubuntu.1.7" {
		t.Errorf("String() = %q", got)
	}
	if v.Epoch() != "1" || strings.Join(v.Release(), ".") != "2.0.3" || v.Local() != "ubuntu.1.7" || !v.HasLocal() {
		t.Errorf("accessors: %q %v %q", v.Epoch(), v.Release(), v.Local())
	}
	if l, n, ok := v.Pre(); l != PreRC || n != "4" || !ok {
		t.Errorf("Pre() = %q %q %v", l, n, ok)
	}
	if n, ok := v.Post(); n != "5" || !ok {
		t.Errorf("Post() = %q %v", n, ok)
	}
	if n, ok := v.Dev(); n != "6" || !ok {
		t.Errorf("Dev() = %q %v", n, ok)
	}
	r := v.Release()
	r[0] = "mutated"
	if v.Release()[0] != "2" {
		t.Error("Release() exposes internal state")
	}
	if !IsValid("1.0") || IsValid("1.0.") {
		t.Error("IsValid wrong")
	}
	if _, err := Normalize("nope"); !errors.Is(err, ErrInvalidVersion) {
		t.Errorf("Normalize error = %v", err)
	}
	if _, err := Compare("1", "x"); err == nil {
		t.Error("Compare accepted an invalid version")
	}
}

func TestMustPanics(t *testing.T) {
	for name, f := range map[string]func(){
		"MustParse":             func() { MustParse("x") },
		"MustParseSpecifier":    func() { MustParseSpecifier("x") },
		"MustParseSpecifierSet": func() { MustParseSpecifierSet(">=1,x") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s did not panic", name)
				}
			}()
			f()
		}()
	}
}

func TestSpecifierErrors(t *testing.T) {
	if _, err := ParseSpecifierSet(">=1.0,=>2"); !errors.Is(err, ErrInvalidSpecifier) {
		t.Errorf("error = %v, want ErrInvalidSpecifier", err)
	}
	// packaging raises InvalidVersion when it must detect pre-releases from
	// an "===" operand that is not a version; so does this package.
	arb := MustParseSpecifier("===foobar")
	v := MustParse("1.0")
	if _, err := arb.Contains(v, MatchOptions{}); !errors.Is(err, ErrInvalidVersion) {
		t.Errorf("Contains error = %v", err)
	}
	if ok, err := arb.Contains(v, MatchOptions{Prereleases: Bool(true)}); ok || err != nil {
		t.Errorf("Contains with explicit prereleases = %v, %v", ok, err)
	}
	// Filter only consults detection for matching pre-releases, which an
	// operand that is not a version can never match.
	if got, err := arb.Filter([]Version{MustParse("1.0a1")}, nil); err != nil || len(got) != 0 {
		t.Errorf("Filter = %v, %v", got, err)
	}
	set := NewSpecifierSet(arb)
	if _, err := set.Contains(v, MatchOptions{}); err == nil {
		t.Error("set Contains did not report the detection error")
	}
	if _, err := set.Filter([]Version{v}, nil); err == nil {
		t.Error("set Filter did not report the detection error")
	}
	// A specifier that admits pre-releases decides the set without error.
	mixed := NewSpecifierSet(arb, MustParseSpecifier(">=1.0a1"))
	if p, err := mixed.Prereleases(); err != nil || p == nil || !*p {
		t.Errorf("mixed Prereleases() = %v, %v", p, err)
	}
	if _, err := MustParseSpecifierSet("<2").WithPrereleases(Bool(true)).Intersect(MustParseSpecifierSet(">1").WithPrereleases(Bool(false))); !errors.Is(err, ErrConflictingPrereleases) {
		t.Errorf("Intersect error = %v", err)
	}
}

func TestArbitraryEquality(t *testing.T) {
	for _, tc := range []struct {
		spec, ver string
		want      bool
	}{
		{"===1.0+K", "1.0+k", true},
		{"===1.0+\u212a", "1.0+k", true}, // KELVIN SIGN lower-cases to "k" in Python
		{"===1.0+\u0130", "1.0+i", false},
		{"===1.0", "1.0.0", false},
		{"===V1.0", "1.0", false},
		{"===1.0", "1.0+abc", false},
	} {
		got, err := MustParseSpecifier(tc.spec).Contains(MustParse(tc.ver), MatchOptions{Prereleases: Bool(true)})
		if err != nil || got != tc.want {
			t.Errorf("%q in %q = %v, %v; want %v", tc.ver, tc.spec, got, err, tc.want)
		}
	}
}

func TestWithPrereleasesCopies(t *testing.T) {
	b := true
	sp := MustParseSpecifier(">=1.0").WithPrereleases(&b)
	set := MustParseSpecifierSet(">=1.0").WithPrereleases(&b)
	b = false
	if p, _ := sp.Prereleases(); !p {
		t.Error("Specifier override aliases the caller's bool")
	}
	if p, _ := set.Prereleases(); p == nil || !*p {
		t.Error("SpecifierSet override aliases the caller's bool")
	}
}

func TestCompatibleQuirks(t *testing.T) {
	// packaging derives the "~=" prefix from the operand as written, so a
	// leading "v" or an upper-case ".RC" label changes the result. These
	// expectations were checked against packaging 25.0.
	for _, tc := range []struct {
		spec, ver string
		want      bool
	}{
		{"~=v1.0", "1.5", false},
		{"~=1.0.RC1", "1.5", false},
		{"~=1.0.rc1", "1.5", true},
		{"~=2.2.post3", "2.3", true},
		{"~=1.4.5", "1.4.9", true},
		{"~=1.4.5", "1.5.0", false},
		{"~=1!1.0", "1!1.9", true},
		{"~=1!1.0", "1.9", false},
	} {
		got, err := MustParseSpecifier(tc.spec).Contains(MustParse(tc.ver), MatchOptions{})
		if err != nil || got != tc.want {
			t.Errorf("%q in %q = %v, %v; want %v", tc.ver, tc.spec, got, err, tc.want)
		}
	}
}
