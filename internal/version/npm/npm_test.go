// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

type opts struct {
	Loose             bool `json:"loose"`
	IncludePrerelease bool `json:"includePrerelease"`
}

func (o opts) options() Options {
	return Options(o)
}

// fixtures is testdata/node-semver-fixtures.json: node-semver's own test
// fixtures converted to JSON.
type fixtures struct {
	ValidVersions []struct {
		Version             string
		Major, Minor, Patch uint64
		Prerelease, Build   []string
	} `json:"valid_versions"`
	InvalidVersions []struct {
		Version, Reason string
		opts
	} `json:"invalid_versions"`
	Comparisons []struct {
		Greater, Lesser string
		opts
	} `json:"comparisons"`
	Equality []struct {
		A, B string
		opts
	} `json:"equality"`
	RangeInclude []rangeCase `json:"range_include"`
	RangeExclude []rangeCase `json:"range_exclude"`
	RangeParse   []struct {
		Range string
		Want  *string
		opts
	} `json:"range_parse"`
}

type rangeCase struct {
	Range, Version string
	opts
}

func loadJSON(t *testing.T, name string, v any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

func loadFixtures(t *testing.T) fixtures {
	t.Helper()
	var f fixtures
	loadJSON(t, "node-semver-fixtures.json", &f)
	if len(f.RangeParse) == 0 || len(f.RangeInclude) == 0 {
		t.Fatal("fixtures are empty")
	}
	return f
}

func TestNodeValidVersions(t *testing.T) {
	for _, tt := range loadFixtures(t).ValidVersions {
		got, err := ParseVersion(tt.Version, false)
		if err != nil {
			t.Errorf("ParseVersion(%q): %v", tt.Version, err)
			continue
		}
		want := semver.Version{Major: tt.Major, Minor: tt.Minor, Patch: tt.Patch}
		if len(tt.Prerelease) > 0 {
			want.Prerelease = tt.Prerelease
		}
		if len(tt.Build) > 0 {
			want.Build = tt.Build
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("ParseVersion(%q) (-want +got):\n%s", tt.Version, diff)
		}
	}
}

func TestNodeInvalidVersions(t *testing.T) {
	for _, tt := range loadFixtures(t).InvalidVersions {
		if _, err := ParseVersion(tt.Version, tt.Loose); err == nil {
			t.Errorf("ParseVersion(%q, %v) succeeded; %s", tt.Version, tt.Loose, tt.Reason)
		} else if !errors.Is(err, ErrInvalidVersion) {
			t.Errorf("error %v does not wrap ErrInvalidVersion", err)
		}
	}
}

func mustCompare(t *testing.T, a, b string, loose bool) int {
	t.Helper()
	va, err := ParseVersion(a, loose)
	if err != nil {
		t.Fatalf("ParseVersion(%q, %v): %v", a, loose, err)
	}
	vb, err := ParseVersion(b, loose)
	if err != nil {
		t.Fatalf("ParseVersion(%q, %v): %v", b, loose, err)
	}
	return va.Compare(vb)
}

func TestNodeComparisons(t *testing.T) {
	for _, tt := range loadFixtures(t).Comparisons {
		if got := mustCompare(t, tt.Greater, tt.Lesser, tt.Loose); got != 1 {
			t.Errorf("compare(%q, %q) = %d, want 1", tt.Greater, tt.Lesser, got)
		}
		if got := mustCompare(t, tt.Lesser, tt.Greater, tt.Loose); got != -1 {
			t.Errorf("compare(%q, %q) = %d, want -1", tt.Lesser, tt.Greater, got)
		}
	}
}

func TestNodeEquality(t *testing.T) {
	for _, tt := range loadFixtures(t).Equality {
		if got := mustCompare(t, tt.A, tt.B, tt.Loose); got != 0 {
			t.Errorf("compare(%q, %q) = %d, want 0", tt.A, tt.B, got)
		}
	}
}

// satisfies mirrors node-semver's satisfies(): invalid input is false.
func satisfies(version, rng string, o Options) bool {
	r, err := ParseRange(rng, o)
	if err != nil {
		return false
	}
	return r.TestString(version)
}

func TestNodeRangeInclude(t *testing.T) {
	for _, tt := range loadFixtures(t).RangeInclude {
		if !satisfies(tt.Version, tt.Range, tt.options()) {
			t.Errorf("%q %+v should include %q", tt.Range, tt.opts, tt.Version)
		}
	}
}

func TestNodeRangeExclude(t *testing.T) {
	for _, tt := range loadFixtures(t).RangeExclude {
		if satisfies(tt.Version, tt.Range, tt.options()) {
			t.Errorf("%q %+v should exclude %q", tt.Range, tt.opts, tt.Version)
		}
	}
}

func TestNodeRangeParse(t *testing.T) {
	for _, tt := range loadFixtures(t).RangeParse {
		r, err := ParseRange(tt.Range, tt.options())
		if tt.Want == nil {
			if err == nil {
				t.Errorf("ParseRange(%q, %+v) = %q, want error", tt.Range, tt.opts, r)
			} else if !errors.Is(err, ErrInvalidRange) && !errors.Is(err, ErrInvalidVersion) {
				t.Errorf("unexpected error type %v", err)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseRange(%q, %+v): %v", tt.Range, tt.opts, err)
			continue
		}
		got := r.String()
		if got == "" {
			got = "*"
		}
		if got != *tt.Want {
			t.Errorf("ParseRange(%q, %+v) = %q, want %q", tt.Range, tt.opts, got, *tt.Want)
		}
		// Re-parsing the normalised form yields the same range.
		again, err := ParseRange(*tt.Want, Options{IncludePrerelease: tt.IncludePrerelease})
		if err != nil || again.String() != r.String() {
			t.Errorf("re-parse of %q = %v, %v; want %q", *tt.Want, again, err, r.String())
		}
	}
}

// differential is testdata/node-semver-differential.json, generated by
// running node-semver on pseudo-random inputs.
type differential struct {
	Generator string
	Ranges    []struct {
		Range string
		opts
		Want  *string
		Tests [][2]any
	}
	Versions []struct {
		Version string
		Loose   bool
		Want    *string
	}
	Compares []struct {
		A, B string
		Want int
	}
}

func TestNodeDifferential(t *testing.T) {
	var d differential
	loadJSON(t, "node-semver-differential.json", &d)
	if len(d.Ranges) == 0 || len(d.Versions) == 0 || len(d.Compares) == 0 {
		t.Fatal("differential corpus is empty")
	}
	valid := 0
	for _, tt := range d.Ranges {
		r, err := ParseRange(tt.Range, tt.options())
		if tt.Want == nil {
			if err == nil {
				t.Errorf("ParseRange(%q, %+v) = %q, want error", tt.Range, tt.opts, r)
			}
			continue
		}
		valid++
		if err != nil {
			t.Errorf("ParseRange(%q, %+v): %v", tt.Range, tt.opts, err)
			continue
		}
		if got := r.String(); got != *tt.Want {
			t.Errorf("ParseRange(%q, %+v) = %q, want %q", tt.Range, tt.opts, got, *tt.Want)
		}
		for _, c := range tt.Tests {
			v, want := c[0].(string), c[1].(bool)
			if got := r.TestString(v); got != want {
				t.Errorf("%q %+v test(%q) = %v, want %v", tt.Range, tt.opts, v, got, want)
			}
		}
	}
	for _, tt := range d.Versions {
		v, err := ParseVersion(tt.Version, tt.Loose)
		switch {
		case tt.Want == nil && err == nil:
			t.Errorf("ParseVersion(%q, %v) = %v, want error", tt.Version, tt.Loose, v)
		case tt.Want != nil && err != nil:
			t.Errorf("ParseVersion(%q, %v): %v", tt.Version, tt.Loose, err)
		case tt.Want != nil && format(v) != *tt.Want:
			t.Errorf("ParseVersion(%q, %v) = %q, want %q", tt.Version, tt.Loose, format(v), *tt.Want)
		}
	}
	for _, tt := range d.Compares {
		got, err := Compare(tt.A, tt.B)
		if err != nil || got != tt.Want {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", tt.A, tt.B, got, err, tt.Want)
		}
	}
	t.Logf("%s: %d ranges (%d valid), %d versions, %d comparisons", d.Generator, len(d.Ranges), valid, len(d.Versions), len(d.Compares))
}

func TestSatisfiesErrors(t *testing.T) {
	if _, err := Satisfies("not a version", "^1.0.0", Options{}); !errors.Is(err, ErrInvalidVersion) {
		t.Errorf("invalid version: err = %v", err)
	}
	if _, err := Satisfies("1.0.0", ">=1.0.0 <x.y", Options{}); err == nil {
		t.Error("invalid range: no error")
	}
	for _, tt := range []struct {
		version, rng string
		want         bool
	}{
		{"1.2.3", "^1.0.0", true},
		{"2.0.0", "^1.0.0", false},
		{"1.2.3-beta.1", "^1.2.3-beta.0", true},
		{"1.2.4-beta.1", "^1.2.3-beta.0", false},
		{"0.0.3", "^0.0.3", true},
		{"0.0.4", "^0.0.3", false},
		{"1.4.0", "~1.3.0 || >=1.4.0 <1.5.0", true},
		{"1.2.3", "1.2.0 - 1.2.3", true},
		{"1.2.4", "1.2.0 - 1.2", true},
		{"1.3.0", "1.2.0 - 1.2", false},
	} {
		got, err := Satisfies(tt.version, tt.rng, Options{})
		if err != nil || got != tt.want {
			t.Errorf("Satisfies(%q, %q) = %v, %v; want %v", tt.version, tt.rng, got, err, tt.want)
		}
	}
	got, err := Satisfies("1.2.4-beta.1", "^1.2.3", Options{IncludePrerelease: true})
	if err != nil || !got {
		t.Errorf("IncludePrerelease: got %v, %v", got, err)
	}
}

func TestComparator(t *testing.T) {
	var c domain.VersionComparator = Comparator{}
	if c.Ecosystem() != domain.EcosystemNPM {
		t.Errorf("Ecosystem() = %q", c.Ecosystem())
	}
	for _, tt := range []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.1", -1},
		{"v1.0.0", "1.0.0", 0},
		{"1.0.0+a", "1.0.0+b", 0},
		{"1.0.0-rc.1", "1.0.0", -1},
		{"1.0.0-beta.11", "1.0.0-beta.2", 1},
	} {
		got, err := c.Compare(tt.a, tt.b)
		if err != nil || got != tt.want {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", tt.a, tt.b, got, err, tt.want)
		}
	}
	for _, bad := range [][2]string{{"1.0", "1.0.0"}, {"1.0.0", "=1.0.0"}, {"1.0.0", "01.0.0"}, {"1.0.0", ""}} {
		if _, err := c.Compare(bad[0], bad[1]); err == nil {
			t.Errorf("Compare(%q, %q) succeeded", bad[0], bad[1])
		}
	}
}

func TestJSHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"1":                              "2",
		"01":                             "2",
		"9007199254740991":               "9007199254740992",
		"9007199254740993":               "9007199254740992",
		"999999999999999999999":          "1e+21",
		strings.Repeat("9", 30):          "1e+30",
		"123456789012345678901234567890": "1.2345678901234568e+29",
	} {
		if got := jsIncrement(in); got != want {
			t.Errorf("jsIncrement(%q) = %q, want %q", in, got, want)
		}
	}
	if got := jsSplitSpace(" a\u00a0 b "); !cmp.Equal(got, []string{"", "a", "b", ""}) {
		t.Errorf("jsSplitSpace = %q", got)
	}
	if got := jsLen("\U0001F600a"); got != 3 {
		t.Errorf("jsLen = %d", got)
	}
}
