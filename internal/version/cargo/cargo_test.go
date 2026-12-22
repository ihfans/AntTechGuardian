// SPDX-License-Identifier: AGPL-3.0-or-later

package cargo

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

// reqCase is ported from the semver crate's tests/test_version_req.rs
// (MIT OR Apache-2.0, see testdata/README.md).
type reqCase struct {
	req, display string // display "" means not checked
	match, none  []string
}

var reqCases = []reqCase{
	{"1.0.0", "^1.0.0", []string{"1.0.0", "1.1.0", "1.0.1"}, []string{"0.9.9", "0.10.0", "0.1.0", "1.0.0-pre", "1.0.1-pre"}},
	{"=1.0.0", "=1.0.0", []string{"1.0.0"}, []string{"1.0.1", "0.9.9", "0.10.0", "0.1.0", "1.0.0-pre"}},
	{"=0.9.0", "=0.9.0", []string{"0.9.0"}, []string{"0.9.1", "1.9.0", "0.0.9", "0.9.0-pre"}},
	{"=0.0.2", "=0.0.2", []string{"0.0.2"}, []string{"0.0.1", "0.0.3", "0.0.2-pre"}},
	{"=0.1.0-beta2.a", "=0.1.0-beta2.a", []string{"0.1.0-beta2.a"}, []string{"0.9.1", "0.1.0", "0.1.1-beta2.a", "0.1.0-beta2"}},
	{"=0.1.0+meta", "=0.1.0", []string{"0.1.0", "0.1.0+meta", "0.1.0+any"}, nil},
	{">= 1.0.0", ">=1.0.0", []string{"1.0.0", "2.0.0"}, []string{"0.1.0", "0.0.1", "1.0.0-pre", "2.0.0-pre"}},
	{">= 2.1.0-alpha2", ">=2.1.0-alpha2", []string{"2.1.0-alpha2", "2.1.0-alpha3", "2.1.0", "3.0.0"}, []string{"2.0.0", "2.1.0-alpha1", "2.0.0-alpha2", "3.0.0-alpha2"}},
	{"< 1.0.0", "<1.0.0", []string{"0.1.0", "0.0.1"}, []string{"1.0.0", "1.0.0-beta", "1.0.1", "0.9.9-alpha"}},
	{"<= 2.1.0-alpha2", "", []string{"2.1.0-alpha2", "2.1.0-alpha1", "2.0.0", "1.0.0"}, []string{"2.1.0", "2.2.0-alpha1", "2.0.0-alpha2", "1.0.0-alpha2"}},
	{">1.0.0-alpha, <1.0.0", "", []string{"1.0.0-beta"}, nil},
	{">1.0.0-alpha, <1.0", "", nil, []string{"1.0.0-beta"}},
	{">1.0.0-alpha, <1", "", nil, []string{"1.0.0-beta"}},
	{"> 0.0.9, <= 2.5.3", ">0.0.9, <=2.5.3", []string{"0.0.10", "1.0.0", "2.5.3"}, []string{"0.0.8", "2.5.4"}},
	{"0.3.0, 0.4.0", "^0.3.0, ^0.4.0", nil, []string{"0.0.8", "0.3.0", "0.4.0"}},
	{"<= 0.2.0, >= 0.5.0", "<=0.2.0, >=0.5.0", nil, []string{"0.0.8", "0.3.0", "0.5.1"}},
	{"0.1.0, 0.1.4, 0.1.6", "^0.1.0, ^0.1.4, ^0.1.6", []string{"0.1.6", "0.1.9"}, []string{"0.1.0", "0.1.4", "0.2.0"}},
	{">=0.5.1-alpha3, <0.6", ">=0.5.1-alpha3, <0.6", []string{"0.5.1-alpha3", "0.5.1-alpha4", "0.5.1-beta", "0.5.1", "0.5.5"}, []string{"0.5.1-alpha1", "0.5.2-alpha3", "0.5.5-pre", "0.5.0-pre", "0.6.0", "0.6.0-pre"}},
	{"~1", "", []string{"1.0.0", "1.0.1", "1.1.1"}, []string{"0.9.1", "2.9.0", "0.0.9"}},
	{"~1.2", "", []string{"1.2.0", "1.2.1"}, []string{"1.1.1", "1.3.0", "0.0.9"}},
	{"~1.2.2", "", []string{"1.2.2", "1.2.4"}, []string{"1.2.1", "1.9.0", "1.0.9", "2.0.1", "0.1.3"}},
	{"~1.2.3-beta.2", "", []string{"1.2.3", "1.2.4", "1.2.3-beta.2", "1.2.3-beta.4"}, []string{"1.3.3", "1.1.4", "1.2.3-beta.1", "1.2.4-beta.2"}},
	{"^1", "", []string{"1.1.2", "1.1.0", "1.2.1", "1.0.1"}, []string{"0.9.1", "2.9.0", "0.1.4", "1.0.0-beta1", "0.1.0-alpha", "1.0.1-pre"}},
	{"^1.1", "", []string{"1.1.2", "1.1.0", "1.2.1"}, []string{"0.9.1", "2.9.0", "1.0.1", "0.1.4"}},
	{"^1.1.2", "", []string{"1.1.2", "1.1.4", "1.2.1"}, []string{"0.9.1", "2.9.0", "1.1.1", "0.0.1", "1.1.2-alpha1", "1.1.3-alpha1", "2.9.0-alpha1"}},
	{"^0.1.2", "", []string{"0.1.2", "0.1.4"}, []string{"0.9.1", "2.9.0", "1.1.1", "0.0.1", "0.1.2-beta", "0.1.3-alpha", "0.2.0-pre"}},
	{"^0.5.1-alpha3", "", []string{"0.5.1-alpha3", "0.5.1-alpha4", "0.5.1-beta", "0.5.1", "0.5.5"}, []string{"0.5.1-alpha1", "0.5.2-alpha3", "0.5.5-pre", "0.5.0-pre", "0.6.0"}},
	{"^0.0.2", "", []string{"0.0.2"}, []string{"0.9.1", "2.9.0", "1.1.1", "0.0.1", "0.1.4"}},
	{"^0.0", "", []string{"0.0.2", "0.0.0"}, []string{"0.9.1", "2.9.0", "1.1.1", "0.1.4"}},
	{"^0", "", []string{"0.9.1", "0.0.2", "0.0.0"}, []string{"2.9.0", "1.1.1"}},
	{"^1.4.2-beta.5", "", []string{"1.4.2", "1.4.3", "1.4.2-beta.5", "1.4.2-beta.6", "1.4.2-c"}, []string{"0.9.9", "2.0.0", "1.4.2-alpha", "1.4.2-beta.4", "1.4.3-beta.5"}},
	{"*", "*", []string{"0.9.1", "2.9.0", "0.0.9", "1.0.1", "1.1.1"}, []string{"1.0.0-pre"}},
	{"x", "*", nil, nil},
	{"X", "*", nil, nil},
	{"1.*", "1.*", []string{"1.2.0", "1.2.1", "1.1.1", "1.3.0"}, []string{"0.0.9", "1.2.0-pre"}},
	{"1.x", "1.*", nil, nil},
	{"1.X", "1.*", nil, nil},
	{"1.*.*", "1.*", nil, nil},
	{"1.2.*", "1.2.*", []string{"1.2.0", "1.2.2", "1.2.4"}, []string{"1.9.0", "1.0.9", "2.0.1", "0.1.3", "1.2.2-pre"}},
	{"1.2.x", "1.2.*", nil, nil},
	{"1.2.X", "1.2.*", nil, nil},
	{"=2.1.1-really.0", "", []string{"2.1.1-really.0"}, nil},
	{"0.*.*", "0.*", []string{"0.5.0"}, nil},
	{"0.0.*", "0.0.*", nil, nil},
	{"1.2.3-alpha", "^1.2.3-alpha", nil, nil},
	{"2.X", "2.*", nil, nil},
	{"2", "^2", nil, nil},
	{"2.x.x", "2.*", nil, nil},
}

func TestReqCases(t *testing.T) {
	for _, tt := range reqCases {
		r, err := ParseReq(tt.req)
		if err != nil {
			t.Errorf("ParseReq(%q): %v", tt.req, err)
			continue
		}
		if tt.display != "" && r.String() != tt.display {
			t.Errorf("ParseReq(%q).String() = %q, want %q", tt.req, r.String(), tt.display)
		}
		for _, v := range tt.match {
			if !r.Matches(semver.MustParse(v)) {
				t.Errorf("%q should match %q", tt.req, v)
			}
		}
		for _, v := range tt.none {
			if r.Matches(semver.MustParse(v)) {
				t.Errorf("%q should not match %q", tt.req, v)
			}
		}
	}
}

func TestReqErrors(t *testing.T) {
	many := make([]string, 33)
	for i := range many {
		many[i] = ">" + string(rune('1'+i%9))
	}
	for _, in := range []string{
		"", "> 0.1.0,", "> 0.3.0, ,", "1.2.3 - 2.3.4", strings.Join(many, ", "),
		"> 0.0.9 <= 2.5.3", "=1.2.3 || =2.3.4", "1.1 || =1.2.3", "6.* || 8.* || >= 10.*",
		"\x00", ">= >= 0.0.2", ">== 0.0.2", "a.0.0", "1.0.0-", ">=", ">", "1.", "1.*.",
		"1.2.3+4.", "1.2.3-01", "1.2.3+4ÿ", "*.1", "1.*.1", ">=1.*.1",
		"*, 0.20.0-any", "0.20.0-any, *", "0.20.0-any, *, 1.0", "~>1.2", "\t1.2.3", "1.2-alpha",
	} {
		if r, err := ParseReq(in); err == nil {
			t.Errorf("ParseReq(%q) = %q, want error", in, r)
		} else if !errors.Is(err, ErrInvalidReq) {
			t.Errorf("ParseReq(%q) error %v does not wrap ErrInvalidReq", in, err)
		}
	}
	if _, err := ParseReq(strings.Join(many[:32], ", ")); err != nil {
		t.Errorf("32 comparators: %v", err)
	}
}

func TestLeadingDigitInPreAndBuild(t *testing.T) {
	for _, op := range []string{"=", ">", ">=", "<", "<=", "~", "^"} {
		for _, v := range []string{"1.2.3-1a", "1.2.3+1a", "1.2.3-01a", "1.2.3+01", "1.2.3-1+1", "1.2.3-1-1+1-1-1", "1.2.3-1a+1a", "1.2.3-1a-1a+1a-1a-1a"} {
			if _, err := ParseReq(op + " " + v); err != nil {
				t.Errorf("ParseReq(%q): %v", op+" "+v, err)
			}
		}
	}
}

// corpus is testdata/semver-crate-differential.json, generated by running
// the semver crate on pseudo-random requirements and versions.
type corpus struct {
	Generator string
	Reqs      []struct {
		Req   string
		Want  *string
		Tests [][2]any
	}
	Versions []struct {
		Version string
		Want    *string
	}
	Compares []struct {
		A, B string
		Want int
	}
}

func TestSemverCrateDifferential(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "semver-crate-differential.json"))
	if err != nil {
		t.Fatal(err)
	}
	var c corpus
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Reqs) == 0 || len(c.Versions) == 0 || len(c.Compares) == 0 {
		t.Fatal("corpus is empty")
	}
	valid := 0
	for _, tt := range c.Reqs {
		r, err := ParseReq(tt.Req)
		if tt.Want == nil {
			if err == nil {
				t.Errorf("ParseReq(%q) = %q, want error", tt.Req, r)
			}
			continue
		}
		valid++
		if err != nil {
			t.Errorf("ParseReq(%q): %v", tt.Req, err)
			continue
		}
		if r.String() != *tt.Want {
			t.Errorf("ParseReq(%q) = %q, want %q", tt.Req, r, *tt.Want)
		}
		for _, m := range tt.Tests {
			v, want := m[0].(string), m[1].(bool)
			if got := r.Matches(semver.MustParse(v)); got != want {
				t.Errorf("%q matches %q = %v, want %v", tt.Req, v, got, want)
			}
		}
	}
	for _, tt := range c.Versions {
		v, err := ParseVersion(tt.Version)
		switch {
		case tt.Want == nil && err == nil:
			t.Errorf("ParseVersion(%q) = %v, want error", tt.Version, v)
		case tt.Want != nil && err != nil:
			t.Errorf("ParseVersion(%q): %v", tt.Version, err)
		case tt.Want != nil && v.String() != *tt.Want:
			t.Errorf("ParseVersion(%q) = %q, want %q", tt.Version, v, *tt.Want)
		}
	}
	cmpr := Comparator{}
	for _, tt := range c.Compares {
		got, err := cmpr.Compare(tt.A, tt.B)
		if err != nil || got != tt.Want {
			t.Errorf("Compare(%q, %q) = %d, %v; want %d", tt.A, tt.B, got, err, tt.Want)
		}
	}
	t.Logf("%s: %d requirements (%d valid), %d versions, %d comparisons", c.Generator, len(c.Reqs), valid, len(c.Versions), len(c.Compares))
}

func TestSatisfies(t *testing.T) {
	got, err := Satisfies("1.4.0", ">=1.2, <1.5")
	if err != nil || !got {
		t.Errorf("Satisfies = %v, %v", got, err)
	}
	if _, err := Satisfies("1.4", "^1"); err == nil {
		t.Error("invalid version accepted")
	}
	if _, err := Satisfies("1.4.0", "^1 || ^2"); err == nil {
		t.Error("invalid requirement accepted")
	}
}

func TestComparator(t *testing.T) {
	var c domain.VersionComparator = Comparator{}
	if c.Ecosystem() != domain.EcosystemCratesIO {
		t.Errorf("Ecosystem() = %q", c.Ecosystem())
	}
	if n, err := c.Compare("1.0.0-alpha.1", "1.0.0-alpha.beta"); err != nil || n != -1 {
		t.Errorf("Compare = %d, %v", n, err)
	}
	for _, bad := range []string{"v1.0.0", "1.0", "1.0.0 ", "01.0.0"} {
		if _, err := c.Compare(bad, "1.0.0"); err == nil {
			t.Errorf("Compare(%q) succeeded", bad)
		}
	}
}

func FuzzParseReq(f *testing.F) {
	for _, tt := range reqCases {
		f.Add(tt.req, "1.2.3")
	}
	f.Add(">=1.2.3-alpha.1, <2", "1.2.3-alpha.2")
	f.Add("~1.2.3-beta.2", "1.2.4")
	f.Fuzz(func(t *testing.T, req, version string) {
		r, err := ParseReq(req)
		if err != nil {
			return
		}
		// The display form parses back to an equivalent requirement.
		again, err := ParseReq(r.String())
		if err != nil {
			t.Fatalf("display %q of %q does not parse: %v", r.String(), req, err)
		}
		if again.String() != r.String() {
			t.Fatalf("display %q re-parses to %q", r.String(), again.String())
		}
		if v, err := ParseVersion(version); err == nil && again.Matches(v) != r.Matches(v) {
			t.Fatalf("%q and %q disagree on %q", req, r.String(), version)
		}
	})
}
