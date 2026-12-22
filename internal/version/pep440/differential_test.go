// SPDX-License-Identifier: AGPL-3.0-or-later

package pep440

// Replays testdata/differential.json, a table of answers of the Python
// "packaging" library generated offline by testdata/gen_differential.py.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type diffVersion struct {
	In     string `json:"in"`
	Norm   string `json:"norm"`
	Base   string `json:"base"`
	Public string `json:"public"`
	Flags  string `json:"flags"`
}

type diffSpec struct {
	In      string  `json:"in"`
	OK      bool    `json:"ok"`
	Str     string  `json:"str"`
	Op      string  `json:"op"`
	Version string  `json:"version"`
	Pre     *bool   `json:"pre"`
	Auto    string  `json:"auto"`
	Allow   string  `json:"allow"`
	Deny    string  `json:"deny"`
	Filter  *string `json:"filter"`
}

type diffSet struct {
	In          string `json:"in"`
	OK          bool   `json:"ok"`
	Str         string `json:"str"`
	Len         int    `json:"len"`
	Pre         *bool  `json:"pre"`
	Auto        string `json:"auto"`
	Allow       string `json:"allow"`
	Deny        string `json:"deny"`
	Installed   string `json:"installed"`
	Filter      string `json:"filter"`
	FilterAllow string `json:"filter_allow"`
	FilterDeny  string `json:"filter_deny"`
}

type differential struct {
	PackagingVersion string        `json:"packaging_version"`
	Versions         []diffVersion `json:"versions"`
	Order            [][2]any      `json:"order"`
	SpecTargets      []string      `json:"spec_targets"`
	Specifiers       []diffSpec    `json:"specifiers"`
	Sets             []diffSet     `json:"sets"`
}

func loadDifferential(t *testing.T) differential {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "differential.json"))
	if err != nil {
		t.Fatal(err)
	}
	var d differential
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Versions) == 0 || len(d.Order) == 0 || len(d.Specifiers) == 0 || len(d.Sets) == 0 {
		t.Fatal("differential table is incomplete")
	}
	return d
}

func flagsOf(v Version) string {
	var b strings.Builder
	if v.IsPrerelease() {
		b.WriteByte('r')
	}
	if v.IsPostrelease() {
		b.WriteByte('p')
	}
	if v.IsDevrelease() {
		b.WriteByte('d')
	}
	return b.String()
}

func TestDifferentialVersions(t *testing.T) {
	d := loadDifferential(t)
	for _, want := range d.Versions {
		v, err := Parse(want.In)
		if want.Norm == "" {
			if err == nil {
				t.Errorf("Parse(%q) = %q, packaging rejects it", want.In, v)
			}
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q): %v, packaging accepts it as %q", want.In, err, want.Norm)
			continue
		}
		public := want.Public
		if public == "" {
			public = want.Norm
		}
		if v.String() != want.Norm || v.BaseVersion() != want.Base || v.Public() != public || flagsOf(v) != want.Flags {
			t.Errorf("Parse(%q) = %q base %q public %q flags %q; packaging: %q base %q public %q flags %q",
				want.In, v, v.BaseVersion(), v.Public(), flagsOf(v), want.Norm, want.Base, public, want.Flags)
		}
		// Normalization is idempotent.
		if n, err := Normalize(v.String()); err != nil || n != v.String() {
			t.Errorf("Normalize(%q) = %q, %v", v, n, err)
		}
	}
}

func TestDifferentialOrder(t *testing.T) {
	d := loadDifferential(t)
	vs := make([]Version, len(d.Order))
	ranks := make([]int, len(d.Order))
	for i, e := range d.Order {
		vs[i] = MustParse(e[0].(string))
		ranks[i] = int(e[1].(float64))
	}
	for i := range vs {
		for j := range vs {
			if got, want := vs[i].Compare(vs[j]), compareInt(ranks[i], ranks[j]); got != want {
				t.Fatalf("Compare(%q, %q) = %d, packaging says %d", d.Order[i][0], d.Order[j][0], got, want)
			}
		}
	}
}

// mask renders a boolean per target as T, F or E (error).
func mask(n int, f func(i int) (bool, error)) string {
	var b strings.Builder
	for i := range n {
		ok, err := f(i)
		switch {
		case err != nil:
			b.WriteByte('E')
		case ok:
			b.WriteByte('T')
		default:
			b.WriteByte('F')
		}
	}
	return b.String()
}

func filterMask(targets, kept []Version) string {
	keep := map[string]bool{}
	for _, v := range kept {
		keep[v.String()] = true
	}
	return mask(len(targets), func(i int) (bool, error) { return keep[targets[i].String()], nil })
}

func TestDifferentialSpecifiers(t *testing.T) {
	d := loadDifferential(t)
	targets := make([]Version, len(d.SpecTargets))
	for i, s := range d.SpecTargets {
		targets[i] = MustParse(s)
	}
	for _, want := range d.Specifiers {
		sp, err := ParseSpecifier(want.In)
		if !want.OK {
			if err == nil {
				t.Errorf("ParseSpecifier(%q) = %v, packaging rejects it", want.In, sp)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseSpecifier(%q): %v", want.In, err)
			continue
		}
		if sp.String() != want.Str || string(sp.Operator()) != want.Op || sp.Version() != want.Version {
			t.Errorf("ParseSpecifier(%q) = %q (%q, %q), packaging %q (%q, %q)", want.In, sp, sp.Operator(), sp.Version(), want.Str, want.Op, want.Version)
		}
		pre, err := sp.Prereleases()
		if (want.Pre == nil) != (err != nil) || (want.Pre != nil && pre != *want.Pre) {
			t.Errorf("Specifier(%q).Prereleases() = %v, %v; packaging %v", want.In, pre, err, want.Pre)
		}
		for _, c := range []struct {
			name string
			opts MatchOptions
			want string
		}{
			{"auto", MatchOptions{}, want.Auto},
			{"allow", MatchOptions{Prereleases: Bool(true)}, want.Allow},
			{"deny", MatchOptions{Prereleases: Bool(false)}, want.Deny},
		} {
			got := mask(len(targets), func(i int) (bool, error) { return sp.Contains(targets[i], c.opts) })
			if got != c.want {
				t.Errorf("Specifier(%q) contains (%s):\n got  %s\n want %s\n targets %v", want.In, c.name, got, c.want, d.SpecTargets)
			}
		}
		kept, err := sp.Filter(targets, nil)
		switch {
		case want.Filter == nil:
			if err == nil {
				t.Errorf("Specifier(%q).Filter succeeded, packaging fails", want.In)
			}
		case err != nil:
			t.Errorf("Specifier(%q).Filter: %v", want.In, err)
		case filterMask(targets, kept) != *want.Filter:
			t.Errorf("Specifier(%q).Filter:\n got  %s\n want %s", want.In, filterMask(targets, kept), *want.Filter)
		}
	}
}

func TestDifferentialSpecifierSets(t *testing.T) {
	d := loadDifferential(t)
	targets := make([]Version, len(d.SpecTargets))
	for i, s := range d.SpecTargets {
		targets[i] = MustParse(s)
	}
	for _, want := range d.Sets {
		set, err := ParseSpecifierSet(want.In)
		if !want.OK {
			if err == nil {
				t.Errorf("ParseSpecifierSet(%q) = %v, packaging rejects it", want.In, set)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseSpecifierSet(%q): %v", want.In, err)
			continue
		}
		if set.String() != want.Str || set.Len() != want.Len {
			t.Errorf("ParseSpecifierSet(%q) = %q (len %d), packaging %q (len %d)", want.In, set, set.Len(), want.Str, want.Len)
		}
		pre, err := set.Prereleases()
		if err != nil || (pre == nil) != (want.Pre == nil) || (pre != nil && *pre != *want.Pre) {
			t.Errorf("SpecifierSet(%q).Prereleases() = %v, %v; packaging %v", want.In, pre, err, want.Pre)
		}
		for _, c := range []struct {
			name string
			opts MatchOptions
			want string
		}{
			{"auto", MatchOptions{}, want.Auto},
			{"allow", MatchOptions{Prereleases: Bool(true)}, want.Allow},
			{"deny", MatchOptions{Prereleases: Bool(false)}, want.Deny},
			{"installed", MatchOptions{Installed: true}, want.Installed},
		} {
			got := mask(len(targets), func(i int) (bool, error) { return set.Contains(targets[i], c.opts) })
			if got != c.want {
				t.Errorf("SpecifierSet(%q) contains (%s):\n got  %s\n want %s", want.In, c.name, got, c.want)
			}
		}
		for _, c := range []struct {
			name string
			pre  *bool
			want string
		}{
			{"filter", nil, want.Filter},
			{"filter_allow", Bool(true), want.FilterAllow},
			{"filter_deny", Bool(false), want.FilterDeny},
		} {
			kept, err := set.Filter(targets, c.pre)
			if err != nil {
				t.Errorf("SpecifierSet(%q).Filter: %v", want.In, err)
				continue
			}
			if got := filterMask(targets, kept); got != c.want {
				t.Errorf("SpecifierSet(%q) %s:\n got  %s\n want %s", want.In, c.name, got, c.want)
			}
		}
	}
}
