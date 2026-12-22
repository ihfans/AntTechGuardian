// SPDX-License-Identifier: AGPL-3.0-or-later

package pep440

// Ports of the parametrized tests of pypa/packaging (tests/test_version.py
// and tests/test_specifiers.py). The vectors are extracted into
// testdata/pypa_vectors.json; see testdata/README.md for provenance and
// licensing.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

type paramSet struct {
	Names  []string `json:"names"`
	Values [][]any  `json:"values"`
}

type pypaModule struct {
	Constants map[string][]any      `json:"constants"`
	Tests     map[string][]paramSet `json:"tests"`
}

type pypaVectors struct {
	Modules map[string]pypaModule `json:"modules"`
}

func loadPypa(t *testing.T) pypaVectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "pypa_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v pypaVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// rows returns the parameter rows of an upstream test; single-name
// parametrizations are wrapped so every row is a slice.
func (v pypaVectors) rows(t *testing.T, module, test string) [][]any {
	t.Helper()
	sets, ok := v.Modules[module].Tests[test]
	if !ok || len(sets) != 1 {
		t.Fatalf("%s %s: %d parameter sets", module, test, len(sets))
	}
	if len(sets[0].Values) == 0 {
		t.Fatalf("%s %s: no rows", module, test)
	}
	return sets[0].Values
}

func (v pypaVectors) strings(t *testing.T, module, name string) []string {
	t.Helper()
	raw, ok := v.Modules[module].Constants[name]
	if !ok {
		t.Fatalf("%s: missing constant %s", module, name)
	}
	out := make([]string, len(raw))
	for i, x := range raw {
		out[i] = x.(string)
	}
	return out
}

// UnmarshalJSON lets single-value rows (strings) decode as one-element rows.
func (p *paramSet) UnmarshalJSON(b []byte) error {
	var raw struct {
		Names  []string          `json:"names"`
		Values []json.RawMessage `json:"values"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	p.Names = raw.Names
	for _, r := range raw.Values {
		var row []any
		if len(raw.Names) == 1 {
			var x any
			if err := json.Unmarshal(r, &x); err != nil {
				return err
			}
			row = []any{x}
		} else if err := json.Unmarshal(r, &row); err != nil {
			return err
		}
		p.Values = append(p.Values, row)
	}
	return nil
}

func numString(x any) string {
	switch n := x.(type) {
	case float64:
		return strconv.FormatInt(int64(n), 10)
	case nil:
		return ""
	}
	panic(fmt.Sprintf("not a number: %#v", x))
}

func TestPypaVersionValidity(t *testing.T) {
	v := loadPypa(t)
	for _, row := range v.rows(t, "test_version", "TestVersion.test_valid_versions") {
		if _, err := Parse(row[0].(string)); err != nil {
			t.Errorf("Parse(%q): %v", row[0], err)
		}
	}
	for _, row := range v.rows(t, "test_version", "TestVersion.test_invalid_versions") {
		if _, err := Parse(row[0].(string)); err == nil {
			t.Errorf("Parse(%q) accepted an invalid version", row[0])
		}
	}
}

func TestPypaVersionNormalization(t *testing.T) {
	v := loadPypa(t)
	for _, test := range []string{"TestVersion.test_normalized_versions", "TestVersion.test_version_str_repr"} {
		for _, row := range v.rows(t, "test_version", test) {
			got, err := Normalize(row[0].(string))
			if err != nil || got != row[1].(string) {
				t.Errorf("%s: Normalize(%q) = %q, %v; want %q", test, row[0], got, err, row[1])
			}
		}
	}
}

func TestPypaVersionProperties(t *testing.T) {
	v := loadPypa(t)
	mod := "test_version"
	check := func(test string, get func(Version) any, want func(any) any) {
		t.Helper()
		for _, row := range v.rows(t, mod, test) {
			ver := MustParse(row[0].(string))
			if g, w := get(ver), want(row[1]); fmt.Sprint(g) != fmt.Sprint(w) {
				t.Errorf("%s(%q) = %v, want %v", test, row[0], g, w)
			}
		}
	}
	ident := func(x any) any { return x }
	check("TestVersion.test_version_public", func(v Version) any { return v.Public() }, ident)
	check("TestVersion.test_version_base_version", func(v Version) any { return v.BaseVersion() }, ident)
	check("TestVersion.test_version_epoch", func(v Version) any { return v.Epoch() }, func(x any) any { return numString(x) })
	check("TestVersion.test_version_release", func(v Version) any { return v.Release() }, func(x any) any {
		var out []string
		for _, n := range x.([]any) {
			out = append(out, numString(n))
		}
		return out
	})
	check("TestVersion.test_version_local", func(v Version) any {
		if !v.HasLocal() {
			return nil
		}
		return v.Local()
	}, ident)
	check("TestVersion.test_version_pre", func(v Version) any {
		l, n, ok := v.Pre()
		if !ok {
			return nil
		}
		return []string{l, n}
	}, func(x any) any {
		if x == nil {
			return nil
		}
		p := x.([]any)
		return []string{p[0].(string), numString(p[1])}
	})
	optNum := func(n string, ok bool) any {
		if !ok {
			return nil
		}
		return n
	}
	optWant := func(x any) any {
		if x == nil {
			return nil
		}
		return numString(x)
	}
	check("TestVersion.test_version_dev", func(v Version) any { return optNum(v.Dev()) }, optWant)
	check("TestVersion.test_version_post", func(v Version) any { return optNum(v.Post()) }, optWant)
	check("TestVersion.test_version_is_prerelease", func(v Version) any { return v.IsPrerelease() }, ident)
	check("TestVersion.test_version_is_devrelease", func(v Version) any { return v.IsDevrelease() }, ident)
	check("TestVersion.test_version_is_postrelease", func(v Version) any { return v.IsPostrelease() }, ident)
}

// TestPypaVersionOrdering rebuilds upstream test_comparison_true/false: the
// VERSIONS list is sorted ascending with no two equal entries.
func TestPypaVersionOrdering(t *testing.T) {
	versions := loadPypa(t).strings(t, "test_version", "VERSIONS")
	for i, a := range versions {
		for j, b := range versions {
			got, err := Compare(a, b)
			if err != nil {
				t.Fatal(err)
			}
			if want := compareInt(i, j); got != want {
				t.Errorf("Compare(%q, %q) = %d, want %d", a, b, got, want)
			}
		}
	}
	// test_version_rc_and_c_equals, test_version_hash and the
	// major/minor/micro tests.
	if !MustParse("1.0rc1").Equal(MustParse("1.0c1")) {
		t.Error("1.0rc1 != 1.0c1")
	}
	if r := MustParse("2.1.3").Release(); r[0] != "2" || r[1] != "1" || r[2] != "3" {
		t.Errorf("release of 2.1.3 = %v", r)
	}
}

func TestPypaSpecifierValidity(t *testing.T) {
	v := loadPypa(t)
	mod := "test_specifiers"
	for _, s := range append(v.strings(t, mod, "SPECIFIERS"), v.strings(t, mod, "LEGACY_SPECIFIERS")...) {
		if _, err := ParseSpecifier(s); err != nil {
			t.Errorf("ParseSpecifier(%q): %v", s, err)
		}
		if _, err := ParseSpecifierSet(s); err != nil {
			t.Errorf("ParseSpecifierSet(%q): %v", s, err)
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifiers_invalid") {
		if sp, err := ParseSpecifier(row[0].(string)); err == nil {
			t.Errorf("ParseSpecifier(%q) accepted: %v", row[0], sp)
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifiers_normalized") {
		ver := row[0].(string)
		ops := []string{"~=", "==", "!=", "<=", ">=", "<", ">"}
		if containsByte(ver, '+') {
			ops = []string{"==", "!="}
		}
		for _, op := range ops {
			if _, err := ParseSpecifier(op + ver); err != nil {
				t.Errorf("ParseSpecifier(%q): %v", op+ver, err)
			}
		}
	}
}

func containsByte(s string, c byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return true
		}
	}
	return false
}

func TestPypaSpecifierStrings(t *testing.T) {
	v := loadPypa(t)
	mod := "test_specifiers"
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifiers_str_and_repr") {
		if got := MustParseSpecifier(row[0].(string)).String(); got != row[1] {
			t.Errorf("Specifier(%q).String() = %q, want %q", row[0], got, row[1])
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifierSet.test_specifiers_str_and_repr") {
		if got := MustParseSpecifierSet(row[0].(string)).String(); got != row[1] {
			t.Errorf("SpecifierSet(%q).String() = %q, want %q", row[0], got, row[1])
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifier_operator_property") {
		if got := MustParseSpecifier(row[0].(string)).Operator(); string(got) != row[1] {
			t.Errorf("Specifier(%q).Operator() = %q, want %q", row[0], got, row[1])
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifier_version_property") {
		if got := MustParseSpecifier(row[0].(string)).Version(); got != row[1] {
			t.Errorf("Specifier(%q).Version() = %q, want %q", row[0], got, row[1])
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifier.test_length") {
		if got := MustParseSpecifierSet(row[0].(string)).Len(); float64(got) != row[1] {
			t.Errorf("SpecifierSet(%q).Len() = %d, want %v", row[0], got, row[1])
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifier.test_iteration") {
		got := map[string]bool{}
		for _, sp := range MustParseSpecifierSet(row[0].(string)).Specifiers() {
			got[sp.String()] = true
		}
		want := map[string]bool{}
		for _, x := range row[1].([]any) {
			want[x.(string)] = true
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("SpecifierSet(%q) items = %v, want %v", row[0], got, want)
		}
	}
}

func TestPypaSpecifierEquality(t *testing.T) {
	v := loadPypa(t)
	mod := "test_specifiers"
	for _, test := range []string{
		"TestSpecifier.test_comparison_true", "TestSpecifier.test_comparison_false",
		"TestSpecifierSet.test_comparison_true", "TestSpecifierSet.test_comparison_false",
	} {
		truth := test[len(test)-4:] == "true"
		for _, row := range v.rows(t, mod, test) {
			l, r, op := row[0].(string), row[1].(string), row[2].(string)
			wantEq := (op == "eq") == truth
			if got := MustParseSpecifier(l).Equal(MustParseSpecifier(r)); got != wantEq {
				t.Errorf("%s: Specifier %q equal %q = %v, want %v", test, l, r, got, wantEq)
			}
			if got := MustParseSpecifierSet(l).Equal(MustParseSpecifierSet(r)); got != wantEq {
				t.Errorf("%s: SpecifierSet %q equal %q = %v, want %v", test, l, r, got, wantEq)
			}
		}
	}
	for _, test := range []string{"TestSpecifier.test_comparison_canonicalizes", "TestSpecifierSet.test_comparison_canonicalizes"} {
		for _, row := range v.rows(t, mod, test) {
			if !MustParseSpecifier(row[0].(string)).Equal(MustParseSpecifier(row[1].(string))) ||
				!MustParseSpecifierSet(row[0].(string)).Equal(MustParseSpecifierSet(row[1].(string))) {
				t.Errorf("%s: %q != %q", test, row[0], row[1])
			}
		}
	}
	// test_specifier_equal_for_compatible_operator
	if MustParseSpecifier("~=1.18.0").Equal(MustParseSpecifier("~=1.18")) {
		t.Error("~=1.18.0 equals ~=1.18")
	}
}

func TestPypaSpecifierContains(t *testing.T) {
	v := loadPypa(t)
	mod := "test_specifiers"
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifiers") {
		ver, spec, want := row[0].(string), row[1].(string), row[2].(bool)
		sp := MustParseSpecifier(spec).WithPrereleases(Bool(true))
		got, err := sp.Contains(MustParse(ver), MatchOptions{})
		if err != nil || got != want {
			t.Errorf("%q in %q = %v, %v; want %v", ver, spec, got, err, want)
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifiers_identity") {
		ver, spec, want := row[0].(string), row[1].(string), row[2].(bool)
		got, err := MustParseSpecifier(spec).Contains(MustParse(ver), MatchOptions{})
		if err != nil || got != want {
			t.Errorf("%q in %q = %v, %v; want %v", ver, spec, got, err, want)
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifier_prereleases_detection") {
		got, err := MustParseSpecifier(row[0].(string)).Prereleases()
		if err != nil || got != row[1].(bool) {
			t.Errorf("Specifier(%q).Prereleases() = %v, %v; want %v", row[0], got, err, row[1])
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifiers_prereleases") {
		sp, ver, want := MustParseSpecifier(row[0].(string)), MustParse(row[1].(string)), row[2].(bool)
		if got, _ := sp.Contains(ver, MatchOptions{}); got != want {
			t.Errorf("%v in %v = %v, want %v", ver, sp, got, want)
		}
		if got, _ := sp.WithPrereleases(Bool(!want)).Contains(ver, MatchOptions{}); got != !want {
			t.Errorf("%v in %v (prereleases=%v) = %v", ver, sp, !want, got)
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifierSet.test_comparison_ignores_local") {
		ver, spec, want := row[0].(string), row[1].(string), row[2].(bool)
		got, err := MustParseSpecifierSet(spec).Contains(MustParse(ver), MatchOptions{})
		if err != nil || got != want {
			t.Errorf("%q in set %q = %v, %v; want %v", ver, spec, got, err, want)
		}
	}
	empty := SpecifierSet{}.WithPrereleases(Bool(true))
	for _, row := range v.rows(t, mod, "TestSpecifierSet.test_empty_specifier") {
		if ok, err := empty.Contains(MustParse(row[0].(string)), MatchOptions{}); !ok || err != nil {
			t.Errorf("%q not in empty set: %v", row[0], err)
		}
	}
}

func optBool(x any) *bool {
	if x == nil {
		return nil
	}
	return Bool(x.(bool))
}

func parseAll(t *testing.T, xs []any) []Version {
	t.Helper()
	out := make([]Version, len(xs))
	for i, x := range xs {
		out[i] = MustParse(x.(string))
	}
	return out
}

func versionStrings(vs []Version) []string {
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.String()
	}
	return out
}

func TestPypaFilter(t *testing.T) {
	v := loadPypa(t)
	mod := "test_specifiers"
	for _, row := range v.rows(t, mod, "TestSpecifier.test_specifier_filter") {
		sp := MustParseSpecifier(row[0].(string))
		got, err := sp.Filter(parseAll(t, row[2].([]any)), optBool(row[1]))
		want := versionStrings(parseAll(t, row[3].([]any)))
		if err != nil || fmt.Sprint(versionStrings(got)) != fmt.Sprint(want) {
			t.Errorf("Specifier(%q).Filter(%v, %v) = %v, %v; want %v", row[0], row[2], row[1], versionStrings(got), err, want)
		}
	}
	for _, row := range v.rows(t, mod, "TestSpecifierSet.test_specifier_filter") {
		set := MustParseSpecifierSet(row[0].(string)).WithPrereleases(optBool(row[1]))
		got, err := set.Filter(parseAll(t, row[3].([]any)), optBool(row[2]))
		want := versionStrings(parseAll(t, row[4].([]any)))
		if err != nil || fmt.Sprint(versionStrings(got)) != fmt.Sprint(want) {
			t.Errorf("SpecifierSet(%q, %v).Filter(%v, %v) = %v, %v; want %v", row[0], row[1], row[3], row[2], versionStrings(got), err, want)
		}
	}
}

func TestPypaSpecifierSetCombine(t *testing.T) {
	v := loadPypa(t)
	for _, row := range v.rows(t, "test_specifiers", "TestSpecifierSet.test_specifiers_combine") {
		left, right, want := MustParseSpecifierSet(row[0].(string)), MustParseSpecifierSet(row[1].(string)), MustParseSpecifierSet(row[2].(string))
		for _, c := range []struct {
			l, r, want *bool
			err        bool
		}{
			{nil, nil, nil, false},
			{Bool(true), nil, Bool(true), false},
			{Bool(false), nil, Bool(false), false},
			{nil, Bool(true), Bool(true), false},
			{nil, Bool(false), Bool(false), false},
			{Bool(true), Bool(true), Bool(true), false},
			{Bool(false), Bool(false), Bool(false), false},
			{Bool(true), Bool(false), nil, true},
			{Bool(false), Bool(true), nil, true},
		} {
			got, err := left.WithPrereleases(c.l).Intersect(right.WithPrereleases(c.r))
			if c.err {
				if err == nil {
					t.Errorf("combining overrides %v and %v succeeded", *c.l, *c.r)
				}
				continue
			}
			if err != nil || !got.Equal(want) {
				t.Errorf("%v & %v = %v, %v; want %v", left, right, got, err, want)
			}
			if (got.prereleases == nil) != (c.want == nil) || (c.want != nil && *got.prereleases != *c.want) {
				t.Errorf("combined prereleases = %v, want %v", got.prereleases, c.want)
			}
		}
	}
}

// Non-parametrized upstream tests of TestSpecifierSet.
func TestPypaSpecifierSetPrereleases(t *testing.T) {
	devVersion := MustParse("1.0.dev1")
	contains := func(s SpecifierSet, v Version, opts MatchOptions) bool {
		t.Helper()
		ok, err := s.Contains(v, opts)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	// test_specifier_prereleases_explicit
	s := SpecifierSet{}
	if p, _ := s.Prereleases(); p != nil || contains(s, devVersion, MatchOptions{}) {
		t.Error("empty set admits pre-releases")
	}
	s = s.WithPrereleases(Bool(true))
	if p, _ := s.Prereleases(); p == nil || !*p || !contains(s, devVersion, MatchOptions{}) {
		t.Error("override true not honoured")
	}
	s = s.WithPrereleases(Bool(false))
	if contains(s, devVersion, MatchOptions{}) {
		t.Error("override false not honoured")
	}
	s = s.WithPrereleases(nil)
	if contains(s, devVersion, MatchOptions{}) {
		t.Error("reset override not honoured")
	}
	// test_specifier_contains_prereleases
	if !contains(SpecifierSet{}, devVersion, MatchOptions{Prereleases: Bool(true)}) {
		t.Error("prereleases=True ignored")
	}
	if contains(SpecifierSet{}.WithPrereleases(Bool(true)), devVersion, MatchOptions{Prereleases: Bool(false)}) {
		t.Error("prereleases=False ignored")
	}
	// test_specifier_contains_installed_prereleases
	compat := MustParseSpecifierSet("~=1.0")
	v := MustParse("1.0.0.dev1")
	if contains(compat, v, MatchOptions{Installed: true}) {
		t.Error("installed pre-release matched without prereleases")
	}
	if !contains(compat, v, MatchOptions{Prereleases: Bool(true), Installed: true}) {
		t.Error("installed pre-release with prereleases=True did not match")
	}
	compatPre := compat.WithPrereleases(Bool(true))
	if !contains(compatPre, v, MatchOptions{Installed: true}) {
		t.Error("installed pre-release with set override did not match")
	}
	if contains(compatPre, v, MatchOptions{Prereleases: Bool(false)}) {
		t.Error("prereleases=False did not exclude")
	}
	// test_contains_with_compatible_operator
	combo, err := MustParseSpecifierSet("~=1.18.0").Intersect(MustParseSpecifierSet("~=1.18"))
	if err != nil {
		t.Fatal(err)
	}
	if contains(combo, MustParse("1.19.5"), MatchOptions{}) || !contains(combo, MustParse("1.18.0"), MatchOptions{}) {
		t.Error("~=1.18.0,~=1.18 misbehaves")
	}
	// test_create_from_specifiers
	specs := []Specifier{MustParseSpecifier(">=1.0"), MustParseSpecifier("!=1.1"), MustParseSpecifier("!=1.2"), MustParseSpecifier("<2.0")}
	if set := NewSpecifierSet(specs...); set.Len() != 4 || set.String() != "!=1.1,!=1.2,<2.0,>=1.0" {
		t.Errorf("NewSpecifierSet = %v", set)
	}
}
