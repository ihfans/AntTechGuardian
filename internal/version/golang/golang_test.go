// SPDX-License-Identifier: AGPL-3.0-or-later

package golang

import (
	"errors"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// ascending lists versions in strictly increasing order. The pseudo-versions
// follow https://go.dev/ref/mod#pseudo-versions: each sorts after its base
// version and before the next tagged version.
var ascending = []string{
	"v0.0.0-20180101000000-aaaaaaaaaaaa",
	"v0.0.0-20190101000000-bbbbbbbbbbbb", // form 1: no base version
	"v0.1.0",
	"v1.0.0-alpha",
	"v1.0.0-alpha.0.20190101000000-cccccccccccc", // form 2: base v1.0.0-alpha
	"v1.0.0-beta",
	"v1.0.0",
	"v1.0.1-0.20190101000000-dddddddddddd", // form 3: base v1.0.0
	"v1.0.1-0.20200101000000-dddddddddddd",
	"v1.0.1-rc.1",
	"v1.0.1",
	"v2.0.0+incompatible",
	"v2.0.1-0.20200101000000-eeeeeeeeeeee+incompatible",
	"v2.1.0",
	"v10.0.0",
}

func TestCompareOrder(t *testing.T) {
	for i, a := range ascending {
		for j, b := range ascending {
			got, err := Compare(a, b)
			if err != nil {
				t.Fatal(err)
			}
			if want := cmpInt(i, j); got != want {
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

func TestToolchainOrder(t *testing.T) {
	// Go releases in order, mixing tags and the semantic versions OSV
	// records for the standard library.
	order := []string{"go1", "go1.9.2", "1.20.14", "go1.21beta1", "go1.21rc1", "1.21.0-rc.2", "go1.21", "go1.21.1", "v1.21.2", "go1.22.0"}
	for i, a := range order {
		for j, b := range order {
			got, err := Compare(a, b)
			if err != nil {
				t.Fatal(err)
			}
			if want := cmpInt(i, j); got != want {
				t.Errorf("Compare(%q, %q) = %d, want %d", a, b, got, want)
			}
		}
	}
}

func TestEqual(t *testing.T) {
	for _, p := range [][2]string{
		{"1.2.3", "v1.2.3"},
		{"go1.21", "1.21.0"},
		{"go1.21.0", "v1.21.0"},
		{"go1.21rc2", "1.21.0-rc.2"},
		{"go1.19beta1", "v1.19.0-beta.1"},
		{"go1", "1.0.0"},
		{"v2.0.0+incompatible", "v2.0.0"},
		{"0.0.0-20191109021931-daa7c04131f5", "v0.0.0-20191109021931-daa7c04131f5"},
	} {
		got, err := Compare(p[0], p[1])
		if err != nil || got != 0 {
			t.Errorf("Compare(%q, %q) = %d, %v; want 0", p[0], p[1], got, err)
		}
	}
}

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3":                     "v1.2.3",
		"v1.2.3-rc.1":               "v1.2.3-rc.1",
		"3.0.0+incompatible":        "v3.0.0+incompatible",
		"go1.21rc2":                 "v1.21.0-rc.2",
		"go1.9.2rc2":                "v1.9.2-rc.2",
		"go1.8.1-pre1":              "v1.8.1-pre.1",
		"go1.22.5":                  "v1.22.5",
		"v1.2.4-0.20191109021931-x": "v1.2.4-0.20191109021931-x",
	} {
		got, err := Canonical(in)
		if err != nil || got != want {
			t.Errorf("Canonical(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestInvalid(t *testing.T) {
	for _, in := range []string{
		"", "v", "v1", "v1.2", "1", "1.2", "V1.2.3", "v01.2.3", "v1.02.3", " v1.2.3", "v1.2.3 ",
		"v1.2.3+build", "v1.2.3+incompatible", "v0.1.0+incompatible", "v2.0.0+incompatible.1",
		"v1.2.3-", "v1.2.3-01", "go1.0", "go1.21.x", "go", "golang", "go1.21 X:boringcrypto",
		"go1.21rc", "go01.21", "latest", "master", "v1.2.3.4",
	} {
		_, err := Canonical(in)
		if err == nil {
			t.Errorf("Canonical(%q) succeeded", in)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("Canonical(%q) error %v does not wrap ErrInvalid", in, err)
		}
		if _, err := Compare(in, "v1.0.0"); err == nil {
			t.Errorf("Compare(%q, v1.0.0) succeeded", in)
		}
		if _, err := Compare("v1.0.0", in); err == nil {
			t.Errorf("Compare(v1.0.0, %q) succeeded", in)
		}
	}
}

func TestIsPseudoVersion(t *testing.T) {
	for in, want := range map[string]bool{
		"v0.0.0-20191109021931-daa7c04131f5":                true,
		"0.0.0-20191109021931-daa7c04131f5":                 true,
		"v1.2.4-0.20191109021931-daa7c04131f5":              true,
		"v1.2.3-pre.0.20191109021931-daa7c04131f5":          true,
		"v2.0.1-0.20191109021931-daa7c04131f5+incompatible": true,
		"v1.2.3":       false,
		"v1.2.3-rc.1":  false,
		"go1.21":       false,
		"not-a-semver": false,
	} {
		if got := IsPseudoVersion(in); got != want {
			t.Errorf("IsPseudoVersion(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestComparator(t *testing.T) {
	var c domain.VersionComparator = Comparator{}
	if c.Ecosystem() != domain.EcosystemGo {
		t.Errorf("Ecosystem() = %q", c.Ecosystem())
	}
	if n, err := c.Compare("v1.0.0", "v1.0.1-0.20190101000000-dddddddddddd"); err != nil || n != -1 {
		t.Errorf("Compare = %d, %v", n, err)
	}
	if _, err := c.Compare("v1.0", "v1.0.0"); err == nil {
		t.Error("shorthand accepted")
	}
}

func FuzzCompare(f *testing.F) {
	for _, s := range ascending {
		f.Add(s, "go1.21rc2", "1.21.0")
	}
	f.Add("go1.9.2rc2", "v1.2.3-pre.0.20191109021931-daa7c04131f5", "v1")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		var vs []string
		for _, s := range []string{a, b, c} {
			v, err := Canonical(s)
			if err != nil {
				continue
			}
			if again, err := Canonical(v); err != nil || again != v {
				t.Fatalf("Canonical(%q) = %q is not stable: %q, %v", s, v, again, err)
			}
			vs = append(vs, s)
		}
		cmp := func(x, y string) int {
			n, err := Compare(x, y)
			if err != nil {
				t.Fatalf("Compare(%q, %q): %v", x, y, err)
			}
			return n
		}
		for _, x := range vs {
			if cmp(x, x) != 0 {
				t.Fatalf("%q != itself", x)
			}
			for _, y := range vs {
				if cmp(x, y) != -cmp(y, x) {
					t.Fatalf("not antisymmetric: %q, %q", x, y)
				}
				for _, z := range vs {
					if cmp(x, y) <= 0 && cmp(y, z) <= 0 && cmp(x, z) > 0 {
						t.Fatalf("not transitive: %q, %q, %q", x, y, z)
					}
				}
			}
		}
	})
}
