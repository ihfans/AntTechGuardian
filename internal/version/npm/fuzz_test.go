// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

func FuzzParseVersion(f *testing.F) {
	for _, s := range []string{
		"1.2.3", "v1.2.3", " =1.2.3-beta.01 ", "1.2.3beta", "01.02.03", "1.2.3-0.a.10+b.1",
		"9007199254740991.0.0", "9007199254740992.0.0", "1.2.3-9007199254740993",
	} {
		f.Add(s, "1.2.3-alpha", "2.0.0", true)
		f.Add(s, "1.0.0", "v1.0.0+build", false)
	}
	f.Fuzz(func(t *testing.T, a, b, c string, loose bool) {
		var vs []semver.Version
		for _, s := range []string{a, b, c} {
			v, err := ParseVersion(s, loose)
			if err != nil {
				continue
			}
			if !loose {
				again, err := ParseVersion(v.String(), false)
				if err != nil || again.Compare(v) != 0 || format(again) != format(v) {
					t.Fatalf("round trip of %q via %q: %v, %v", s, v.String(), again, err)
				}
			}
			vs = append(vs, v)
		}
		checkTotalOrder(t, vs)
	})
}

func FuzzParseRange(f *testing.F) {
	for _, s := range []string{
		"^1.2.3", "~1.2", "1.x || >=2.5.0 || 5.0.0 - 7.2.3", ">= 1.2 < 2", "1.2.3-beta - 2",
		"~> +build 1", ">=*", "", "||", "<\u00a02.0.0", "^0.0.1-0", ">=01.02 <02", "> *",
	} {
		f.Add(s, "1.2.3", false, false)
		f.Add(s, "1.2.3-beta.1", true, true)
	}
	f.Fuzz(func(t *testing.T, rng, version string, loose, incPre bool) {
		o := Options{Loose: loose, IncludePrerelease: incPre}
		r, err := ParseRange(rng, o)
		if err != nil {
			return
		}
		got := r.TestString(version)
		if v, err := ParseVersion(version, loose); err == nil && r.Test(v) != got {
			t.Fatalf("Test and TestString disagree for %q on %q", rng, version)
		}
		if loose {
			return
		}
		// The normalised form parses to itself (node-semver's own
		// "parsing both yields same result" property).
		again, err := ParseRange(r.String(), Options{IncludePrerelease: incPre})
		if err != nil {
			t.Fatalf("normalised %q of %q does not parse: %v", r.String(), rng, err)
		}
		if again.String() != r.String() {
			t.Fatalf("normalised %q re-parses to %q", r.String(), again.String())
		}
		if v, err := ParseVersion(version, false); err == nil && again.Test(v) != r.Test(v) {
			t.Fatalf("normalised %q disagrees with %q on %q", r.String(), rng, version)
		}
	})
}

func checkTotalOrder(t *testing.T, vs []semver.Version) {
	t.Helper()
	sign := func(n int) int {
		switch {
		case n < 0:
			return -1
		case n > 0:
			return 1
		}
		return 0
	}
	for _, x := range vs {
		if x.Compare(x) != 0 { //nolint:gocritic // reflexivity is the property under test
			t.Fatalf("%v != itself", x)
		}
		for _, y := range vs {
			if sign(x.Compare(y)) != -sign(y.Compare(x)) {
				t.Fatalf("not antisymmetric: %v, %v", x, y)
			}
			for _, z := range vs {
				if x.Compare(y) <= 0 && y.Compare(z) <= 0 && x.Compare(z) > 0 {
					t.Fatalf("not transitive: %v, %v, %v", x, y, z)
				}
			}
		}
	}
}
