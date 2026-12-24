// SPDX-License-Identifier: AGPL-3.0-or-later

package actions

import (
	"errors"
	"strings"
	"testing"
)

func TestCompareOrder(t *testing.T) {
	// Each row holds spellings of one version; the rows ascend.
	rows := [][]string{
		{"0", "v0", "0.0.0"},
		{"0.0.3", "v0.0.3"},
		{"1.0.0-alpha", "v1.0.0-alpha"},
		{"1.0.0-alpha.2"},
		{"1.0.0-alpha.10"},
		{"1.0.0-rc.1"},
		{"1", "v1", "V1", "1.0", "1.0.0", "refs/tags/v1.0.0", "v1.0.0+build.5", "1.0.0.0"},
		{"1.0.0.1"},
		{"1.0.1"},
		{"1.2"},
		{"1.10.0"},
		{"40.2.3"},
		{"41", "v41.0.0"},
		{"41.0.1"},
		{"2024.01.02", "2024.1.2"},
		{"99999999999999999999999999.0.0"},
	}
	for i, ra := range rows {
		for j, rb := range rows {
			want := min(1, max(-1, i-j))
			for _, a := range ra {
				for _, b := range rb {
					if got, err := Compare(a, b); err != nil || got != want {
						t.Errorf("Compare(%q, %q) = %d, %v; want %d", a, b, got, err, want)
					}
				}
			}
		}
	}
}

func TestInvalid(t *testing.T) {
	for _, s := range []string{
		"", "v", "main", "vv1.0.0", "1.", ".1", "1..2", "1.x", "1.0.0-", "1.0.0-a..b", "1.0.0+", "1.0.0a0", "refs/heads/1.0.0",
		"release/v1", " 1.0.0", "1.0.0\n", "+1", "0e2466f810e47c6b1b4bc6d3a1ee2d1f6c5f4a3b", strings.Repeat("1", maxLength+1),
	} {
		if _, err := Compare(s, "1.0.0"); !errors.Is(err, ErrInvalid) {
			t.Errorf("Compare(%q, ...) error = %v, want ErrInvalid", s, err)
		}
		if _, err := Compare("1.0.0", s); !errors.Is(err, ErrInvalid) {
			t.Errorf("Compare(..., %q) error = %v, want ErrInvalid", s, err)
		}
	}
}

func TestAmbiguous(t *testing.T) {
	tests := []struct {
		bound, v string
		want     bool
	}{
		{"1", "v1.3.0", true},
		{"v1", "1.0.1", true},
		{"1.2", "v1.2.9", true},
		{"1", "v1.0.0-rc.1", true},
		{"1", "v1.0.0", false}, // equal: no doubt
		{"1", "v2.0.0", false},
		{"1", "v10.0.0", false},
		{"1.2", "v1.3.0", false},
		{"1.2.3", "v1.2.3.4", false}, // a full version is no series
		{"1-rc", "v1.0.1", false},
		{"main", "v1.0.1", false},
		{"1", "main", false},
	}
	for _, tt := range tests {
		if got := (Comparator{}).Ambiguous(tt.bound, tt.v); got != tt.want {
			t.Errorf("Ambiguous(%q, %q) = %v, want %v", tt.bound, tt.v, got, tt.want)
		}
	}
}

func FuzzCompare(f *testing.F) {
	f.Add("v45.0.7", "46.0.1", "41")
	f.Add("refs/tags/v1.0.0-rc.1", "1", "1.0.0+b")
	f.Add("main", "", "v1.2.3.4")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		ab, errAB := Compare(a, b)
		ba, errBA := Compare(b, a)
		if (errAB == nil) != (errBA == nil) || ab != -ba {
			t.Fatalf("Compare(%q, %q) = %d, %v but reversed %d, %v", a, b, ab, errAB, ba, errBA)
		}
		if errAB != nil {
			return
		}
		if aa, err := Compare(a, a); err != nil || aa != 0 {
			t.Fatalf("Compare(%q, itself) = %d, %v", a, aa, err)
		}
		if ab == 0 && (Comparator{}).Ambiguous(a, b) {
			t.Fatalf("%q and %q are equal and ambiguous", a, b)
		}
		bc, err := Compare(b, c)
		if err != nil {
			return
		}
		if ac, err := Compare(a, c); err != nil || (ab <= 0 && bc <= 0 && ac > 0) || (ab >= 0 && bc >= 0 && ac < 0) {
			t.Fatalf("not transitive: %q %q %q (%v)", a, b, c, err)
		}
	})
}
