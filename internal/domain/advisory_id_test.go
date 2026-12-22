// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"slices"
	"strings"
	"testing"
)

func TestParseAdvisoryID(t *testing.T) {
	tests := []struct {
		in      string
		want    AdvisoryID
		kind    IDKind
		wantErr bool
	}{
		{in: "CVE-2021-44228", want: "CVE-2021-44228", kind: IDKindCVE},
		{in: " cve-2021-44228\n", want: "CVE-2021-44228", kind: IDKindCVE},
		{in: "CVE-2024-1234567", want: "CVE-2024-1234567", kind: IDKindCVE},
		{in: "GHSA-jfh8-c2jp-5v3q", want: "GHSA-jfh8-c2jp-5v3q", kind: IDKindGHSA},
		{in: "ghsa-JFH8-C2JP-5V3Q", want: "GHSA-jfh8-c2jp-5v3q", kind: IDKindGHSA},
		{in: "EUVD-2025-12345", want: "EUVD-2025-12345", kind: IDKindEUVD},
		{in: "mal-2025-42", want: "MAL-2025-42", kind: IDKindMAL},
		{in: "GO-2022-0603", want: "GO-2022-0603", kind: IDKindOther},
		{in: "PYSEC-2021-19", want: "PYSEC-2021-19", kind: IDKindOther},
		{in: "RUSTSEC-2021-0001", want: "RUSTSEC-2021-0001", kind: IDKindOther},
		{in: "OSV-2020-111", want: "OSV-2020-111", kind: IDKindOther},
		{in: "DSA-5000-1", want: "DSA-5000-1", kind: IDKindOther},
		{in: "MALWARE-1", want: "MALWARE-1", kind: IDKindOther},
		{in: "", wantErr: true},
		{in: "   ", wantErr: true},
		{in: "CVE-21-1", wantErr: true},
		{in: "CVE-2021-123", wantErr: true},
		{in: "GHSA-aaaa-bbbb-cccc", wantErr: true}, // a and b are not in the GHSA alphabet
		{in: "GHSA-jfh8-c2jp", wantErr: true},
		{in: "MAL-2025", wantErr: true},
		{in: "nodash", wantErr: true},
		{in: "-2021-1", wantErr: true},
		{in: "GO-2022-0603;rm", wantErr: true},
		{in: "GO-2022-" + strings.Repeat("1", 200), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := ParseAdvisoryID(tt.in)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseAdvisoryID(%q) = %q, want error", tt.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseAdvisoryID(%q): %v", tt.in, err)
			}
			if got != tt.want {
				t.Errorf("ParseAdvisoryID(%q) = %q, want %q", tt.in, got, tt.want)
			}
			if got.Kind() != tt.kind {
				t.Errorf("Kind(%q) = %v, want %v", got, got.Kind(), tt.kind)
			}
		})
	}
}

func TestCanonicalAdvisoryID(t *testing.T) {
	tests := []struct {
		name string
		ids  []AdvisoryID
		want AdvisoryID
	}{
		{"empty", nil, ""},
		{"only empty values", []AdvisoryID{"", ""}, ""},
		{"cve preferred over ghsa", []AdvisoryID{"GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"}, "CVE-2021-44228"},
		{"ghsa preferred over go", []AdvisoryID{"GO-2022-0603", "GHSA-jfh8-c2jp-5v3q"}, "GHSA-jfh8-c2jp-5v3q"},
		{"euvd over mal over other", []AdvisoryID{"PYSEC-2021-1", "MAL-2025-1", "EUVD-2025-1"}, "EUVD-2025-1"},
		{"mal over other", []AdvisoryID{"PYSEC-2021-1", "MAL-2025-1"}, "MAL-2025-1"},
		{"lexical tie break", []AdvisoryID{"CVE-2021-45046", "CVE-2021-44228"}, "CVE-2021-44228"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CanonicalAdvisoryID(tt.ids...); got != tt.want {
				t.Errorf("CanonicalAdvisoryID(%v) = %q, want %q", tt.ids, got, tt.want)
			}
			rev := slices.Clone(tt.ids)
			slices.Reverse(rev)
			if got := CanonicalAdvisoryID(rev...); got != tt.want {
				t.Errorf("CanonicalAdvisoryID depends on order: reversed gives %q", got)
			}
		})
	}
}

func TestSortAdvisoryIDs(t *testing.T) {
	in := []AdvisoryID{"GO-2022-0603", "", "CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "CVE-2021-44228"}
	got := SortAdvisoryIDs(in)
	want := []AdvisoryID{"CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "GO-2022-0603"}
	if !slices.Equal(got, want) {
		t.Errorf("SortAdvisoryIDs = %v, want %v", got, want)
	}
	if in[0] != "GO-2022-0603" {
		t.Error("SortAdvisoryIDs modified its input")
	}
}

func FuzzParseAdvisoryID(f *testing.F) {
	for _, s := range []string{"CVE-2021-44228", "ghsa-jfh8-c2jp-5v3q", "MAL-2025-1", "EUVD-2025-1", "GO-2022-0603", "x", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		id, err := ParseAdvisoryID(s)
		if err != nil {
			return
		}
		if id == "" || len(id) > maxAdvisoryIDLength {
			t.Fatalf("ParseAdvisoryID(%q) accepted invalid result %q", s, id)
		}
		again, err := ParseAdvisoryID(string(id))
		if err != nil || again != id {
			t.Fatalf("normalization not idempotent: %q -> %q -> %q (%v)", s, id, again, err)
		}
	})
}
