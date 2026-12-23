// SPDX-License-Identifier: AGPL-3.0-or-later

package severity

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func ptr(f float64) *float64 { return &f }

// Reference scores are the examples of the CVSS specifications and the
// FIRST calculators.
func TestScore(t *testing.T) {
	tests := []struct {
		name     string
		sev      domain.Severity
		score    float64
		rating   domain.Rating
		computed bool
		err      string
	}{
		{"3.1 critical", domain.Severity{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, 9.8, domain.RatingCritical, true, ""},
		{"3.0 medium", domain.Severity{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}, 6.1, domain.RatingMedium, true, ""},
		{"3.1 none", domain.Severity{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}, 0, domain.RatingNone, true, ""},
		{"4.0 critical", domain.Severity{Type: domain.SeverityCVSSv4, Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}, 9.3, domain.RatingCritical, true, ""},
		{"4.0 high", domain.Severity{Type: domain.SeverityCVSSv4, Vector: "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}, 8.5, domain.RatingHigh, true, ""},
		{"published score kept", domain.Severity{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Score: ptr(9.8)}, 9.8, domain.RatingCritical, false, ""},
		{"published score disagrees", domain.Severity{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Score: ptr(5.0)}, 5.0, domain.RatingMedium, false, "differs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Score(tt.sev)
			if s.Score == nil || *s.Score != tt.score || s.Rating != tt.rating || s.Computed != tt.computed {
				t.Fatalf("Score = %+v (score %v), want %v %v computed=%v", s, s.Score, tt.score, tt.rating, tt.computed)
			}
			if (tt.err == "") != (s.Err == nil) || (s.Err != nil && !strings.Contains(s.Err.Error(), tt.err)) {
				t.Errorf("Err = %v, want %q", s.Err, tt.err)
			}
		})
	}
}

func TestScoreUnavailableIsNeverZero(t *testing.T) {
	for _, sev := range []domain.Severity{
		{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.1/AV:X/AC:L"},
		{Type: domain.SeverityCVSSv4, Vector: "CVSS:4.0/garbage"},
		{Type: domain.SeverityCVSSv2, Vector: "AV:N/AC:L/Au:N/C:P/I:P/A:P"},
		{Type: domain.SeverityCVSSv3, Vector: ""},
		{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.1/" + strings.Repeat("AV:N/", 200)},
	} {
		s := Score(sev)
		if s.Score != nil || s.Rating != domain.RatingUnknown || s.Err == nil {
			t.Errorf("%q: %+v, want no score, rating unknown and an error", sev.Vector, s)
		}
	}
}

func TestHighest(t *testing.T) {
	if got := Highest(nil); got != domain.RatingUnknown {
		t.Errorf("Highest(nil) = %v", got)
	}
	got := Highest([]Scored{{Rating: domain.RatingMedium}, {Rating: domain.RatingUnknown}, {Rating: domain.RatingHigh}})
	if got != domain.RatingHigh {
		t.Errorf("Highest = %v, want high", got)
	}
}

func FuzzScore(f *testing.F) {
	f.Add("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	f.Add("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
	f.Add("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
	f.Fuzz(func(t *testing.T, v string) {
		for _, typ := range []domain.SeverityType{domain.SeverityCVSSv3, domain.SeverityCVSSv4} {
			s := Score(domain.Severity{Type: typ, Vector: v})
			if s.Score != nil && (*s.Score < 0 || *s.Score > 10) {
				t.Fatalf("%q: score %v outside 0-10", v, *s.Score)
			}
			if s.Score == nil && s.Rating != domain.RatingUnknown {
				t.Fatalf("%q: rating %v without score", v, s.Rating)
			}
		}
	})
}
