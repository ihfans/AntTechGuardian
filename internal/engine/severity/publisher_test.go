// SPDX-License-Identifier: AGPL-3.0-or-later

package severity

import (
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestPublisherRating(t *testing.T) {
	vector := []domain.Severity{{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
	broken := []domain.Severity{{Type: domain.SeverityCVSSv4, Vector: "CVSS:4.0/garbage"}}
	tests := []struct {
		word    string
		entries []domain.Severity
		want    domain.Rating
		applies bool
	}{
		{"CRITICAL", nil, domain.RatingCritical, true},
		{"HIGH", nil, domain.RatingHigh, true},
		{"MODERATE", nil, domain.RatingMedium, true},
		{"LOW", nil, domain.RatingLow, true},
		{"", nil, domain.RatingUnknown, false},
		// Not words of the GitHub Advisory Database: never guessed.
		{"UNKNOWN", nil, domain.RatingUnknown, true},
		{"moderate", nil, domain.RatingUnknown, true},
		{"LOW ", nil, domain.RatingUnknown, true},
		{"NONE", nil, domain.RatingUnknown, true},
		{"7.5", nil, domain.RatingUnknown, true},
		// The vector decides alone, also when it cannot be scored.
		{"LOW", vector, domain.RatingUnknown, false},
		{"LOW", broken, domain.RatingUnknown, false},
	}
	for _, tt := range tests {
		got, applies := PublisherRating(&domain.Advisory{PublisherRating: tt.word, Severity: tt.entries})
		if got != tt.want || applies != tt.applies {
			t.Errorf("%q with %d entries: %v %v, want %v %v", tt.word, len(tt.entries), got, applies, tt.want, tt.applies)
		}
	}
}
