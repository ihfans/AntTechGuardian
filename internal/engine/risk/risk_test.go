// SPDX-License-Identifier: AGPL-3.0-or-later

package risk

import (
	"slices"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestEvaluate(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.FixedZone("WIB", 7*3600))
	kev := &domain.KEV{RansomwareUse: domain.RansomwareUnknown}
	ransom := &domain.KEV{RansomwareUse: domain.RansomwareKnown}
	tests := []struct {
		name  string
		in    Input
		level domain.RiskLevel
		rules []string
	}{
		{"critical cvss", Input{Rating: domain.RatingCritical, KEVKnown: true}, domain.RiskCritical, []string{RuleBaseCVSS}},
		{"medium cvss", Input{Rating: domain.RatingMedium, KEVKnown: true}, domain.RiskMedium, []string{RuleBaseCVSS}},
		{"low cvss", Input{Rating: domain.RatingLow, KEVKnown: true}, domain.RiskLow, []string{RuleBaseCVSS}},
		{"none is informational", Input{Rating: domain.RatingNone, KEVKnown: true}, domain.RiskInformational, []string{RuleBaseCVSS}},
		{"missing rating is unknown, not low", Input{KEVKnown: true}, domain.RiskUnknown, []string{RuleBaseUnknown}},
		{"stated rating", Input{PublisherRating: domain.RatingMedium, KEVKnown: true}, domain.RiskMedium, []string{RuleBasePublisher}},
		{"stated rating above cvss", Input{Rating: domain.RatingLow, PublisherRating: domain.RatingHigh, KEVKnown: true}, domain.RiskHigh, []string{RuleBasePublisher}},
		{"stated rating does not lower cvss", Input{Rating: domain.RatingHigh, PublisherRating: domain.RatingLow, KEVKnown: true}, domain.RiskHigh, []string{RuleBaseCVSS}},
		{"kev raises a stated low", Input{PublisherRating: domain.RatingLow, KEVKnown: true, KEV: kev}, domain.RiskHigh, []string{RuleBasePublisher, RuleKEV}},
		{"malicious is critical", Input{Malicious: true, KEVKnown: true}, domain.RiskCritical, []string{RuleBaseUnknown, RuleMalicious}},
		{"malicious with low cvss", Input{Rating: domain.RatingLow, Malicious: true, KEVKnown: true}, domain.RiskCritical, []string{RuleBaseCVSS, RuleMalicious}},
		{"kev raises low to high", Input{Rating: domain.RatingLow, KEVKnown: true, KEV: kev}, domain.RiskHigh, []string{RuleBaseCVSS, RuleKEV}},
		{"kev raises unknown to high", Input{KEVKnown: true, KEV: kev}, domain.RiskHigh, []string{RuleBaseUnknown, RuleKEV}},
		{"kev keeps critical", Input{Rating: domain.RatingCritical, KEVKnown: true, KEV: kev}, domain.RiskCritical, []string{RuleBaseCVSS, RuleKEV}},
		{"kev ransomware is critical", Input{Rating: domain.RatingMedium, KEVKnown: true, KEV: ransom}, domain.RiskCritical, []string{RuleBaseCVSS, RuleKEV, RuleKEVRansomware}},
		{"no kev catalog is recorded", Input{Rating: domain.RatingHigh}, domain.RiskHigh, []string{RuleBaseCVSS, RuleKEVUnavailable}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Evaluate(tt.in, now)
			if r.Level != tt.level || !slices.Equal(r.Rules, tt.rules) {
				t.Fatalf("level %v rules %v, want %v %v", r.Level, r.Rules, tt.level, tt.rules)
			}
			if r.Model != Model || !r.EvaluatedAt.Equal(now) || r.EvaluatedAt.Location() != time.UTC {
				t.Errorf("model %q evaluated %v", r.Model, r.EvaluatedAt)
			}
			if r.Signals.Rating != tt.in.Rating || r.Signals.PublisherRating != tt.in.PublisherRating || r.Signals.KEV != tt.in.KEV || r.Signals.Malicious != tt.in.Malicious {
				t.Errorf("signals = %+v", r.Signals)
			}
			if err := r.Validate(); err != nil {
				t.Errorf("Validate: %v", err)
			}
		})
	}
}
