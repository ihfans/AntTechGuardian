// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestScanPublisherRating: a rating in words decides the level of an advisory
// without a vector, meets the policy threshold like any other level and is
// never shown as a score. The record is a real one without its vector and
// with other words.
func TestScanPublisherRating(t *testing.T) {
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	strict := npmLock("7.5.1")
	strict[".antguard.yaml"] = "policy:\n  fail_severity: medium\n"
	strictDir := temprepo.New(t, strict, temprepo.Options{})
	tests := []struct {
		dir, word string
		level     domain.RiskLevel
		rating    domain.Rating
		risk      string
		policy    string
		exit      domain.ExitCode
	}{
		{dir, "MODERATE", domain.RiskMedium, domain.RatingMedium, "base-publisher-rating", "severity-threshold", domain.ExitOK},
		{strictDir, "MODERATE", domain.RiskMedium, domain.RatingMedium, "base-publisher-rating", "severity-threshold", domain.ExitPolicyFail},
		{dir, "HIGH", domain.RiskHigh, domain.RatingHigh, "base-publisher-rating", "severity-threshold", domain.ExitPolicyFail},
		{dir, "IMPORTANT", domain.RiskUnknown, domain.RatingUnknown, "base-unknown", "severity-unknown", domain.ExitPolicyFail},
		{dir, "", domain.RiskUnknown, domain.RatingUnknown, "base-unknown", "severity-unknown", domain.ExitPolicyFail},
	}
	for _, tt := range tests {
		adv := osvRecord(t, "GHSA-c2qf-rxjj-qqgw")
		adv.Severity, adv.PublisherRating = nil, tt.word
		db := newTestDB(t, time.Now(), testEcosystems, adv)
		r := scanIn(t, tt.dir, "scan", "--db-path", db, "--output", "json")
		rep := decodeScan(t, r)
		if len(rep.Findings) != 1 {
			t.Fatalf("%q: findings %+v", tt.word, rep.Findings)
		}
		f := rep.Findings[0]
		if f.Risk.Level != tt.level || f.Risk.Publisher != tt.rating || f.Risk.Rating != domain.RatingUnknown ||
			!slices.Contains(f.Risk.Rules, tt.risk) || !slices.Contains(f.Policy.Rules, tt.policy) || r.code != tt.exit {
			t.Errorf("%q: risk %+v policy %+v exit %d", tt.word, f.Risk, f.Policy, r.code)
		}
		if strings.Contains(r.stdout, `"score"`) {
			t.Errorf("%q: the report has a score:\n%s", tt.word, r.stdout)
		}
	}

	adv := osvRecord(t, "GHSA-c2qf-rxjj-qqgw")
	adv.Severity, adv.PublisherRating = nil, "MODERATE"
	db := newTestDB(t, time.Now(), testEcosystems, adv)
	for lang, want := range map[string][2]string{
		"en": {"rating stated by GitHub, not a score: medium", "MODERATE (GHSA-c2qf-rxjj-qqgw; stated by the publisher, there is no CVSS score)"},
		"id": {"rating dari GitHub, bukan skor: sedang", "MODERATE (GHSA-c2qf-rxjj-qqgw; dinyatakan oleh penerbit, tidak ada skor CVSS)"},
	} {
		if r := scanIn(t, dir, "--lang", lang, "scan", "--db-path", db); !strings.Contains(r.stdout, want[0]) {
			t.Errorf("scan lacks %q:\n%s", want[0], r.stdout)
		}
		if r := explainText(t, dir, db, "--lang", lang, "GHSA-c2qf-rxjj-qqgw"); !strings.Contains(r.stdout, want[1]) {
			t.Errorf("explain lacks %q:\n%s", want[1], r.stdout)
		}
	}
	adv.PublisherRating = "IMPORTANT"
	db = newTestDB(t, time.Now(), testEcosystems, adv)
	if r := explainText(t, dir, db, "GHSA-c2qf-rxjj-qqgw"); !strings.Contains(r.stdout, "IMPORTANT (GHSA-c2qf-rxjj-qqgw; not a known rating, so it is not used)") {
		t.Errorf("explain:\n%s", r.stdout)
	}
}
