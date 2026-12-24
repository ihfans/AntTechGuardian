// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

var testTime = time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)

func validAdvisory() Advisory {
	score := 10.0
	return Advisory{
		ID:      "GHSA-jfh8-c2jp-5v3q",
		Aliases: []AdvisoryID{"CVE-2021-44228"},
		Summary: "Remote code injection in Log4j",
		Affected: []Affected{{
			Ecosystem: EcosystemMaven,
			Name:      "org.apache.logging.log4j:log4j-core",
			PURL:      "pkg:maven/org.apache.logging.log4j/log4j-core",
			Ranges: []Range{{Type: RangeEcosystem, Events: []RangeEvent{
				{Introduced: "2.0-beta9"}, {Fixed: "2.15.0"},
			}}},
		}},
		Severity: []Severity{{
			Type:   SeverityCVSSv3,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			Score:  &score,
			Source: "GHSA",
		}},
		Modified:    testTime,
		DataLicense: "CC-BY-4.0",
		Provenance:  Provenance{Source: "osv", FetchedAt: testTime},
	}
}

func TestAdvisoryValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(a *Advisory)
		wantErr string
	}{
		{name: "valid", mutate: func(*Advisory) {}},
		{name: "withdrawn is valid", mutate: func(a *Advisory) { a.Withdrawn = testTime }},
		{name: "no severity is valid", mutate: func(a *Advisory) { a.Severity = nil }},
		{name: "bad id", mutate: func(a *Advisory) { a.ID = "nope" }, wantErr: "malformed"},
		{name: "unnormalized id", mutate: func(a *Advisory) { a.ID = "cve-2021-44228" }, wantErr: "not normalized"},
		{name: "bad alias", mutate: func(a *Advisory) { a.Aliases = []AdvisoryID{"CVE-1"} }, wantErr: "alias"},
		{name: "no modified", mutate: func(a *Advisory) { a.Modified = time.Time{} }, wantErr: "modified"},
		{name: "no provenance source", mutate: func(a *Advisory) { a.Provenance.Source = "" }, wantErr: "provenance source"},
		{name: "no fetch time", mutate: func(a *Advisory) { a.Provenance.FetchedAt = time.Time{} }, wantErr: "fetch time"},
		{name: "affected without name", mutate: func(a *Advisory) { a.Affected[0].Name = "" }, wantErr: "name is empty"},
		{name: "affected bad purl", mutate: func(a *Advisory) { a.Affected[0].PURL = "maven:x" }, wantErr: "invalid purl"},
		{name: "empty version", mutate: func(a *Advisory) { a.Affected[0].Versions = []string{""} }, wantErr: "empty value"},
		{name: "range without introduced", mutate: func(a *Advisory) {
			a.Affected[0].Ranges[0].Events = []RangeEvent{{Fixed: "1"}}
		}, wantErr: "no introduced"},
		{name: "event with two fields", mutate: func(a *Advisory) {
			a.Affected[0].Ranges[0].Events = []RangeEvent{{Introduced: "0", Fixed: "1"}}
		}, wantErr: "exactly one"},
		{name: "empty event", mutate: func(a *Advisory) {
			a.Affected[0].Ranges[0].Events = []RangeEvent{{Introduced: "0"}, {}}
		}, wantErr: "exactly one"},
		{name: "git range without repo", mutate: func(a *Advisory) { a.Affected[0].Ranges[0].Type = RangeGit }, wantErr: "repo"},
		{name: "unknown range type", mutate: func(a *Advisory) { a.Affected[0].Ranges[0].Type = "SEMVER2" }, wantErr: "unknown range type"},
		{name: "v3 with v4 vector", mutate: func(a *Advisory) { a.Severity[0].Vector = "CVSS:4.0/AV:N" }, wantErr: "CVSS:3.0/"},
		{name: "score out of range", mutate: func(a *Advisory) { s := 11.0; a.Severity[0].Score = &s }, wantErr: "outside"},
		{name: "score NaN", mutate: func(a *Advisory) { s := math.NaN(); a.Severity[0].Score = &s }, wantErr: "outside"},
		{name: "severity without source", mutate: func(a *Advisory) { a.Severity[0].Source = "" }, wantErr: "severity source"},
		{name: "unknown severity type", mutate: func(a *Advisory) { a.Severity[0].Type = "OWASP" }, wantErr: "unknown severity type"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := validAdvisory()
			tt.mutate(&a)
			err := a.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Validate error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestAdvisoryHelpers(t *testing.T) {
	a := validAdvisory()
	if a.IsWithdrawn() || a.IsMalicious() {
		t.Error("plain advisory reported withdrawn or malicious")
	}
	if a.CanonicalID() != "CVE-2021-44228" {
		t.Errorf("CanonicalID = %q", a.CanonicalID())
	}
	if got := a.AllIDs(); !slices.Equal(got, []AdvisoryID{"CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"}) {
		t.Errorf("AllIDs = %v", got)
	}
	a.Aliases = append(a.Aliases, "MAL-2025-1")
	if !a.IsMalicious() {
		t.Error("MAL alias not detected")
	}
	mal := Advisory{ID: "MAL-2025-7"}
	if flagged := (&Advisory{ID: "GHSA-2222-2222-2222", Malware: true}); !flagged.IsMalicious() {
		t.Error("a record its source calls malware is not malicious")
	}
	if !mal.IsMalicious() {
		t.Error("MAL id not detected")
	}
	af := Affected{Ranges: []Range{
		{Events: []RangeEvent{{Introduced: "0"}, {Fixed: "1.2.8"}, {Introduced: "2.0.0"}, {Fixed: "2.0.1"}}},
		{Events: []RangeEvent{{Introduced: "0"}, {Fixed: "1.2.8"}}},
		{Type: RangeGit, Repo: "https://example.com/x", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "4e7d0df9093"}, {Fixed: "20251230"}}},
		// A calendar version looks like a commit; the range type decides.
		{Type: RangeEcosystem, Events: []RangeEvent{{Introduced: "0"}, {Fixed: "20251230"}}},
	}}
	if got := af.FixedVersions(); !slices.Equal(got, []string{"1.2.8", "2.0.1", "20251230"}) {
		t.Errorf("FixedVersions = %v", got)
	}
	repo := "https://example.com/x"
	if got := af.FixCommits(); !slices.Equal(got, []FixCommit{{repo, "4e7d0df9093"}, {repo, "20251230"}}) {
		t.Errorf("FixCommits = %v", got)
	}
}

func TestSeverityScoreNotAvailableIsDistinctFromZero(t *testing.T) {
	missing := Severity{Type: SeverityCVSSv3, Vector: "CVSS:3.1/AV:N", Source: "nvd@nist.gov"}
	if _, ok := missing.BaseScore(); ok {
		t.Error("nil score reported as available")
	}
	zero := 0.0
	present := missing
	present.Score = &zero
	if s, ok := present.BaseScore(); !ok || s != 0 {
		t.Errorf("explicit zero score = %v, %v", s, ok)
	}
}

func TestRatingFromScore(t *testing.T) {
	tests := []struct {
		score float64
		want  Rating
	}{
		{-0.1, RatingUnknown}, {math.NaN(), RatingUnknown}, {10.1, RatingUnknown},
		{0, RatingNone}, {0.1, RatingLow}, {3.9, RatingLow}, {4.0, RatingMedium},
		{6.9, RatingMedium}, {7.0, RatingHigh}, {8.9, RatingHigh}, {9.0, RatingCritical}, {10, RatingCritical},
	}
	for _, tt := range tests {
		if got := RatingFromScore(tt.score); got != tt.want {
			t.Errorf("RatingFromScore(%v) = %v, want %v", tt.score, got, tt.want)
		}
	}
}
