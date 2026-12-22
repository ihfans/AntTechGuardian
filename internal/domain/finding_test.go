// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"strings"
	"testing"
)

func validFinding(t *testing.T) Finding {
	t.Helper()
	pkg := mustPackage(t, "pkg:npm/example-library@1.2.3", "example-library",
		Location{Path: "web/package-lock.json", Line: 120})
	f := Finding{
		Kind:       FindingVulnerability,
		Package:    pkg,
		AdvisoryID: "GHSA-jfh8-c2jp-5v3q",
		Aliases:    []AdvisoryID{"CVE-2021-44228"},
		Location:   Location{Path: "web/package-lock.json", Line: 120},
		Evidence: []Evidence{{
			Kind:   EvidenceVersionInRange,
			Source: "osv",
			Facts:  map[string]string{"installed": "1.2.3", "range": ">=1.0.0, <1.2.8"},
		}},
		Confidence: Confidence{PackageIdentification: ConfidenceHigh},
		Risk:       Risk{Level: RiskHigh, Model: "risk-model/v1"},
	}
	if err := f.AssignID(); err != nil {
		t.Fatal(err)
	}
	return f
}

// TestFindingIDGolden pins the identity scheme. If this test fails, the
// identity of every existing finding changed: that requires a new scheme
// version, not an updated expectation.
func TestFindingIDGolden(t *testing.T) {
	id, err := ComputeFindingID(FindingIdentity{
		PURL:     "pkg:npm/example-library@1.2.3",
		Subject:  "CVE-2021-44228",
		Location: "web/package-lock.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	const want = FindingID("agf1-4ce8d412e4a73afe5f73320e38723ace")
	if id != want {
		t.Fatalf("ComputeFindingID = %q, want %q", id, want)
	}
	if _, err := ParseFindingID(string(id)); err != nil {
		t.Fatalf("computed id does not parse: %v", err)
	}
}

func TestFindingIDStableUnderIrrelevantChanges(t *testing.T) {
	base := validFinding(t)
	tests := []struct {
		name   string
		mutate func(f *Finding)
	}{
		{"line number", func(f *Finding) { f.Location.Line = 999 }},
		{"package location line", func(f *Finding) { f.Package.Locations[0].Line = 1 }},
		{"alias order", func(f *Finding) {
			f.AdvisoryID, f.Aliases = "CVE-2021-44228", []AdvisoryID{"GHSA-jfh8-c2jp-5v3q"}
		}},
		{"different source record of the same alias group", func(f *Finding) {
			f.AdvisoryID, f.Aliases = "GO-2022-0603", []AdvisoryID{"CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"}
		}},
		{"risk level", func(f *Finding) { f.Risk.Level = RiskCritical }},
		{"confidence", func(f *Finding) { f.Confidence.Reachability = ConfidenceLow }},
		{"evidence", func(f *Finding) { f.Evidence = nil }},
		{"paths", func(f *Finding) { f.Paths = [][]string{{"pkg:npm/a@1"}} }},
		{"fixed versions", func(f *Finding) { f.FixedVersions = []string{"1.2.8"} }},
		{"purl qualifiers", func(f *Finding) {
			cp := *f.Package
			cp.PURL.Qualifiers = nil
			p, _ := ParsePURL("pkg:npm/example-library@1.2.3?repository_url=https://registry.example")
			cp.PURL = p
			f.Package = &cp
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := validFinding(t)
			tt.mutate(&f)
			if err := f.AssignID(); err != nil {
				t.Fatal(err)
			}
			if f.ID != base.ID {
				t.Errorf("ID changed: %q -> %q", base.ID, f.ID)
			}
		})
	}
}

func TestFindingIDSensitiveToIdentity(t *testing.T) {
	base := validFinding(t)
	tests := []struct {
		name   string
		mutate func(f *Finding)
	}{
		{"version", func(f *Finding) { f.Package = mustPackage(t, "pkg:npm/example-library@1.2.4", "example-library") }},
		{"package name", func(f *Finding) { f.Package = mustPackage(t, "pkg:npm/other-library@1.2.3", "other-library") }},
		{"ecosystem", func(f *Finding) { f.Package = mustPackage(t, "pkg:pypi/example-library@1.2.3", "example-library") }},
		{"advisory group", func(f *Finding) { f.AdvisoryID, f.Aliases = "CVE-2021-45046", nil }},
		{"manifest path", func(f *Finding) { f.Location.Path = "api/package-lock.json" }},
		{"discriminator", func(f *Finding) { f.Discriminator = "job:build" }},
		{"kind rule", func(f *Finding) { f.Kind, f.RuleID = FindingRule, "CVE-2021-44228x" }},
	}
	seen := map[FindingID]string{base.ID: "base"}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := validFinding(t)
			tt.mutate(&f)
			if err := f.AssignID(); err != nil {
				t.Fatal(err)
			}
			if prev, dup := seen[f.ID]; dup {
				t.Errorf("ID %q collides with %s", f.ID, prev)
			}
			seen[f.ID] = tt.name
		})
	}
}

func TestComputeFindingIDFieldBoundaries(t *testing.T) {
	a, err := ComputeFindingID(FindingIdentity{PURL: "ab", Subject: "c", Location: "d"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ComputeFindingID(FindingIdentity{PURL: "a", Subject: "bc", Location: "d"})
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("moving bytes between fields must change the ID")
	}
	for _, bad := range []FindingIdentity{
		{PURL: "p", Location: "x"},
		{PURL: "p", Subject: "s"},
		{PURL: "p", Subject: "s", Location: "/abs"},
		{PURL: "p", Subject: "s", Location: "../up"},
	} {
		if _, err := ComputeFindingID(bad); err == nil {
			t.Errorf("ComputeFindingID(%+v) accepted invalid identity", bad)
		}
	}
}

func TestFindingValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(f *Finding)
		wantErr string
	}{
		{name: "valid", mutate: func(*Finding) {}},
		{name: "rule finding without package", mutate: func(f *Finding) {
			f.Kind, f.RuleID, f.Package, f.AdvisoryID, f.Aliases = FindingRule, "AG-CI-001", nil, "", nil
			f.Discriminator = "job:build/step:checkout"
			_ = f.AssignID()
		}},
		{name: "stale id", mutate: func(f *Finding) { f.Location.Path = "other.json" }, wantErr: "does not match"},
		{name: "unknown kind", mutate: func(f *Finding) { f.Kind = "bug" }, wantErr: "unknown finding kind"},
		{name: "missing package", mutate: func(f *Finding) { f.Package = nil }, wantErr: "package is missing"},
		{name: "bad advisory", mutate: func(f *Finding) { f.AdvisoryID = "x" }, wantErr: "malformed"},
		{name: "rule without id", mutate: func(f *Finding) { f.Kind = FindingRule; f.RuleID = " " }, wantErr: "rule id"},
		{name: "bad evidence", mutate: func(f *Finding) { f.Evidence[0].Kind = "vibes" }, wantErr: "unknown evidence kind"},
		{name: "evidence without source", mutate: func(f *Finding) { f.Evidence[0].Source = "" }, wantErr: "evidence source"},
		{name: "bad confidence", mutate: func(f *Finding) { f.Confidence.Remediation = 9 }, wantErr: "confidence"},
		{name: "risk without model", mutate: func(f *Finding) { f.Risk.Model = "" }, wantErr: "risk model"},
		{name: "bad location", mutate: func(f *Finding) { f.Location.Path = "" }, wantErr: "relative"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := validFinding(t)
			tt.mutate(&f)
			err := f.Validate()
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

func TestSortFindings(t *testing.T) {
	fs := []Finding{
		{ID: "agf1-b", Risk: Risk{Level: RiskLow}},
		{ID: "agf1-c", Risk: Risk{Level: RiskCritical}},
		{ID: "agf1-a", Risk: Risk{Level: RiskLow}},
		{ID: "agf1-d", Risk: Risk{Level: RiskUnknown}},
	}
	SortFindings(fs)
	var got []string
	for _, f := range fs {
		got = append(got, string(f.ID))
	}
	if strings.Join(got, ",") != "agf1-c,agf1-a,agf1-b,agf1-d" {
		t.Errorf("order = %v", got)
	}
}

func FuzzParseFindingID(f *testing.F) {
	f.Add("agf1-00000000000000000000000000000000")
	f.Add("agf1-")
	f.Add("AGF1-00000000000000000000000000000000")
	f.Fuzz(func(t *testing.T, s string) {
		id, err := ParseFindingID(s)
		if err != nil {
			return
		}
		if string(id) != s || len(s) != len(findingIDPrefix)+32 {
			t.Fatalf("accepted %q as %q", s, id)
		}
	})
}
