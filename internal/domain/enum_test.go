// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"encoding/json"
	"testing"
)

func TestOrderedEnumsTextRoundTrip(t *testing.T) {
	for r := RatingUnknown; r <= RatingCritical; r++ {
		b, err := r.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var got Rating
		if err := got.UnmarshalText(b); err != nil || got != r || got.String() != string(b) {
			t.Errorf("Rating %d round trip: %q -> %d (%v)", r, b, got, err)
		}
	}
	for c := ConfidenceNotAvailable; c <= ConfidenceHigh; c++ {
		b, err := c.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var got ConfidenceLevel
		if err := got.UnmarshalText(b); err != nil || got != c || got.String() != string(b) {
			t.Errorf("ConfidenceLevel %d round trip: %q -> %d (%v)", c, b, got, err)
		}
	}
	for l := RiskUnknown; l <= RiskCritical; l++ {
		b, err := l.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var got RiskLevel
		if err := got.UnmarshalText(b); err != nil || got != l || got.String() != string(b) {
			t.Errorf("RiskLevel %d round trip: %q -> %d (%v)", l, b, got, err)
		}
	}
}

func TestEnumsRejectInvalid(t *testing.T) {
	if _, err := RiskLevel(42).MarshalText(); err == nil {
		t.Error("invalid risk level marshalled")
	}
	if RiskLevel(-1).String() != "RiskLevel(-1)" {
		t.Errorf("String = %q", RiskLevel(-1).String())
	}
	var r RiskLevel
	if err := r.UnmarshalText([]byte("severe")); err == nil {
		t.Error("unknown risk level parsed")
	}
	var c ConfidenceLevel
	if err := json.Unmarshal([]byte(`"certain"`), &c); err == nil {
		t.Error("unknown confidence parsed")
	}
	if ConfidenceLevel(4).Valid() || !ConfidenceHigh.Valid() {
		t.Error("ConfidenceLevel.Valid wrong")
	}
	b, err := json.Marshal(Confidence{PackageIdentification: ConfidenceHigh})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"PackageIdentification":"high","VulnerabilityMatch":"not_available","AffectedVersion":"not_available","Reachability":"not_available","Remediation":"not_available"}`
	if string(b) != want {
		t.Errorf("JSON = %s", b)
	}
}

func TestZeroValuesMeanUnknown(t *testing.T) {
	var f Finding
	if f.Risk.Level != RiskUnknown || f.Confidence.Reachability != ConfidenceNotAvailable {
		t.Error("zero values must mean unknown")
	}
	var p Package
	if p.Scope != ScopeUnknown || p.Relationship != RelationshipUnknown {
		t.Error("zero package scope/relationship must be unknown")
	}
	if (&Risk{}).Validate() != nil {
		t.Error("unknown risk without model should be valid")
	}
	if (&Risk{Level: 99, Model: "m"}).Validate() == nil {
		t.Error("invalid risk level accepted")
	}
}

func TestEvidenceValidate(t *testing.T) {
	ok := Evidence{Kind: EvidenceVersionOrigin, Source: "npm", Location: &Location{Path: "package-lock.json"}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, e := range []Evidence{
		{Kind: "guess", Source: "x"},
		{Kind: EvidenceReachability},
		{Kind: EvidenceReachability, Source: "x", Location: &Location{Path: "../x"}},
		{Kind: EvidenceReachability, Source: "x", Facts: map[string]string{"": "v"}},
	} {
		if err := e.Validate(); err == nil {
			t.Errorf("invalid evidence accepted: %+v", e)
		}
	}
}
