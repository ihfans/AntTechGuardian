// SPDX-License-Identifier: AGPL-3.0-or-later

package osvrange

import (
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestLocalBuilds(t *testing.T) {
	eco := domain.RangeEcosystem
	listing := func(af domain.Affected, versions ...string) domain.Affected {
		af.Versions = versions
		return af
	}
	tests := []struct {
		name   string
		af     domain.Affected
		checks []check
	}{
		{"last affected release", entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("2.6.0"))), []check{
			{"2.6.0", Affected}, {"2.6.0+cu124", Affected}, {"2.6.0+cpu", Affected}, {"2.6+cpu", Affected}, {"2.5.1+cu121", Affected},
			// A post-release and its builds are other releases.
			{"2.6.0.post1", NotAffected}, {"2.6.0.post1+cu124", NotAffected},
			{"2.6.1", NotAffected}, {"2.6.1+cu124", NotAffected}, {"2.7.1+cu126", NotAffected},
		}},
		{"last affected pre-release", entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("2.6.0rc1"))), []check{
			{"2.6.0rc1+cu124", Affected}, {"2.6.0rc2+cu124", NotAffected}, {"2.6.0+cu124", NotAffected},
		}},
		{"fixed release", entry(domain.EcosystemPyPI, rng(eco, intro("0"), fixed("2.6.0"))), []check{
			{"2.5.1+cu121", Affected}, {"2.6.0", NotAffected}, {"2.6.0+cu124", NotAffected}, {"2.6.0+cpu", NotAffected},
		}},
		{"introduced release", entry(domain.EcosystemPyPI, rng(eco, intro("2.6.0"), fixed("2.6.1"))), []check{
			{"2.5.1+cu121", NotAffected}, {"2.6.0+cu124", Affected}, {"2.6.1+cu124", NotAffected},
		}},
		{"limit", entry(domain.EcosystemPyPI, rng(eco, intro("0"), limit("2.6.0"))), []check{
			{"2.5.1+cu121", Affected}, {"2.6.0+cu124", NotAffected},
		}},
		{"several ends", entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("2.5.0"), last("2.6.0"))), []check{
			{"2.5.0+cpu", Affected}, {"2.5.1+cpu", NotEvaluable}, {"2.6.0+cpu", Affected}, {"2.6.1+cpu", NotAffected},
		}},
		{"listed release", listing(entry(domain.EcosystemPyPI), "2.5.0", "2.6.0"), []check{
			{"2.6.0+cu124", Affected}, {"2.6.0+cpu", Affected}, {"2.6.0.post1+cpu", NotAffected}, {"2.6.1+cpu", NotAffected},
		}},
		{"a build is the last affected (PYSEC-2025-191)", entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("2.6.0+cu124"))), []check{
			{"2.6.0", Affected}, {"2.6.0+cu124", Affected}, {"2.6.1", NotAffected},
		}},
		{"a listed build says nothing about the release", listing(entry(domain.EcosystemPyPI), "2.6.0+cu124"), []check{
			{"2.6.0+cu124", Affected}, {"2.6.0", NotAffected}, {"2.6.0+cpu", NotAffected},
		}},
		{"a build is the fix", listing(entry(domain.EcosystemPyPI, rng(eco, intro("0"), fixed("1.2.3+sec.2"))), "1.2.3"), []check{
			{"1.2.3", Affected}, {"1.2.3+sec.1", Affected}, {"1.2.3+sec.2", NotAffected}, {"1.2.3+sec.3", NotAffected},
		}},
		{"a build is the fix after the last affected release", entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("1.2.3"), fixed("1.2.3+sec.2"))), []check{
			{"1.2.3", Affected}, {"1.2.3+sec.1", Affected}, {"1.2.3+sec.2", NotAffected}, {"1.2.4", NotAffected},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { expect(t, tt.af, tt.checks...) })
	}
}

// The result names the release only when the verdict rests on it.
func TestLocalBuildRelease(t *testing.T) {
	eco := domain.RangeEcosystem
	byRange := entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("2.6.0")))
	list := domain.Affected{Ecosystem: domain.EcosystemPyPI, Name: "pkg", Versions: []string{"2.6.0", "2.5.0+cpu"}}
	for _, tt := range []struct {
		af      domain.Affected
		version string
		reason  Reason
		release string
	}{
		{byRange, "2.6.0+cu124", ReasonInRange, "2.6.0"},
		{byRange, "2.6.0", ReasonInRange, ""},
		{byRange, "2.5.1+cu121", ReasonInRange, ""},
		{list, "2.6.0+cu124", ReasonListed, "2.6.0"},
		{list, "2.6.0", ReasonListed, ""},
		{list, "2.5.0+cpu", ReasonListed, ""},
	} {
		if r := Evaluate(tt.af, tt.version); r.Status != Affected || r.Reason != tt.reason || r.Release != tt.release {
			t.Errorf("%s: %+v, want %s and release %q", tt.version, r, tt.reason, tt.release)
		}
	}
}
