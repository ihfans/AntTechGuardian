// SPDX-License-Identifier: AGPL-3.0-or-later

package osvrange

import (
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestReadBounds(t *testing.T) {
	eco := domain.RangeEcosystem
	tests := []struct {
		name   string
		af     domain.Affected
		checks []check
	}{
		{"docker 19.03.9 (GHSA-6hwg-w5jg-9c6x)", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("19.03.9"))), []check{
			{"v1.13.1", Affected}, {"v19.3.8+incompatible", Affected}, {"v19.3.9", NotAffected}, {"v25.0.3+incompatible", NotAffected},
			{"v17.12.0-ce-rc1.0.20200309214505-aa6a9891b09c+incompatible", Affected},
		}},
		{"docker 17.06.0-ce (GHSA-qrqr-3x5j-2xw9)", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("17.06.0-ce"))), []check{
			{"v17.5.0", Affected}, {"v17.6.0-alpha", Affected}, {"v17.6.0-ce", NotEvaluable}, {"v17.6.0-rc1", NotEvaluable},
			{"v17.6.0", NotAffected}, {"v25.0.3+incompatible", NotAffected},
		}},
		{"docker 19.03.0 to 19.03.1 (GHSA-v2cv-wwxq-qq97)", entry(domain.EcosystemGo, rng(eco, intro("19.03.0"), fixed("19.03.1"))), []check{
			{"v18.9.0", NotAffected}, {"v19.3.0", Affected}, {"v19.3.1", NotAffected},
			// A pseudo-version below the start can contain later code.
			{"v17.12.0-ce-rc1.0.20200309214505-aa6a9891b09c+incompatible", NotEvaluable},
			{"v0.0.0-20210226181244-39e0b9a8e88d", NotEvaluable},
		}},
		{"next 13.0 (GHSA-3h52-269p-cp9r)", entry(domain.EcosystemNPM, rng(eco, intro("13.0"), fixed("14.2.30"))), []check{
			{"12.3.4", NotAffected}, {"13.0.0-canary.1", NotEvaluable}, {"13.0.0", Affected}, {"13.0.1", Affected},
			{"14.2.29", Affected}, {"14.2.30", NotAffected},
		}},
		{"two parts as the fix", entry(domain.EcosystemCratesIO, rng(domain.RangeSemver, intro("0"), fixed("0.46"))), []check{
			{"0.45.9", Affected}, {"0.46.0-rc.1", NotEvaluable}, {"0.46.0", NotAffected},
		}},
		{"two parts as the last affected", entry(domain.EcosystemNPM, rng(eco, intro("0"), last("2.4"))), []check{
			{"2.4.0", Affected}, {"2.4.1", NotEvaluable}, {"2.5.0", NotAffected},
		}},
		{"same bound twice", entry(domain.EcosystemNPM, rng(eco, intro("1.0"), fixed("1.0"))), []check{{"0.9.0", NotAffected}, {"2.0.0", NotEvaluable}}},
		{"two zeros are two digits", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("4.072"))), []check{{"v1.0.0", NotEvaluable}, {"v9.0.0", NotEvaluable}}},
		{"one part", entry(domain.EcosystemGo, rng(eco, intro("0.0.1"), last("136"))), []check{{"v1.0.0", NotEvaluable}}},
		{"four parts", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("0.9.1.3"))), []check{{"v0.1.0", NotEvaluable}}},
		{"suffix without a dash", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("9.6.0b1"))), []check{{"v1.0.0", NotEvaluable}}},
		{"limit", entry(domain.EcosystemNPM, rng(eco, intro("0"), limit("1.0"))), []check{{"0.1.0", NotEvaluable}}},
		{"PyPI is not read this way", entry(domain.EcosystemPyPI, rng(eco, intro("0"), fixed("1.0.0-NA"))), []check{{"0.1", NotEvaluable}}},
		{"installed versions stay strict", entry(domain.EcosystemNPM, rng(eco, intro("0"), fixed("13.0"))), []check{{"14.0", NotEvaluable}}},
		{"too many unread bounds", entry(domain.EcosystemNPM, rng(eco, intro("1.0"), fixed("1.1"), intro("1.2"), fixed("1.3"), intro("1.4"))), []check{{"0.1.0", NotEvaluable}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { expect(t, tt.af, tt.checks...) })
	}
}

func TestSeveralLastAffected(t *testing.T) {
	// The shape of PYSEC-2024-311 (wasmtime): one start, many ends.
	expect(t, entry(domain.EcosystemPyPI, rng(domain.RangeEcosystem, intro("0"), last("19.0.2"), last("20.0.0"), last("25.0.1"))),
		check{"18.0.0", Affected}, check{"19.0.2", Affected}, check{"20.0.0", Affected}, check{"25.0.1", Affected},
		check{"19.0.3", NotEvaluable}, check{"24.0.1", NotEvaluable}, check{"25.0.2", NotAffected}, check{"26.0.0", NotAffected})
	// Every end has its own start.
	expect(t, entry(domain.EcosystemPyPI, rng(domain.RangeEcosystem, intro("1.0"), last("1.5"), intro("2.0"), last("2.5"))),
		check{"0.9", NotAffected}, check{"1.5", Affected}, check{"1.6", NotAffected}, check{"2.0", Affected},
		check{"2.5", Affected}, check{"2.6", NotAffected})
	// Mixed ends without a start between them.
	for _, r := range []domain.Range{
		rng(domain.RangeEcosystem, intro("0"), last("1.0"), fixed("2.0")),
		rng(domain.RangeEcosystem, intro("0"), fixed("1.0"), last("2.0")),
	} {
		expect(t, entry(domain.EcosystemPyPI, r), check{"0.5", Affected}, check{"1.5", NotEvaluable}, check{"2.1", NotAffected})
	}
	// Several fixed versions follow the schema: the first one ends the range.
	expect(t, entry(domain.EcosystemPyPI, rng(domain.RangeEcosystem, intro("0"), fixed("1.0"), fixed("2.0"))),
		check{"0.5", Affected}, check{"1.5", NotAffected}, check{"2.0", NotAffected})
	r := Evaluate(entry(domain.EcosystemPyPI, rng(domain.RangeEcosystem, intro("0"), last("1.0"), last("2.0"))), "1.5")
	if r.Reason != ReasonAmbiguousVersion || r.Err() == nil {
		t.Errorf("got %s, %v", r.Reason, r.Err())
	}
}
