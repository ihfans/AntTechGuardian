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
		{"four parts", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("1.0.25.1"))), []check{
			{"v0.1.0", Affected}, {"v1.0.24", Affected}, {"v1.0.25-rc.1", NotEvaluable}, {"v1.0.25", NotEvaluable},
			{"v1.0.26-0.20260101000000-aaaaaaaaaaaa", NotAffected}, {"v1.0.26", NotAffected},
		}},
		{"four parts as the start (GHSA-p845-629j-rcj6)", entry(domain.EcosystemGo, rng(eco, intro("0.9.1.3"), fixed("1.0.0-rc.7"))), []check{
			{"v0.9.0", NotAffected}, {"v0.9.1-rc.1", NotEvaluable}, {"v0.9.1", NotEvaluable}, {"v0.9.2", Affected},
			{"v1.0.0-rc.6", Affected}, {"v1.0.0-rc.7", NotAffected},
			{"v0.0.0-20260101000000-aaaaaaaaaaaa", NotEvaluable},
		}},
		{"four parts as the last affected", entry(domain.EcosystemNPM, rng(eco, intro("0"), last("1.2.3.4"))), []check{
			{"1.2.2", Affected}, {"1.2.3", NotEvaluable}, {"1.2.4", NotAffected},
		}},
		{"four parts with a leading zero", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("1.02.3.4"))), []check{{"v0.1.0", NotEvaluable}}},
		{"no next patch version", entry(domain.EcosystemNPM, rng(eco, intro("0"), fixed("1.0.9007199254740991.1"))), []check{{"0.1.0", NotEvaluable}}},
		{"pre-release without a dash (GHSA-92cp-5422-2mw7)", entry(domain.EcosystemGo, rng(eco, intro("9.6.0b1"), fixed("9.6.3"))), []check{
			{"v9.5.9", NotAffected}, {"v9.6.0-beta.1", NotEvaluable}, {"v9.6.0", Affected}, {"v9.6.2", Affected}, {"v9.6.3", NotAffected},
		}},
		{"pre-release without a dash (GHSA-4vv7-w5fq-6r65)", entry(domain.EcosystemNPM, rng(eco, intro("0.6.0rc1"), fixed("1.0.0"))), []check{
			{"0.5.11", NotAffected}, {"0.6.0-rc.1", NotEvaluable}, {"0.6.0", Affected}, {"1.0.0", NotAffected},
		}},
		{"pre-release without a dash as the fix", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("9.6.0b1"))), []check{
			{"v9.5.9", Affected}, {"v9.6.0", NotEvaluable}, {"v9.6.1", NotAffected},
		}},
		{"other suffix without a dash", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("9.6.0p1"))), []check{{"v1.0.0", NotEvaluable}}},
		{"two parts and a pre-release (GHSA-92mw-q256-5vwg)", entry(domain.EcosystemGo, rng(eco, intro("2.10.0-rc1"), fixed("2.10-rc2"))), []check{
			{"v2.9.9", NotAffected}, {"v2.10.0-rc1", Affected}, {"v2.10.0-rc2", NotEvaluable}, {"v2.10.0", NotAffected},
		}},
		{"two parts and a pre-release as the last affected (GHSA-f7ff-xf87-f22q)", entry(domain.EcosystemGo, rng(eco, intro("0"), last("2.1-beta.5"))), []check{
			{"v2.0.0", Affected}, {"v2.1.0-beta.5", Affected}, {"v2.1.0", NotEvaluable}, {"v2.1.1", NotEvaluable}, {"v2.2.0", NotAffected},
		}},
		{"two parts and another suffix", entry(domain.EcosystemGo, rng(eco, intro("0"), fixed("2.1-5"))), []check{{"v1.0.0", NotEvaluable}}},
		{"build metadata (GHSA-q99m-qcv4-fpm7)", entry(domain.EcosystemGo, rng(domain.RangeSemver, intro("11.0.0"), fixed("11.0.6+security-01"))), []check{
			{"v10.9.9", NotAffected}, {"v11.0.5", Affected}, {"v11.0.6", NotEvaluable}, {"v11.0.7", NotAffected},
		}},
		{"limit", entry(domain.EcosystemNPM, rng(eco, intro("0"), limit("1.0"))), []check{{"0.1.0", NotEvaluable}}},
		{"torch 2.6.0-NA (PYSEC-2025-196)", entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("2.6.0-NA"))), []check{
			{"2.5.1", Affected}, {"2.6.0rc1", Affected}, {"2.6.0", Affected}, {"2.6", Affected},
			// A build of the release, which PEP 440 orders above it.
			{"2.6.0+cu124", NotEvaluable}, {"2.6.0.post1", NotEvaluable},
			{"2.6.1.dev0", NotAffected}, {"2.6.1", NotAffected}, {"2.7.1", NotAffected}, {"2.11.0", NotAffected},
		}},
		{"torch 2.5.0-NA and 2.7.1-NA (PYSEC-2025-210)", entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("2.5.0-NA"), last("2.7.1-NA"))), []check{
			{"2.5.0", Affected}, {"2.6.0", NotEvaluable}, {"2.7.0", NotEvaluable}, {"2.7.1", Affected},
			{"2.7.1+cu126", NotEvaluable}, {"2.8.0", NotAffected},
		}},
		{"apache-airflow 2.9.0-NA and its pre-releases (PYSEC-2024-264)", entry(domain.EcosystemPyPI,
			rng(eco, intro("0"), last("2.9.0-NA"), last("2.9.0-beta1"), last("2.9.0-rc3"))), []check{
			{"2.8.4", Affected}, {"2.9.0b1", Affected}, {"2.9.0rc2", NotEvaluable}, {"2.9.0rc3", Affected}, {"2.9.0", Affected}, {"2.9.1", NotAffected},
		}},
		{"torch 2.6.0-cu124 (PYSEC-2025-189)", entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("2.6.0-cu124"))), []check{
			{"2.5.1", Affected}, {"2.6.0", NotEvaluable}, {"2.6.0+cu124", NotEvaluable}, {"2.6.1", NotAffected}, {"2.7.1", NotAffected},
		}},
		{"python-apt 0.9.3.5ubuntu3 (GHSA-rp8m-h266-53jh)", entry(domain.EcosystemPyPI,
			rng(eco, intro("0.9.0"), fixed("0.9.3.5ubuntu3")), rng(eco, intro("1.2.0"), fixed("1.6.5ubuntu0.1"))), []check{
			{"0.9.3.4", Affected}, {"0.9.3.5", NotEvaluable}, {"1.0.0", NotEvaluable}, {"1.6.4", Affected},
			// The fix of a distribution says nothing about later releases.
			{"1.6.6", NotEvaluable}, {"2.0.0", NotEvaluable},
		}},
		{"neutron, fixes of a distribution in one range (PYSEC-2026-686)", entry(domain.EcosystemPyPI,
			rng(eco, intro("0"), fixed("7.2.0-12.1"), intro("8.0.0"), fixed("8.3.0-11.1"))), []check{
			{"7.1.9", Affected}, {"7.2.0", NotEvaluable}, {"7.2.1", NotEvaluable}, {"8.1.0", Affected}, {"8.4.0", NotEvaluable}, {"25.0.0", NotEvaluable},
		}},
		{"buildbot 0.7.11p3 (GHSA-jqqh-999x-w26w)", entry(domain.EcosystemPyPI, rng(eco, intro("0.7.6"), fixed("0.7.11p3"))), []check{
			{"0.7.5", NotAffected}, {"0.7.10", Affected}, {"0.7.11", NotEvaluable}, {"0.7.12", NotEvaluable},
		}},
		{"a later end decides above an unknown one (PYSEC-2026-1194)", entry(domain.EcosystemPyPI,
			rng(eco, intro("0"), fixed("4.6.0.stable11"), intro("4.6.1.dev0"), fixed("4.6.1.dev138"))), []check{
			{"4.5.0", Affected}, {"4.6.0.5", NotEvaluable}, {"4.6.1.dev100", Affected}, {"4.6.1.dev138", NotAffected}, {"4.7.0", NotAffected},
		}},
		{"date on PyPI (PYSEC-2025-93)", entry(domain.EcosystemPyPI, rng(eco, intro("0"), last("2024-09-25"))), []check{{"0.1", NotEvaluable}, {"2025.1", NotEvaluable}}},
		{"invalid start on PyPI", entry(domain.EcosystemPyPI, rng(eco, intro("1.0-NA"), last("2.0"))), []check{{"0.1", NotEvaluable}, {"1.5", NotEvaluable}}},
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
