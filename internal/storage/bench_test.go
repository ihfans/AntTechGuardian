// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// BenchmarkUpsertAndLookup measures a bulk import of synthetic advisories,
// each for its own package, and indexed lookups against the result.
func BenchmarkUpsertAndLookup(b *testing.B) {
	const n = 5000
	ctx := b.Context()
	as := make([]*domain.Advisory, n)
	for i := range as {
		a := syntheticAdvisory(fmt.Sprintf("TEST-%05d", i))
		a.Affected[0].Name = fmt.Sprintf("antguard-test-%05d", i)
		as[i] = a
	}
	s, err := Open(ctx, filepath.Join(b.TempDir(), FileName), Options{})
	if err != nil {
		b.Fatal(err)
	}
	defer s.Close()
	if err := s.UpsertAdvisories(ctx, as); err != nil {
		b.Fatal(err)
	}

	b.Run("upsert", func(b *testing.B) {
		for b.Loop() {
			if err := s.UpsertAdvisories(ctx, as); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*n), "ns/advisory")
	})
	b.Run("lookup", func(b *testing.B) {
		i := 0
		for b.Loop() {
			got, err := s.AdvisoriesByPackage(ctx, testEcosystem, fmt.Sprintf("antguard-test-%05d", i%n))
			if err != nil || len(got) != 1 {
				b.Fatalf("lookup: %d, %v", len(got), err)
			}
			i++
		}
	})
}
