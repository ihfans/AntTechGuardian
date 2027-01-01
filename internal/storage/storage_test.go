// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
)

// All advisories in these tests are synthetic: TEST- identifiers, made-up
// package names and example.invalid URLs. No real vulnerability data.

const (
	testEcosystem = domain.EcosystemNPM
	testPackage   = "antguard-test-fixture"
)

func ptr[T any](v T) *T { return &v }

func syntheticAdvisory(id string) *domain.Advisory {
	loc := time.FixedZone("UTC+7", 7*3600)
	return &domain.Advisory{
		ID:      domain.AdvisoryID(id),
		Aliases: []domain.AdvisoryID{domain.AdvisoryID(id + "-ALIAS"), "MAL-0000-1"},
		Summary: "Synthetic advisory for storage tests",
		Details: "Not a real vulnerability.\nSecond line.",
		Affected: []domain.Affected{
			{
				Ecosystem: testEcosystem,
				Name:      testPackage,
				PURL:      "pkg:npm/" + testPackage,
				Ranges: []domain.Range{
					{Type: domain.RangeSemver, Events: []domain.RangeEvent{
						{Introduced: "0"}, {Fixed: "1.2.3"}, {Introduced: "2.0.0"}, {LastAffected: "2.1.0"},
					}},
					{Type: domain.RangeGit, Repo: "https://example.invalid/repo.git", Events: []domain.RangeEvent{
						{Introduced: "aaaaaaa"}, {Limit: "bbbbbbb"},
					}},
				},
				Versions: []string{"1.0.0", "1.2.2"},
			},
			{
				Ecosystem: "Debian:12",
				Name:      "antguard-test-deb",
				Ranges: []domain.Range{
					{Type: domain.RangeEcosystem, Events: []domain.RangeEvent{{Introduced: "0"}}},
				},
			},
		},
		Severity: []domain.Severity{
			{Type: domain.SeverityCVSSv3, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Score: ptr(9.8), Source: "test-cna"},
			{Type: domain.SeverityCVSSv4, Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", Source: "test-nvd"},
		},
		CWEs:        []string{"CWE-79", "CWE-20"},
		References:  []domain.Reference{{Type: "WEB", URL: "https://example.invalid/b"}, {Type: "ADVISORY", URL: "https://example.invalid/a"}},
		Published:   time.Date(2026, 1, 2, 3, 4, 5, 123456789, loc),
		Modified:    time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC),
		DataLicense: "CC-BY-4.0",
		Provenance: domain.Provenance{
			Source:           "test",
			URL:              "https://example.invalid/" + id + ".json",
			FetchedAt:        time.Date(2026, 3, 4, 5, 6, 7, 8, time.UTC),
			UpstreamModified: time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC),
		},
	}
}

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sub", FileName)
	s, err := Open(t.Context(), path, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func userTables(t *testing.T, s *Store) []string {
	t.Helper()
	rows, err := s.read.QueryContext(t.Context(),
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != ? ORDER BY name", gooseTable)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func assertUnverified(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("error = %v, want %v", err, target)
	}
	want := domain.ReasonDBUnverified
	if errors.Is(target, ErrMissing) {
		want = domain.ReasonDBMissing
	}
	reason, ok := exitcode.ReasonOf(err)
	if !ok || reason != want || reason.ExitCode() != domain.ExitIncomplete {
		t.Fatalf("ReasonOf(%v) = %q, %v; want %q (exit 3)", err, reason, ok, want)
	}
}

func TestLatestSchemaVersionFromFileNames(t *testing.T) {
	if v := LatestSchemaVersion(); v < 202612220001 {
		t.Fatalf("LatestSchemaVersion() = %d, want a YYYYMMDDHHMM version", v)
	}
}

func TestMigrateUpDownRoundtrip(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	want := []string{
		"advisories", "advisory_aliases", "advisory_cwes", "advisory_references", "affected",
		"affected_ranges", "affected_versions", "data_licenses", "db_metadata", "kev_catalog",
		"kev_cwes", "kev_entries", "package_hashes", "package_hashes_unread", "provenance", "publisher_ratings", "range_events", "release_coverage", "release_listings", "release_versions", "severities", "source_freshness",
	}
	if got := userTables(t, s); !slices.Equal(got, want) {
		t.Fatalf("tables after up = %v, want %v", got, want)
	}
	if v, err := s.SchemaVersion(ctx); err != nil || v != LatestSchemaVersion() {
		t.Fatalf("SchemaVersion = %d, %v; want %d", v, err, LatestSchemaVersion())
	}
	if err := s.Check(ctx); err != nil {
		t.Fatalf("Check after up: %v", err)
	}

	if err := s.MigrateDownTo(ctx, 0); err != nil {
		t.Fatalf("MigrateDownTo(0): %v", err)
	}
	if got := userTables(t, s); len(got) != 0 {
		t.Fatalf("tables after down = %v, want none", got)
	}
	if v, err := s.SchemaVersion(ctx); err != nil || v != 0 {
		t.Fatalf("SchemaVersion after down = %d, %v; want 0", v, err)
	}
	assertUnverified(t, s.Check(ctx), ErrSchemaVersion)

	if err := s.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	if got := userTables(t, s); !slices.Equal(got, want) {
		t.Fatalf("tables after second up = %v, want %v", got, want)
	}
	if err := s.Check(ctx); err != nil {
		t.Fatalf("Check after second up: %v", err)
	}
}

func TestUpsertLookupRoundtrip(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	a := syntheticAdvisory("TEST-0001")
	b := syntheticAdvisory("TEST-0002")
	b.Affected = b.Affected[1:] // only the Debian package
	b.Aliases = nil
	if err := s.UpsertAdvisories(ctx, []*domain.Advisory{b, a}); err != nil {
		t.Fatalf("UpsertAdvisories: %v", err)
	}

	got, err := s.AdvisoriesByPackage(ctx, testEcosystem, testPackage)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]*domain.Advisory{a}, got); diff != "" {
		t.Fatalf("AdvisoriesByPackage mismatch (-want +got):\n%s", diff)
	}
	if !got[0].IsMalicious() {
		t.Error("malicious alias lost")
	}
	if score, ok := got[0].Severity[1].BaseScore(); ok {
		t.Errorf("missing score read back as %v, want not available", score)
	}

	got, err = s.AdvisoriesByPackage(ctx, "Debian:12", "antguard-test-deb")
	if err != nil {
		t.Fatal(err)
	}
	if ids := advisoryIDs(got); !slices.Equal(ids, []string{"TEST-0001", "TEST-0002"}) {
		t.Fatalf("Debian lookup = %v", ids)
	}

	// Lookups are exact: no case folding, no other ecosystem.
	for _, tc := range []struct {
		eco  domain.Ecosystem
		name string
	}{{testEcosystem, strings.ToUpper(testPackage)}, {domain.EcosystemPyPI, testPackage}, {testEcosystem, "unknown"}} {
		got, err := s.AdvisoriesByPackage(ctx, tc.eco, tc.name)
		if err != nil || len(got) != 0 {
			t.Errorf("AdvisoriesByPackage(%q, %q) = %v, %v; want none", tc.eco, tc.name, advisoryIDs(got), err)
		}
	}

	byAlias, err := s.AdvisoriesByAlias(ctx, "TEST-0001-ALIAS")
	if err != nil || !slices.Equal(advisoryIDs(byAlias), []string{"TEST-0001"}) {
		t.Fatalf("AdvisoriesByAlias = %v, %v", advisoryIDs(byAlias), err)
	}

	if _, err := s.Advisory(ctx, "TEST-9999"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Advisory(missing) error = %v, want ErrNotFound", err)
	}

	// Replacing a record drops child rows that are no longer present.
	a2 := syntheticAdvisory("TEST-0001")
	a2.Modified = a2.Modified.Add(time.Hour)
	a2.Affected = a2.Affected[:1]
	a2.Affected[0].Ranges = a2.Affected[0].Ranges[:1]
	a2.Severity = nil
	a2.CWEs = nil
	a2.Aliases = []domain.AdvisoryID{"TEST-0001-ALIAS"}
	a2.Published = time.Time{}
	if err := s.Update(ctx, func(tx *Tx) error { return tx.PutAdvisory(ctx, a2, []byte(`{"id":"TEST-0001"}`)) }); err != nil {
		t.Fatal(err)
	}
	one, err := s.Advisory(ctx, "TEST-0001")
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(a2, one); diff != "" {
		t.Fatalf("replaced advisory mismatch (-want +got):\n%s", diff)
	}
	if one.IsMalicious() {
		t.Error("malicious flag survived replacement")
	}
	raw, err := s.RawAdvisory(ctx, "test", "TEST-0001")
	if err != nil || string(raw) != `{"id":"TEST-0001"}` {
		t.Fatalf("RawAdvisory = %q, %v", raw, err)
	}
	got, err = s.AdvisoriesByPackage(ctx, "Debian:12", "antguard-test-deb")
	if err != nil || !slices.Equal(advisoryIDs(got), []string{"TEST-0002"}) {
		t.Fatalf("Debian lookup after replace = %v, %v", advisoryIDs(got), err)
	}
	if n, err := s.CountAdvisories(ctx); err != nil || n != 2 {
		t.Fatalf("CountAdvisories = %d, %v; want 2", n, err)
	}
	if err := s.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func advisoryIDs(as []*domain.Advisory) []string {
	out := []string{}
	for _, a := range as {
		out = append(out, string(a.ID))
	}
	return out
}

func TestWithdrawnAdvisoryIsPreserved(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	a := syntheticAdvisory("TEST-0003")
	if err := s.UpsertAdvisories(ctx, []*domain.Advisory{a}); err != nil {
		t.Fatal(err)
	}
	withdrawn := syntheticAdvisory("TEST-0003")
	withdrawn.Modified = withdrawn.Modified.Add(24 * time.Hour)
	withdrawn.Withdrawn = withdrawn.Modified
	if err := s.UpsertAdvisories(ctx, []*domain.Advisory{withdrawn}); err != nil {
		t.Fatal(err)
	}
	got, err := s.AdvisoriesByPackage(ctx, testEcosystem, testPackage)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[0].IsWithdrawn() || !got[0].Withdrawn.Equal(withdrawn.Withdrawn) {
		t.Fatalf("withdrawn advisory not preserved: %+v", got)
	}
	if diff := cmp.Diff(withdrawn, got[0]); diff != "" {
		t.Fatalf("withdrawn advisory mismatch (-want +got):\n%s", diff)
	}
}

func TestUpdateIsAtomic(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	invalid := syntheticAdvisory("TEST-0005")
	invalid.Provenance.Source = ""
	err := s.UpsertAdvisories(ctx, []*domain.Advisory{syntheticAdvisory("TEST-0004"), invalid})
	if err == nil || !strings.Contains(err.Error(), "TEST-0005") {
		t.Fatalf("UpsertAdvisories with invalid record: err = %v", err)
	}
	errBoom := errors.New("boom")
	err = s.Update(ctx, func(tx *Tx) error {
		if err := tx.PutAdvisory(ctx, syntheticAdvisory("TEST-0006"), nil); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("Update error = %v, want boom", err)
	}
	if n, err := s.CountAdvisories(ctx); err != nil || n != 0 {
		t.Fatalf("CountAdvisories after failed updates = %d, %v; want 0", n, err)
	}
	if err := s.Update(ctx, func(tx *Tx) error { return tx.PutAdvisory(ctx, nil, nil) }); err == nil {
		t.Fatal("PutAdvisory(nil) succeeded")
	}
}

func TestMetadataRoundtrip(t *testing.T) {
	ctx := t.Context()
	s, _ := openTemp(t)
	m, err := s.Metadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !m.BuiltAt.IsZero() || len(m.Sources) != 0 || len(m.Licenses) != 0 || m.SchemaVersion != LatestSchemaVersion() {
		t.Fatalf("empty metadata = %+v", m)
	}
	built := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	fresh := []SourceFreshness{
		{Source: "test-a", FetchedAt: built.Add(-time.Hour), Origin: "https://example.invalid/a.zip"},
		{Source: "test-b", FetchedAt: built.Add(-2 * time.Hour), UpstreamModified: built.Add(-3 * time.Hour)},
	}
	lics := []DataLicense{
		{Source: "test-a", License: "CC-BY-4.0", Attribution: "Test data A", URL: "https://example.invalid/license"},
		{Source: "test-b", License: "CC0-1.0"},
	}
	err = s.Update(ctx, func(tx *Tx) error {
		if err := tx.SetBuiltAt(ctx, built); err != nil {
			return err
		}
		for _, f := range fresh {
			if err := tx.SetSourceFreshness(ctx, f); err != nil {
				return err
			}
		}
		for _, l := range lics {
			if err := tx.SetDataLicense(ctx, l); err != nil {
				return err
			}
		}
		// Updating an existing source replaces its values.
		fresh[0].FetchedAt = built
		return tx.SetSourceFreshness(ctx, fresh[0])
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err = s.Metadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := Metadata{SchemaVersion: LatestSchemaVersion(), BuiltAt: built, Sources: fresh, Licenses: lics}
	if diff := cmp.Diff(want, m); diff != "" {
		t.Fatalf("Metadata mismatch (-want +got):\n%s", diff)
	}
	err = s.Update(ctx, func(tx *Tx) error { return tx.SetSourceFreshness(ctx, SourceFreshness{Source: "x"}) })
	if err == nil {
		t.Fatal("SetSourceFreshness without fetch time succeeded")
	}
	err = s.Update(ctx, func(tx *Tx) error { return tx.SetDataLicense(ctx, DataLicense{Source: "x"}) })
	if err == nil {
		t.Fatal("SetDataLicense without license succeeded")
	}
}

// TestConcurrentReadersAndWriters runs readers against a writer on the same
// store and against a second store on the same file (as another process
// would), checking that readers never observe a partially written batch.
func TestConcurrentReadersAndWriters(t *testing.T) {
	ctx := t.Context()
	_, path := openTemp(t)
	// The writers compete for the write lock; SQLite does not queue lock
	// waiters fairly, so allow for a slow run under the race detector.
	slow := Options{BusyTimeout: time.Minute}
	s, err := Open(ctx, path, slow)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	other, err := Open(ctx, path, slow)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	reader, err := Open(ctx, path, Options{ReadOnly: true, BusyTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	const (
		batches   = 20
		batchSize = 10
		readers   = 6
	)
	// Every batch rewrites the same advisories with a new generation in the
	// summary; a consistent snapshot has one generation for all of them.
	batch := func(gen int) []*domain.Advisory {
		out := make([]*domain.Advisory, batchSize)
		for i := range out {
			a := syntheticAdvisory(fmt.Sprintf("TEST-%04d", 100+i))
			a.Summary = fmt.Sprintf("generation %d", gen)
			out[i] = a
		}
		return out
	}

	var wg sync.WaitGroup
	done := make(chan struct{})
	errs := make(chan error, readers+2)
	for w, st := range []*Store{s, other} {
		wg.Go(func() {
			for g := range batches {
				if err := st.UpsertAdvisories(ctx, batch(g*2+w)); err != nil {
					errs <- fmt.Errorf("writer %d: %w", w, err)
					return
				}
			}
		})
	}
	stores := []*Store{s, other, reader}
	var readWG sync.WaitGroup
	for r := range readers {
		st := stores[r%len(stores)]
		readWG.Go(func() {
			reads := 0
			for {
				select {
				case <-done:
					if reads == 0 {
						errs <- fmt.Errorf("reader %d never read", r)
					}
					return
				default:
				}
				got, err := st.AdvisoriesByPackage(ctx, testEcosystem, testPackage)
				if err != nil {
					errs <- fmt.Errorf("reader %d: %w", r, err)
					return
				}
				reads++
				if len(got) != 0 && len(got) != batchSize {
					errs <- fmt.Errorf("reader %d saw %d advisories, want 0 or %d", r, len(got), batchSize)
					return
				}
				for _, a := range got {
					if a.Summary != got[0].Summary || len(a.Affected) != 2 || len(a.Affected[0].Ranges) != 2 {
						errs <- fmt.Errorf("reader %d saw a torn snapshot: %q vs %q", r, a.Summary, got[0].Summary)
						return
					}
				}
			}
		})
	}
	wg.Wait()
	close(done)
	readWG.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if n, err := reader.CountAdvisories(ctx); err != nil || n != batchSize {
		t.Fatalf("CountAdvisories = %d, %v; want %d", n, err, batchSize)
	}
	if err := reader.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestOpenReadOnly(t *testing.T) {
	ctx := t.Context()
	missing := filepath.Join(t.TempDir(), "none.sqlite")
	_, err := Open(ctx, missing, Options{ReadOnly: true})
	assertUnverified(t, err, ErrMissing)
	if _, statErr := os.Stat(missing); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("read-only open created the file")
	}

	s, path := openTemp(t)
	if err := s.UpsertAdvisories(ctx, []*domain.Advisory{syntheticAdvisory("TEST-0007")}); err != nil {
		t.Fatal(err)
	}
	ro, err := Open(ctx, path, Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if !ro.ReadOnly() || s.ReadOnly() {
		t.Fatal("ReadOnly() mismatch")
	}
	if _, err := ro.Advisory(ctx, "TEST-0007"); err != nil {
		t.Fatal(err)
	}
	if err := ro.UpsertAdvisories(ctx, nil); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("write on read-only store: %v", err)
	}
	if err := ro.MigrateUp(ctx); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("MigrateUp on read-only store: %v", err)
	}
	// Reader connections refuse writes even through the raw pool.
	if _, err := ro.read.ExecContext(ctx, "DELETE FROM advisories"); err == nil {
		t.Fatal("reader connection accepted a write")
	}
}

func TestSchemaVersionMismatchFailsClosed(t *testing.T) {
	ctx := t.Context()

	t.Run("older", func(t *testing.T) {
		s, path := openTemp(t)
		if err := s.MigrateDownTo(ctx, 0); err != nil {
			t.Fatal(err)
		}
		_, err := Open(ctx, path, Options{ReadOnly: true})
		assertUnverified(t, err, ErrSchemaVersion)
		// A writable open migrates it back.
		s2, err := Open(ctx, path, Options{})
		if err != nil {
			t.Fatal(err)
		}
		_ = s2.Close()
	})

	t.Run("newer", func(t *testing.T) {
		s, path := openTemp(t)
		if _, err := s.write.ExecContext(ctx,
			"INSERT INTO "+gooseTable+" (version_id, is_applied) VALUES (?, 1)", LatestSchemaVersion()+1); err != nil {
			t.Fatal(err)
		}
		assertUnverified(t, s.Check(ctx), ErrSchemaVersion)
		for _, ro := range []bool{false, true} {
			_, err := Open(ctx, path, Options{ReadOnly: ro})
			assertUnverified(t, err, ErrSchemaVersion)
		}
	})
}

func TestCorruptDatabaseFailsClosed(t *testing.T) {
	ctx := t.Context()

	t.Run("not a database", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), FileName)
		if err := os.WriteFile(path, []byte(strings.Repeat("this is not a database\n", 400)), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, ro := range []bool{true, false} {
			_, err := Open(ctx, path, Options{ReadOnly: ro})
			assertUnverified(t, err, ErrCorrupt)
		}
	})

	t.Run("damaged pages", func(t *testing.T) {
		s, path := openTemp(t)
		var as []*domain.Advisory
		for i := range 50 {
			a := syntheticAdvisory(fmt.Sprintf("TEST-%04d", 1000+i))
			a.Details = strings.Repeat("padding ", 200)
			as = append(as, a)
		}
		if err := s.UpsertAdvisories(ctx, as); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path + "-wal"); err == nil {
			t.Fatal("WAL was not checkpointed on close")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		const pageSize = 4096
		if len(data) < 8*pageSize {
			t.Fatalf("database too small to damage: %d bytes", len(data))
		}
		// Keep page 1 (header and schema) intact and scribble over the
		// b-tree pages after it.
		for i := pageSize; i < len(data); i++ {
			if (i/pageSize)%2 == 1 {
				data[i] = byte(i * 31)
			}
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}

		ro, err := Open(ctx, path, Options{ReadOnly: true})
		if err != nil {
			assertUnverified(t, err, ErrCorrupt)
			return
		}
		defer ro.Close()
		assertUnverified(t, ro.Check(ctx), ErrCorrupt)
	})
}

func TestCacheDir(t *testing.T) {
	dir, err := CacheDir("")
	if err != nil {
		t.Skipf("no user cache directory: %v", err)
	}
	if filepath.Base(dir) != CacheDirName {
		t.Fatalf("CacheDir() = %q", dir)
	}
	override := t.TempDir()
	p, err := DefaultPath(override)
	if err != nil || p != filepath.Join(override, FileName) {
		t.Fatalf("DefaultPath(%q) = %q, %v", override, p, err)
	}
	rel, err := CacheDir("relative")
	if err != nil || !filepath.IsAbs(rel) {
		t.Fatalf("CacheDir(relative) = %q, %v", rel, err)
	}
}

func TestOpenRejectsBadPaths(t *testing.T) {
	ctx := context.Background()
	if _, err := Open(ctx, "", Options{}); err == nil {
		t.Fatal("empty path accepted")
	}
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "a?b"), Options{}); err == nil {
		t.Fatal("path with '?' accepted")
	}
}
