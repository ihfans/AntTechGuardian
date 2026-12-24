// SPDX-License-Identifier: AGPL-3.0-or-later

package dbupdate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/freshness"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/ghsa"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/ghsa/ghsatest"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev/kevtest"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv/osvtest"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

var ghsaNow = time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)

type ghsaUpdate func(context.Context, GHSAOptions) (*GHSAReport, error)

func runGHSA(t *testing.T, fn ghsaUpdate, path string, s *ghsatest.Server, at time.Time) (*GHSAReport, error) {
	t.Helper()
	clock := func() time.Time { return at }
	p, err := ghsa.New(ghsa.Options{
		ArchiveURL: s.ArchiveURL(), APIURL: s.APIURL(), Backoff: time.Millisecond, Retries: 1, TempDir: filepath.Dir(path), Now: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return fn(t.Context(), GHSAOptions{Path: path, Provider: p, Now: clock})
}

// inspect opens the database read-only.
func inspect(t *testing.T, path string, fn func(*storage.Store)) {
	t.Helper()
	st, err := storage.Open(t.Context(), path, storage.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fn(st)
}

func fetchedAt(t *testing.T, path, source string) (at time.Time, found bool) {
	t.Helper()
	inspect(t, path, func(st *storage.Store) {
		f, ok, err := storedSource(t.Context(), st, source)
		if err != nil {
			t.Fatal(err)
		}
		at, found = f.FetchedAt, ok
	})
	return at, found
}

func ghsaArchive(t *testing.T, day int, entries ...ghsatest.Entry) []byte {
	return ghsatest.Archive(t, time.Date(2026, 1, day, 0, 0, 0, 0, time.UTC), entries...)
}

func TestUpdateGHSA(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, storage.FileName)
	shared := ghsatest.ID(0)
	bucket := osvtest.NewBucket(t, map[string][]byte{"Go": osvtest.Zip(t, osvtest.Record(shared, "Go", "example.invalid/mod", "2026-01-01T00:00:00Z"))})
	if _, err := update(t, t.Context(), path, bucket.URL, "Go"); err != nil {
		t.Fatal(err)
	}
	both := ghsatest.Reviewed(shared, "Go", "example.invalid/mod", "2.0.0", "")
	only := ghsatest.Reviewed(ghsatest.ID(1), "GitHub Actions", "example/action", "1", `"aliases":["CVE-0000-0001"],`)
	s := ghsatest.NewServer(t, ghsaArchive(t, 5, both, only))

	rep, err := runGHSA(t, UpdateGHSA, path, s, ghsaNow)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Reviewed.Delivered != 2 || rep.Stored != 2 || rep.Linked != 1 || rep.Advisories != 2 || len(rep.Missing) != 0 {
		t.Errorf("report = %+v", rep)
	}
	noTemp(t, dir)
	records := func(want string) {
		t.Helper()
		inspect(t, path, func(st *storage.Store) {
			recs, err := st.AdvisoryRecords(t.Context(), domain.AdvisoryID(shared))
			if err != nil || len(recs) != 2 || recs[0].Affected[0].Ranges[0].Events[1].Fixed != want || recs[1].Provenance.Source != "ghsa" {
				t.Errorf("records = %+v, %v", recs, err)
			}
		})
	}
	records("1.0.0")

	// An OSV update that changes the shared advisory leaves GitHub's alone.
	changed := osvtest.Record(shared, "Go", "example.invalid/mod", "2026-01-02T00:00:00Z")
	changed.Data = bytes.ReplaceAll(changed.Data, []byte(`"1.0.0"`), []byte(`"1.5.0"`))
	bucket.SetArchive("Go", osvtest.Zip(t, changed))
	if _, err := update(t, t.Context(), path, bucket.URL, "Go"); err != nil {
		t.Fatal(err)
	}
	records("1.5.0")

	// Unchanged: only the fetch time moves.
	later := ghsaNow.Add(time.Hour)
	if rep, err = runGHSA(t, UpdateGHSA, path, s, later); err != nil || !rep.Reviewed.NotModified || rep.Stored != 2 {
		t.Fatalf("unchanged: %+v, %v", rep, err)
	}
	if at, _ := fetchedAt(t, path, "ghsa"); !at.Equal(later) {
		t.Errorf("fetched at %v, want %v", at, later)
	}

	// KEV reaches an advisory that only GitHub has.
	if _, err := updateKEV(t, path, kevtest.NewFeed(t, kevtest.Catalog("2026-01-02T00:00:00Z", kevtest.Entry(1, "Known"))).URL); err != nil {
		t.Fatal(err)
	}
	inspect(t, path, func(st *storage.Store) {
		if got, err := st.KEVForAdvisory(t.Context(), domain.AdvisoryID(ghsatest.ID(1))); err != nil || len(got) != 1 {
			t.Errorf("KEVForAdvisory = %+v, %v", got, err)
		}
	})

	// A record that vanished is kept and reported; an unreadable one is
	// not taken for a vanished one.
	broken := both
	broken.Data = "{"
	s.SetArchive(ghsaArchive(t, 6, broken, ghsatest.Reviewed(ghsatest.ID(2), "npm", "x", "1.0.0", "")))
	rep, err = runGHSA(t, UpdateGHSA, path, s, later)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Reviewed.Rejected != 1 || rep.Stored != 3 || len(rep.Missing) != 1 || rep.Missing[0] != domain.AdvisoryID(ghsatest.ID(1)) {
		t.Errorf("report = %+v", rep)
	}
}

func TestUpdateGHSAFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, storage.FileName)
	entry := ghsatest.Reviewed(ghsatest.ID(0), "npm", "x", "1.0.0", "")
	evil := ghsatest.Malware{ID: ghsatest.ID(3), Updated: ghsaNow.Add(-time.Hour), Ecosystem: "npm", Package: "evil", Range: ">= 0"}
	s := ghsatest.NewServer(t, ghsaArchive(t, 5, entry), evil)
	for _, fn := range []ghsaUpdate{UpdateGHSA, UpdateGHSAMalware} {
		if _, err := runGHSA(t, fn, path, s, ghsaNow); err != nil {
			t.Fatal(err)
		}
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		fn    ghsaUpdate
		setup func()
		want  error
	}{
		"server error":        {UpdateGHSA, func() { s.Fail.Store(100) }, nil},
		"rollback":            {UpdateGHSA, func() { s.SetArchive(ghsaArchive(t, 4, entry)) }, ErrGHSARollback},
		"truncated":           {UpdateGHSA, func() { a := ghsaArchive(t, 6, entry); s.SetArchive(a[:len(a)-20]) }, ghsa.ErrInvalid},
		"malware unreachable": {UpdateGHSAMalware, func() { s.Fail.Store(100) }, nil},
		"malware quota":       {UpdateGHSAMalware, func() { s.Quota.Store(0) }, ghsa.ErrRateLimited},
	} {
		t.Run(name, func(t *testing.T) {
			c.setup()
			defer func() { s.Fail.Store(0); s.Quota.Store(-1) }()
			_, err := runGHSA(t, c.fn, path, s, ghsaNow)
			if r, ok := exitcode.ReasonOf(err); !ok || r != domain.ReasonDBUpdateFailed || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("err = %v", err)
			}
			if now, _ := os.ReadFile(path); !bytes.Equal(now, original) {
				t.Error("the failed update changed the database")
			}
			noTemp(t, dir)
		})
	}
}

func TestUpdateGHSAMalware(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	mal := func(n int, at time.Time) ghsatest.Malware {
		return ghsatest.Malware{ID: ghsatest.ID(n), Updated: at, Ecosystem: "npm", Package: "evil", Range: ">= 0"}
	}
	day := func(n int) time.Time { return ghsaNow.AddDate(0, 0, -n) }
	s := ghsatest.NewServer(t, nil, mal(0, day(20)), mal(1, day(10)), mal(2, day(5)), mal(3, day(4)))

	// The quota ends the first update after one page. The source then
	// counts as current only up to what was read, and so is stale.
	s.Quota.Store(1)
	rep, err := runGHSA(t, UpdateGHSAMalware, path, s, ghsaNow)
	if err != nil || rep.Malware.Complete || rep.Stored != 2 || !rep.Since.Equal(ghsaNow.Add(-MalwareWindow)) {
		t.Fatalf("limited: %+v, %v", rep, err)
	}
	if at, _ := fetchedAt(t, path, "ghsa-malware"); !at.Equal(day(5)) {
		t.Errorf("fetched at %v, want %v", at, day(5))
	}
	inspect(t, path, func(st *storage.Store) {
		meta, err := st.Metadata(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if r := freshness.Evaluate(meta.Sources, freshness.Policy{CI: true}, ghsaNow); !r.Sources[0].Stale {
			t.Errorf("freshness = %+v, want stale", r)
		}
	})

	// The next one continues there and catches up.
	s.Quota.Store(-1)
	rep, err = runGHSA(t, UpdateGHSAMalware, path, s, ghsaNow)
	if err != nil || !rep.Malware.Complete || rep.Malware.Records != 2 || rep.Stored != 3 || !rep.Since.Equal(ghsaNow.Add(-MalwareWindow)) {
		t.Fatalf("continued: %+v, %v", rep, err)
	}
	if at, _ := fetchedAt(t, path, "ghsa-malware"); !at.Equal(ghsaNow) {
		t.Errorf("fetched at %v", at)
	}

	// Afterwards only changes are read, with an overlap.
	s.SetMalware(mal(1, day(10)), mal(4, ghsaNow.Add(-malwareOverlap/2)))
	rep, err = runGHSA(t, UpdateGHSAMalware, path, s, ghsaNow.Add(time.Hour))
	if err != nil || rep.Malware.Records != 1 || rep.Stored != 4 {
		t.Fatalf("changes: %+v, %v", rep, err)
	}
	inspect(t, path, func(st *storage.Store) {
		got, err := st.AdvisoriesByPackage(t.Context(), domain.EcosystemNPM, "evil")
		if err != nil || len(got) != 4 || !got[0].IsMalicious() {
			t.Errorf("stored = %+v, %v", got, err)
		}
	})
	if _, found := fetchedAt(t, path, "ghsa"); found {
		t.Error("the malware update recorded the reviewed source as fetched")
	}
}
