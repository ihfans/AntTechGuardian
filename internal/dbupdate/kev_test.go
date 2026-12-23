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
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev/kevtest"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv/osvtest"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

func kevProvider(t *testing.T, url string) *kev.Provider {
	t.Helper()
	p, err := kev.New(kev.Options{URL: url, UserAgent: "antguard/test", Backoff: time.Millisecond, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func updateKEV(t *testing.T, path, url string) (*KEVReport, error) {
	t.Helper()
	return UpdateKEV(context.Background(), KEVOptions{Path: path, Provider: kevProvider(t, url)})
}

// osvWithAliases serves one Go advisory that aliases CVE-0000-0001.
func osvWithAliases(t *testing.T) *osvtest.Bucket {
	t.Helper()
	rec := osvtest.Entry{Name: "TEST-0001.json", Data: []byte(`{"id":"TEST-0001","modified":"2026-01-01T00:00:00Z",` +
		`"aliases":["CVE-0000-0001"],"affected":[{"package":{"ecosystem":"Go","name":"example.invalid/mod"},` +
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]}`)}
	return osvtest.NewBucket(t, map[string][]byte{"Go": osvtest.Zip(t, rec)})
}

func TestUpdateKEV(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, storage.FileName)
	ctx := context.Background()

	// Advisories first, so that the coverage has something to map.
	b := osvWithAliases(t)
	if _, err := update(t, ctx, path, b.URL, "Go"); err != nil {
		t.Fatal(err)
	}

	f := kevtest.NewFeed(t, kevtest.Catalog("2026-01-02T03:04:05.678Z",
		kevtest.Entry(1, "Known"), kevtest.Entry(2, "Unknown"), kevtest.Entry(3, "Known")))
	rep, err := updateKEV(t, path, f.URL)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Fetch.NotModified || rep.Catalog.Count != 3 || rep.Catalog.Version != "2026-01-02" || rep.Advisories != 1 || rep.SizeBytes == 0 {
		t.Errorf("report = %+v", rep)
	}
	want := storage.KEVCoverage{Entries: 3, Ransomware: 2, Mapped: 1, MappedRansomware: 1,
		ByEcosystem: []storage.EcosystemCount{{Ecosystem: domain.EcosystemGo, Count: 1}}}
	if c := rep.Coverage; c.Entries != want.Entries || c.Ransomware != want.Ransomware || c.Mapped != want.Mapped ||
		c.MappedRansomware != want.MappedRansomware || len(c.ByEcosystem) != 1 || c.ByEcosystem[0] != want.ByEcosystem[0] {
		t.Errorf("coverage = %+v", rep.Coverage)
	}
	noTemp(t, dir)

	st, err := storage.Open(ctx, path, storage.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.KEVForAdvisory(ctx, "TEST-0001")
	if err != nil || len(got) != 1 || got[0].CVE != "CVE-0000-0001" || got[0].RansomwareUse != domain.RansomwareKnown {
		t.Errorf("KEVForAdvisory = %+v, %v", got, err)
	}
	meta, err := st.Metadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var src *storage.SourceFreshness
	for i := range meta.Sources {
		if meta.Sources[i].Source == kev.SourceName {
			src = &meta.Sources[i]
		}
	}
	if src == nil || src.Origin != f.URL || !src.UpstreamModified.Equal(time.Date(2026, 1, 2, 3, 4, 5, 678_000_000, time.UTC)) {
		t.Errorf("source freshness = %+v", src)
	}
	foundLicense := false
	for _, l := range meta.Licenses {
		if l == (storage.DataLicense{Source: "cisa-kev", License: "CC0-1.0", Attribution: kev.Attribution, URL: kev.LicenseURL}) {
			foundLicense = true
		}
	}
	if !foundLicense {
		t.Errorf("licenses = %+v", meta.Licenses)
	}
	firstFetch := src.FetchedAt
	_ = st.Close()

	// Unchanged feed: a conditional request, 304, only the fetch time moves.
	time.Sleep(10 * time.Millisecond)
	rep, err = updateKEV(t, path, f.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Fetch.NotModified || rep.Catalog.Count != 3 || rep.Coverage.Entries != 3 || f.IfNoneMatch() != `"1"` {
		t.Errorf("not modified report = %+v (If-None-Match %q)", rep, f.IfNoneMatch())
	}
	st, err = storage.Open(ctx, path, storage.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	meta, _ = st.Metadata(ctx)
	for _, s := range meta.Sources {
		if s.Source == kev.SourceName && !s.FetchedAt.After(firstFetch) {
			t.Errorf("fetched_at did not move: %v", s.FetchedAt)
		}
	}
	_ = st.Close()

	// A newer catalog replaces the entries; the advisories stay.
	f.Set(kevtest.Catalog("2026-01-03T00:00:00Z", kevtest.Entry(2, "Unknown")))
	rep, err = updateKEV(t, path, f.URL)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Catalog.Count != 1 || rep.Coverage.Entries != 1 || rep.Coverage.Mapped != 0 || rep.Advisories != 1 {
		t.Errorf("replaced report = %+v", rep)
	}
}

func TestUpdateKEVFailClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, storage.FileName)
	f := kevtest.NewFeed(t, kevtest.Catalog("2026-01-02T00:00:00Z", kevtest.Entry(1, "Known")))
	if _, err := updateKEV(t, path, f.URL); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	cases := map[string]func(){
		"server error":   func() { f.Fail.Store(100) },
		"invalid json":   func() { f.Set([]byte("{")) },
		"count mismatch": func() { f.Set(kevtest.CatalogCount("2026-01-05T00:00:00Z", "2", kevtest.Entry(1, "Known"))) },
		"bad ransomware": func() { f.Set(kevtest.Catalog("2026-01-05T00:00:00Z", kevtest.Entry(1, "known"))) },
		"duplicate cve": func() {
			f.Set(kevtest.Catalog("2026-01-05T00:00:00Z", kevtest.Entry(1, "Known"), kevtest.Entry(1, "Known")))
		},
		"rollback": func() { f.Set(kevtest.Catalog("2026-01-01T00:00:00Z", kevtest.Entry(1, "Known"))) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			setup()
			defer f.Fail.Store(0)
			_, err := updateKEV(t, path, f.URL)
			if r, ok := exitcode.ReasonOf(err); !ok || r != domain.ReasonDBUpdateFailed {
				t.Fatalf("err = %v, want DB_UPDATE_FAILED", err)
			}
			if name == "rollback" && !errors.Is(err, ErrKEVRollback) {
				t.Errorf("err = %v", err)
			}
			if now, _ := os.ReadFile(path); !bytes.Equal(now, original) {
				t.Error("the failed update changed the database")
			}
			noTemp(t, dir)
		})
	}

}
