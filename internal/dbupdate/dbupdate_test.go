// SPDX-License-Identifier: AGPL-3.0-or-later

package dbupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv/osvtest"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

func archives(t *testing.T) map[string][]byte {
	return map[string][]byte{
		"Go": osvtest.Zip(t,
			osvtest.Record("TEST-0001", "Go", "example.invalid/mod", "2026-01-01T00:00:00Z"),
			osvtest.Record("MAL-0000-0001", "Go", "example.invalid/evil", "2026-01-02T00:00:00Z"),
		),
		"crates.io": osvtest.Zip(t,
			osvtest.Record("RUSTSEC-0000-0001", "crates.io", "example-crate", "2026-01-03T00:00:00Z"),
		),
	}
}

func provider(t *testing.T, base string) *osv.Provider {
	t.Helper()
	p, err := osv.New(osv.Options{BaseURL: base, UserAgent: "antguard/test", Backoff: time.Millisecond, Retries: 1, TempDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func update(t *testing.T, ctx context.Context, path, base string, ecos ...domain.Ecosystem) (*Report, error) {
	t.Helper()
	return Update(ctx, Options{Path: path, Ecosystems: ecos, Provider: provider(t, base)})
}

// noTemp checks that an update left nothing but the database and its
// lock file behind.
func noTemp(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != storage.FileName && e.Name() != storage.FileName+".lock" {
			t.Errorf("left behind: %s", e.Name())
		}
	}
}

func TestUpdate(t *testing.T) {
	b := osvtest.NewBucket(t, archives(t))
	dir := t.TempDir()
	path := filepath.Join(dir, storage.FileName)
	ctx := context.Background()

	rep, err := update(t, ctx, path, b.URL, "Go")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Advisories != 2 || len(rep.Archives) != 1 || rep.Archives[0].Delivered != 2 || rep.SizeBytes == 0 {
		t.Errorf("report = %+v", rep)
	}
	noTemp(t, dir)

	// A second ecosystem is added to the existing content.
	if rep, err = update(t, ctx, path, b.URL, "crates.io"); err != nil {
		t.Fatal(err)
	}
	if rep.Advisories != 3 {
		t.Errorf("advisories = %d, want 3", rep.Advisories)
	}

	st, err := storage.Open(ctx, path, storage.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	got, err := st.AdvisoriesByPackage(ctx, "Go", "example.invalid/evil")
	if err != nil || len(got) != 1 || !got[0].IsMalicious() {
		t.Fatalf("lookup = %v, %v", got, err)
	}
	raw, err := st.RawAdvisory(ctx, "osv", "MAL-0000-0001")
	if err != nil || !bytes.Contains(raw, []byte(`"MAL-0000-0001"`)) {
		t.Errorf("raw record = %s, %v", raw, err)
	}
	meta, err := st.Metadata(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if meta.BuiltAt.IsZero() || len(meta.Sources) != 2 {
		t.Fatalf("metadata = %+v", meta)
	}
	for _, s := range meta.Sources {
		if !strings.HasPrefix(s.Source, SourcePrefix) || s.UpstreamModified.IsZero() || !strings.HasPrefix(s.Origin, b.URL) {
			t.Errorf("source = %+v", s)
		}
	}
	licenses := map[string]string{}
	for _, l := range meta.Licenses {
		licenses[l.Source] = l.License
	}
	if licenses["osv/rustsec"] != "CC0-1.0" || licenses["osv/malicious-packages"] != "Apache-2.0" || licenses["osv/osv"] != osv.LicenseNoAssertion {
		t.Errorf("licenses = %v", licenses)
	}
	_ = st.Close()

	// Unchanged exports are not downloaded again and keep their freshness.
	before := b.Requests.Load()
	rep, err = update(t, ctx, path, b.URL, "Go", "crates.io")
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Archives[0].NotModified || !rep.Archives[1].NotModified || rep.Advisories != 3 {
		t.Errorf("second run: %+v %+v", rep.Archives[0], rep.Archives[1])
	}
	if b.Requests.Load() != before+2 {
		t.Errorf("requests = %d", b.Requests.Load()-before)
	}
}

// TestFailedUpdateKeepsDatabase checks that network failures, archive
// errors and cancellation leave the previous database byte for byte
// unchanged and remove the temporary copy.
// TestUpdateUnchangedExportFillsNewColumns: an export that did not change is
// not read again, so the migration has to fill what older versions did not
// store.
func TestUpdateUnchangedExportFillsNewColumns(t *testing.T) {
	ctx := t.Context()
	b := osvtest.NewBucket(t, map[string][]byte{"Go": osvtest.Zip(t, osvtest.Entry{Name: "TEST-0001.json", Data: []byte(
		`{"id":"TEST-0001","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"example.invalid/mod"},` +
			`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}],` +
			`"database_specific":{"last_known_affected_version_range":"< 1.2.0"}}]}`)})})
	path := filepath.Join(t.TempDir(), storage.FileName)
	if _, err := update(t, ctx, path, b.URL, "Go"); err != nil {
		t.Fatal(err)
	}
	st, err := storage.Open(ctx, path, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	err = st.MigrateDownTo(ctx, 202612250100)
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.Open(ctx, path, storage.Options{ReadOnly: true}); !errors.Is(err, storage.ErrSchemaVersion) {
		t.Fatalf("a scan opens the old database: %v", err)
	}
	rep, err := update(t, ctx, path, b.URL, "Go")
	if err != nil || !rep.Archives[0].NotModified {
		t.Fatalf("report %+v, %v; want an unchanged export", rep, err)
	}
	inspect(t, path, func(st *storage.Store) {
		advs, err := st.AdvisoriesByPackage(ctx, "Go", "example.invalid/mod")
		if err != nil || len(advs) != 1 || advs[0].Affected[0].LastKnownAffected != "< 1.2.0" {
			t.Errorf("%+v, %v", advs, err)
		}
	})
}

func TestFailedUpdateKeepsDatabase(t *testing.T) {
	b := osvtest.NewBucket(t, archives(t))
	dir := t.TempDir()
	path := filepath.Join(dir, storage.FileName)
	ctx := context.Background()
	if _, err := update(t, ctx, path, b.URL, "Go"); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T) {
		t.Helper()
		now, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(now, original) {
			t.Error("database changed")
		}
		noTemp(t, dir)
	}

	t.Run("server error", func(t *testing.T) {
		b.Fail.Store(100)
		defer b.Fail.Store(0)
		_, err := Update(ctx, Options{Path: path, Ecosystems: []domain.Ecosystem{"crates.io"}, Provider: provider(t, b.URL), Fresh: true})
		if r, _ := exitcode.ReasonOf(err); r != domain.ReasonDBUpdateFailed {
			t.Errorf("reason = %v (%v)", r, err)
		}
		check(t)
	})
	t.Run("unreachable", func(t *testing.T) {
		_, err := update(t, ctx, path, "http://127.0.0.1:1", "crates.io")
		if r, _ := exitcode.ReasonOf(err); r != domain.ReasonDBUpdateFailed || !errors.Is(err, osv.ErrNetwork) {
			t.Errorf("reason = %v (%v)", r, err)
		}
		check(t)
	})
	t.Run("invalid archive", func(t *testing.T) {
		b.SetArchive("crates.io", []byte("not a zip"))
		defer b.SetArchive("crates.io", archives(t)["crates.io"])
		_, err := update(t, ctx, path, b.URL, "crates.io")
		if r, _ := exitcode.ReasonOf(err); r != domain.ReasonDBUpdateFailed || !errors.Is(err, osv.ErrArchive) {
			t.Errorf("reason = %v (%v)", r, err)
		}
		check(t)
	})
	t.Run("second ecosystem fails", func(t *testing.T) {
		_, err := update(t, ctx, path, b.URL, "crates.io", "missing")
		if r, _ := exitcode.ReasonOf(err); r != domain.ReasonDBUpdateFailed {
			t.Errorf("reason = %v (%v)", r, err)
		}
		check(t)
	})
	t.Run("cancelled", func(t *testing.T) {
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		_, err := update(t, cctx, path, b.URL, "crates.io")
		if r, _ := exitcode.ReasonOf(err); r != domain.ReasonInterrupted {
			t.Errorf("reason = %v (%v)", r, err)
		}
		check(t)
	})
}

func TestUpdateCorruptDatabase(t *testing.T) {
	b := osvtest.NewBucket(t, archives(t))
	dir := t.TempDir()
	path := filepath.Join(dir, storage.FileName)
	junk := bytes.Repeat([]byte("not a database "), 1000)
	if err := os.WriteFile(path, junk, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := update(t, ctx, path, b.URL, "Go"); err == nil {
		t.Fatal("updated a corrupt database without --fresh")
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, junk) {
		t.Error("corrupt database was modified")
	}
	noTemp(t, dir)

	rep, err := Update(ctx, Options{Path: path, Ecosystems: []domain.Ecosystem{"Go"}, Provider: provider(t, b.URL), Fresh: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Advisories != 2 {
		t.Errorf("advisories = %d", rep.Advisories)
	}
	noTemp(t, dir)
}

func TestUpdateOptions(t *testing.T) {
	ctx := context.Background()
	if _, err := Update(ctx, Options{Path: "x", Ecosystems: []domain.Ecosystem{"Go"}}); err == nil {
		t.Error("no provider accepted")
	}
	if _, err := Update(ctx, Options{Path: "x", Provider: provider(t, "https://example.invalid")}); err == nil {
		t.Error("no ecosystems accepted")
	}
}

func TestConcurrentUpdateIsRefused(t *testing.T) {
	b := osvtest.NewBucket(t, archives(t))
	dir := t.TempDir()
	path := filepath.Join(dir, storage.FileName)
	if _, err := update(t, context.Background(), path, b.URL, "Go"); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(path)
	before := b.Requests.Load()

	held, err := AcquireLock(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = update(t, context.Background(), path, b.URL, "crates.io")
	if !errors.Is(err, storage.ErrLocked) {
		t.Fatalf("update while locked: %v", err)
	}
	if r, _ := exitcode.ReasonOf(err); r != domain.ReasonDBUpdateFailed {
		t.Errorf("reason %s", r)
	}
	if _, err := AcquireLock(path); !errors.Is(err, storage.ErrLocked) {
		t.Errorf("second AcquireLock: %v", err)
	}
	if b.Requests.Load() != before {
		t.Error("a refused update made network requests")
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, original) {
		t.Error("a refused update changed the database")
	}

	// The holder may pass its lock in; a lock for another file is refused.
	if _, err := Update(context.Background(), Options{Path: path, Ecosystems: []domain.Ecosystem{"crates.io"}, Provider: provider(t, b.URL), Lock: held}); err != nil {
		t.Fatalf("update with the caller's lock: %v", err)
	}
	other := filepath.Join(t.TempDir(), storage.FileName)
	if _, err := Update(context.Background(), Options{Path: other, Ecosystems: []domain.Ecosystem{"Go"}, Provider: provider(t, b.URL), Lock: held}); err == nil {
		t.Error("a lock for another database was accepted")
	}
	if err := held.Unlock(); err != nil {
		t.Fatal(err)
	}
	// Released: the next update runs.
	if _, err := update(t, context.Background(), path, b.URL, "Go"); err != nil {
		t.Fatal(err)
	}
	noTemp(t, dir)
}

func TestReplaceWhileInUse(t *testing.T) {
	b := osvtest.NewBucket(t, archives(t))
	dir := t.TempDir()
	path := filepath.Join(dir, storage.FileName)
	if _, err := update(t, context.Background(), path, b.URL, "Go"); err != nil {
		t.Fatal(err)
	}

	// Simulate Windows refusing to replace a database a scan has open.
	failures := 0
	oldReplace, oldDelay := replaceFile, replaceDelay
	t.Cleanup(func() { replaceFile, replaceDelay = oldReplace, oldDelay })
	replaceDelay = 0
	replaceFile = func(src, dst string) error {
		if failures > 0 {
			failures--
			return fmt.Errorf("replace database: %w: sharing violation", storage.ErrInUse)
		}
		return storage.Replace(src, dst)
	}

	// Released in time: the retry succeeds.
	failures = replaceAttempts - 1
	if _, err := update(t, context.Background(), path, b.URL, "crates.io"); err != nil {
		t.Fatalf("retry: %v", err)
	}
	noTemp(t, dir)
	original, _ := os.ReadFile(path)

	// Never released: a clear error, the database unchanged, no leftovers.
	failures = 1 << 30
	_, err := update(t, context.Background(), path, b.URL, "Go")
	if !errors.Is(err, storage.ErrInUse) {
		t.Fatalf("in use: %v", err)
	}
	if r, _ := exitcode.ReasonOf(err); r != domain.ReasonDBUpdateFailed {
		t.Errorf("reason %s", r)
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, original) {
		t.Error("database changed")
	}
	noTemp(t, dir)
}

func TestUpdateWhileReaderOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows refuses to replace an open file; see TestReplaceWhileInUse")
	}
	ctx := context.Background()
	b := osvtest.NewBucket(t, archives(t))
	path := filepath.Join(t.TempDir(), storage.FileName)
	if _, err := update(t, ctx, path, b.URL, "Go"); err != nil {
		t.Fatal(err)
	}
	reader, err := storage.Open(ctx, path, storage.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if n, err := reader.CountAdvisories(ctx); err != nil || n != 2 {
		t.Fatalf("before: %d, %v", n, err)
	}
	if _, err := update(t, ctx, path, b.URL, "crates.io"); err != nil {
		t.Fatalf("update with an open reader: %v", err)
	}
	// The open reader keeps a consistent view of the file it opened.
	if n, err := reader.CountAdvisories(ctx); err != nil || n != 2 {
		t.Errorf("open reader after the update: %d, %v", n, err)
	}
	fresh, err := storage.Open(ctx, path, storage.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if n, err := fresh.CountAdvisories(ctx); err != nil || n != 3 {
		t.Errorf("new reader: %d, %v", n, err)
	}
}
