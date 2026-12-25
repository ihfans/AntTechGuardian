// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv/osvtest"
)

type entry = osvtest.Entry

func makeZip(t testing.TB, entries ...entry) []byte { return osvtest.Zip(t, entries...) }

// recordsZip returns an archive with every synthetic record plus one
// record that fails to normalize.
func recordsZip(t testing.TB) []byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "records", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no records: %v", err)
	}
	var entries []entry
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry{Name: filepath.Base(f), Data: data})
	}
	entries = append(entries, entry{Name: "TEST-BROKEN.json", Data: []byte(`{"id":"TEST-BROKEN"}`)})
	return makeZip(t, entries...)
}

func newTestProvider(t testing.TB, base string, mod func(*Options)) *Provider {
	t.Helper()
	opts := Options{
		BaseURL:   base,
		UserAgent: "antguard/test",
		Backoff:   time.Millisecond,
		TempDir:   t.TempDir(),
		Now:       func() time.Time { return time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC) },
	}
	if mod != nil {
		mod(&opts)
	}
	p, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func collect(t testing.TB, p *Provider, req ArchiveRequest) (*ArchiveResult, []*Normalized, []*RecordError, error) {
	t.Helper()
	var got []*Normalized
	var rejected []*RecordError
	res, err := p.FetchArchive(context.Background(), req,
		func(n *Normalized) error { got = append(got, n); return nil },
		func(e *RecordError) { rejected = append(rejected, e) })
	return res, got, rejected, err
}

func TestFetchArchive(t *testing.T) {
	b := osvtest.NewBucket(t, map[string][]byte{"npm": recordsZip(t)})
	p := newTestProvider(t, b.URL, nil)

	res, got, rejected, err := collect(t, p, ArchiveRequest{Ecosystem: "npm"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 5 || res.Delivered != 4 || res.Rejected != 1 || len(got) != 4 || len(rejected) != 1 {
		t.Errorf("records=%d delivered=%d rejected=%d (callbacks %d/%d)", res.Records, res.Delivered, res.Rejected, len(got), len(rejected))
	}
	if rejected[0].Entry != "TEST-BROKEN.json" {
		t.Errorf("rejected entry = %q", rejected[0].Entry)
	}
	if res.Withdrawn != 1 || res.Malicious != 2 {
		t.Errorf("withdrawn=%d malicious=%d", res.Withdrawn, res.Malicious)
	}
	if !res.ChecksumVerified || res.ETag == "" || res.LastModified.IsZero() {
		t.Errorf("checksum=%v etag=%q lastmod=%v", res.ChecksumVerified, res.ETag, res.LastModified)
	}
	if want := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC); !res.Newest.Equal(want) {
		t.Errorf("newest = %v, want %v", res.Newest, want)
	}
	if ua := b.UserAgent(); ua != "antguard/test" || b.BadRequests.Load() != 0 {
		t.Errorf("User-Agent = %v", ua)
	}
	for _, n := range got {
		if n.Advisory.Provenance.URL != b.URL+"/npm/all.zip" {
			t.Errorf("provenance url = %q", n.Advisory.Provenance.URL)
		}
	}
	entries, _ := os.ReadDir(p.opts.TempDir)
	if len(entries) != 0 {
		t.Errorf("temporary files left behind: %v", entries)
	}

	// A second request with the ETag is answered with 304.
	res2, got2, _, err := collect(t, p, ArchiveRequest{Ecosystem: "npm", ETag: res.ETag})
	if err != nil {
		t.Fatal(err)
	}
	if !res2.NotModified || len(got2) != 0 || res2.ETag != res.ETag {
		t.Errorf("not modified = %v, delivered %d, etag %q", res2.NotModified, len(got2), res2.ETag)
	}

	// Since filters unchanged records.
	_, got3, _, err := collect(t, p, ArchiveRequest{Ecosystem: "npm", Since: time.Date(2026, 2, 15, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if len(got3) != 2 {
		t.Errorf("since: delivered %d, want 2", len(got3))
	}
}

func TestFetchInterface(t *testing.T) {
	srv := osvtest.NewBucket(t, map[string][]byte{"npm": recordsZip(t), "Go": makeZip(t)})
	srv.ExtraEcosystems = []string{"../evil", "a/b", " ", "c\\d"}
	p := newTestProvider(t, srv.URL, nil)
	var ids []domain.AdvisoryID
	err := p.Fetch(context.Background(), domain.FetchRequest{}, func(a *domain.Advisory) error {
		ids = append(ids, a.ID)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 4 {
		t.Errorf("fetched %v", ids)
	}
	ecos, err := p.Ecosystems(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ecos {
		if strings.Contains(string(e), "..") {
			t.Errorf("unsafe ecosystem name accepted: %q", e)
		}
	}
	if len(ecos) != 2 {
		t.Errorf("ecosystems = %v", ecos)
	}
	stop := errors.New("stop")
	if err := p.Fetch(context.Background(), domain.FetchRequest{Ecosystems: []domain.Ecosystem{"npm"}},
		func(*domain.Advisory) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("yield error not returned: %v", err)
	}
}

// A list that ends early is read again, within the same number of attempts
// as any other failure, and never used in part.
func TestEcosystemsTruncated(t *testing.T) {
	b := osvtest.NewBucket(t, map[string][]byte{"Go": nil, "PyPI": nil, "crates.io": nil, "npm": nil})
	p := newTestProvider(t, b.URL, nil)
	b.TruncateList.Store(1)
	ecos, err := p.Ecosystems(t.Context())
	if err != nil || len(ecos) != 4 || b.ListRequests.Load() != 2 {
		t.Errorf("ecosystems = %q after %d requests, %v", ecos, b.ListRequests.Load(), err)
	}
	b.ListRequests.Store(0)
	b.TruncateList.Store(1000)
	ecos, err = p.Ecosystems(t.Context())
	if !errors.Is(err, ErrNetwork) || !errors.Is(err, io.ErrUnexpectedEOF) || ecos != nil {
		t.Errorf("always truncated: %q, %v", ecos, err)
	}
	if n := b.ListRequests.Load(); n != 4 {
		t.Errorf("%d requests, want 4", n)
	}
}

func TestRetries(t *testing.T) {
	b := osvtest.NewBucket(t, map[string][]byte{"npm": recordsZip(t)})
	p := newTestProvider(t, b.URL, nil)

	b.Fail.Store(2)
	if _, _, _, err := collect(t, p, ArchiveRequest{Ecosystem: "npm"}); err != nil {
		t.Fatalf("transient errors not retried: %v", err)
	}

	b.Fail.Store(10)
	_, _, _, err := collect(t, p, ArchiveRequest{Ecosystem: "npm"})
	var se *StatusError
	if !errors.Is(err, ErrNetwork) || !errors.As(err, &se) || se.Status != http.StatusServiceUnavailable {
		t.Errorf("err = %v, want ErrNetwork with HTTP 503", err)
	}
	if left := b.Fail.Load(); left != 6 {
		t.Errorf("made %d attempts, want 4 (1 + 3 retries)", 10-left)
	}

	b.Fail.Store(0)
	before := b.Requests.Load()
	_, _, _, err = collect(t, p, ArchiveRequest{Ecosystem: "missing"})
	if !errors.Is(err, ErrNetwork) || !errors.As(err, &se) || se.Status != http.StatusNotFound {
		t.Errorf("err = %v, want ErrNetwork with HTTP 404", err)
	}
	if b.Requests.Load() != before {
		t.Error("404 was retried")
	}
}

func TestChecksumMismatch(t *testing.T) {
	b := osvtest.NewBucket(t, map[string][]byte{"npm": recordsZip(t)})
	b.BadHash.Store(true)
	p := newTestProvider(t, b.URL, func(o *Options) { o.Retries = 1 })
	_, got, _, err := collect(t, p, ArchiveRequest{Ecosystem: "npm"})
	if !errors.Is(err, ErrNetwork) || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("err = %v", err)
	}
	if len(got) != 0 {
		t.Error("records delivered from an archive with a bad checksum")
	}
	if n := b.Requests.Load(); n != 2 {
		t.Errorf("requests = %d, want 2", n)
	}
}

func TestUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	base := srv.URL
	srv.Close()
	p := newTestProvider(t, base, func(o *Options) { o.Retries = 1 })
	_, _, _, err := collect(t, p, ArchiveRequest{Ecosystem: "npm"})
	if !errors.Is(err, ErrNetwork) {
		t.Errorf("err = %v, want ErrNetwork", err)
	}
}

func TestDownloadLimit(t *testing.T) {
	data := recordsZip(t)
	srv := osvtest.NewBucket(t, map[string][]byte{"npm": data})
	p := newTestProvider(t, srv.URL, func(o *Options) { o.Limits.MaxDownload = int64(len(data) - 1) })
	_, _, _, err := collect(t, p, ArchiveRequest{Ecosystem: "npm"})
	if !errors.Is(err, ErrArchive) {
		t.Errorf("err = %v, want ErrArchive", err)
	}

	// Without Content-Length the limit is enforced while reading.
	chunked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.(http.Flusher).Flush()
		_, _ = w.Write(data)
	}))
	t.Cleanup(chunked.Close)
	p = newTestProvider(t, chunked.URL, func(o *Options) { o.Limits.MaxDownload = 100 })
	_, _, _, err = collect(t, p, ArchiveRequest{Ecosystem: "npm"})
	if !errors.Is(err, ErrArchive) {
		t.Errorf("chunked: err = %v, want ErrArchive", err)
	}
}

func TestArchiveLimits(t *testing.T) {
	rec := []byte(`{"id":"TEST-1","modified":"2026-01-01T00:00:00Z"}`)
	zeros := bytes.Repeat([]byte{' '}, 3<<20)
	tests := []struct {
		name   string
		data   []byte
		limits Limits
	}{
		{"not a zip", []byte("not a zip archive"), Limits{}},
		{"too many entries", makeZip(t, entry{Name: "TEST-1.json", Data: rec}, entry{Name: "TEST-2.json", Data: rec}), Limits{MaxEntries: 1}},
		{"entry too large", makeZip(t, entry{Name: "TEST-1.json", Data: rec}), Limits{MaxEntry: 10}},
		{"compression ratio", makeZip(t, entry{Name: "TEST-1.json", Data: zeros}), Limits{}},
		{"total size", makeZip(t, entry{Name: "TEST-1.json", Data: rec}, entry{Name: "TEST-2.json", Data: rec}), Limits{MaxTotal: int64(len(rec)) + 1}},
		{"directory", makeZip(t, entry{Name: "dir/", Data: nil}), Limits{}},
		{"traversal", makeZip(t, entry{Name: "../TEST-1.json", Data: rec}), Limits{}},
		{"nested path", makeZip(t, entry{Name: "a/TEST-1.json", Data: rec}), Limits{}},
		{"absolute path", makeZip(t, entry{Name: "/TEST-1.json", Data: rec}), Limits{}},
		{"not json", makeZip(t, entry{Name: "TEST-1.txt", Data: rec}), Limits{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := walkArchive(context.Background(), bytes.NewReader(tt.data), int64(len(tt.data)), tt.limits,
				func(string, []byte) error { return nil })
			if !errors.Is(err, ErrArchive) {
				t.Errorf("err = %v, want ErrArchive", err)
			}
		})
	}
}

// TestUnderstatedSize checks that an entry whose header understates its
// size is still cut off at the entry limit.
func TestUnderstatedSize(t *testing.T) {
	big := bytes.Repeat([]byte("a"), 4096)
	data := makeZip(t, entry{Name: "TEST-1.json", Data: big})
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	f := zr.File[0]
	f.UncompressedSize64 = 10
	if _, err := readEntry(f, 100); !errors.Is(err, ErrArchive) {
		t.Errorf("err = %v, want ErrArchive", err)
	}
}

func TestCancellation(t *testing.T) {
	srv := osvtest.NewBucket(t, map[string][]byte{"npm": recordsZip(t)})
	p := newTestProvider(t, srv.URL, nil)

	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	_, err := p.FetchArchive(ctx, ArchiveRequest{Ecosystem: "npm"}, func(*Normalized) error {
		n++
		cancel()
		return nil
	}, nil)
	if !errors.Is(err, context.Canceled) || n != 1 {
		t.Errorf("err = %v after %d records, want context.Canceled after 1", err, n)
	}

	// A server that never answers is abandoned when the context ends.
	hang := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(hang.Close)
	p = newTestProvider(t, hang.URL, nil)
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = p.FetchArchive(ctx, ArchiveRequest{Ecosystem: "npm"}, func(*Normalized) error { return nil }, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("cancellation took %v", d)
	}

	// Cancellation during the retry backoff.
	b2 := osvtest.NewBucket(t, map[string][]byte{"npm": recordsZip(t)})
	b2.Fail.Store(100)
	p = newTestProvider(t, b2.URL, func(o *Options) { o.Backoff = time.Hour })
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := p.FetchArchive(ctx, ArchiveRequest{Ecosystem: "npm"}, func(*Normalized) error { return nil }, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("backoff: err = %v", err)
	}
}

func TestURLPolicy(t *testing.T) {
	for _, u := range []string{"http://example.com/osv", "ftp://example.com", "file:///etc"} {
		if _, err := New(Options{BaseURL: u}); err == nil {
			t.Errorf("New accepted %s", u)
		}
	}
	for _, u := range []string{"https://example.com/osv", "http://127.0.0.1:1", "http://localhost:8080", "http://[::1]:1"} {
		if _, err := New(Options{BaseURL: u}); err != nil {
			t.Errorf("New(%s): %v", u, err)
		}
	}
	p, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := p.ArchiveURL("Red Hat"); got != DefaultBaseURL+"/Red%20Hat/all.zip" {
		t.Errorf("ArchiveURL = %s", got)
	}

	// Redirects to plain HTTP on a non-loopback host are refused.
	c := newHTTPClient()
	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}
	if err := c.CheckRedirect(req, nil); err == nil {
		t.Error("redirect to http://example.com allowed")
	}
	req.URL.Scheme = "https"
	if err := c.CheckRedirect(req, make([]*http.Request, inet.MaxRedirects)); err == nil {
		t.Error("redirect loop not stopped")
	}
	tr := c.Transport.(*http.Transport)
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.MinVersion < 0x0303 {
		t.Error("TLS verification weakened")
	}
	if c.Timeout == 0 || tr.ResponseHeaderTimeout == 0 || tr.TLSHandshakeTimeout == 0 {
		t.Error("client without timeouts")
	}
}

func TestVerifyGoogHash(t *testing.T) {
	data := []byte("payload")
	c := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	c.Write(data)
	if ok, err := verifyGoogHash(osvtest.GoogHash(data), map[string]hash.Hash{"crc32c": c}); !ok || err != nil {
		t.Errorf("valid hash: %v %v", ok, err)
	}
	if ok, err := verifyGoogHash(nil, map[string]hash.Hash{"crc32c": c}); ok || err != nil {
		t.Errorf("no header: %v %v", ok, err)
	}
	if _, err := verifyGoogHash([]string{"crc32c=!!!"}, map[string]hash.Hash{"crc32c": c}); err == nil {
		t.Error("malformed hash accepted")
	}
	if ok, err := verifyGoogHash([]string{"sha512=AAAA"}, map[string]hash.Hash{"crc32c": c}); ok || err != nil {
		t.Errorf("unknown algorithm: %v %v", ok, err)
	}
}

func TestValidEcosystemName(t *testing.T) {
	for _, ok := range []string{"Go", "crates.io", "Red Hat", "[EMPTY]", "Alpine:v3.20"} {
		if !ValidEcosystemName(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a\\b", "a\nb", strings.Repeat("x", 101)} {
		if ValidEcosystemName(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	p, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.FetchArchive(context.Background(), ArchiveRequest{Ecosystem: ".."}, func(*Normalized) error { return nil }, nil); err == nil {
		t.Error("FetchArchive accepted \"..\"")
	}
}
