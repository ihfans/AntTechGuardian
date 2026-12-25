// SPDX-License-Identifier: AGPL-3.0-or-later

// Package osvtest provides a local stand-in for the OSV export bucket and
// helpers to build export archives, for tests only. All records it
// produces are synthetic.
package osvtest

import (
	"archive/zip"
	"bytes"
	"crypto/md5" // #nosec G501 -- mirrors the checksum the storage service publishes
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Entry is one file of an export archive.
type Entry struct {
	Name string
	Data []byte
}

// Zip builds a zip archive from entries.
func Zip(t testing.TB, entries ...Entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.Data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Record returns a minimal synthetic OSV record for one package.
func Record(id, ecosystem, pkg, modified string) Entry {
	return Entry{
		Name: id + ".json",
		Data: fmt.Appendf(nil, `{"id":%q,"modified":%q,"summary":"Synthetic test record","affected":[`+
			`{"package":{"ecosystem":%q,"name":%q},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]}`,
			id, modified, ecosystem, pkg),
	}
}

// GoogHash returns x-goog-hash values (crc32c and md5) for data.
func GoogHash(data []byte) []string {
	c := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	c.Write(data)
	m := md5.Sum(data) // #nosec G401 -- see the import comment
	return []string{
		"crc32c=" + base64.StdEncoding.EncodeToString(c.Sum(nil)),
		"md5=" + base64.StdEncoding.EncodeToString(m[:]),
	}
}

// Bucket serves ecosystems.txt and <ECOSYSTEM>/all.zip like the OSV export
// bucket, with ETags, Last-Modified and x-goog-hash checksums.
type Bucket struct {
	// URL is the base URL of the server.
	URL string
	// Fail, when positive, makes that many requests answer with
	// FailStatus (default 503).
	Fail       atomic.Int32
	FailStatus int
	// BadHash makes the server send wrong checksums.
	BadHash atomic.Bool
	// TruncateList, when positive, makes that many ecosystems.txt answers
	// end after half of the list.
	TruncateList atomic.Int32
	// ListRequests counts ecosystems.txt requests.
	ListRequests atomic.Int32
	// Requests counts archive requests (304 answers included).
	Requests atomic.Int32
	// BadRequests counts requests that carried unexpected data (a query,
	// cookies, credentials or a method other than GET).
	BadRequests atomic.Int32

	// ExtraEcosystems are appended to ecosystems.txt without archives,
	// for example to test that unsafe names are ignored.
	ExtraEcosystems []string

	mu        sync.Mutex
	archives  map[string][]byte
	userAgent string
}

// NewBucket starts a server for the given archives, keyed by ecosystem.
func NewBucket(t testing.TB, archives map[string][]byte) *Bucket {
	t.Helper()
	b := &Bucket{archives: archives, FailStatus: http.StatusServiceUnavailable}
	srv := httptest.NewServer(b)
	t.Cleanup(srv.Close)
	b.URL = srv.URL
	return b
}

// SetArchive replaces the archive of one ecosystem.
func (b *Bucket) SetArchive(eco string, data []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.archives[eco] = data
}

// UserAgent returns the User-Agent of the last request.
func (b *Bucket) UserAgent() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.userAgent
}

func (b *Bucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
		b.BadRequests.Add(1)
		http.Error(w, "unexpected request", http.StatusBadRequest)
		return
	}
	b.mu.Lock()
	b.userAgent = r.Header.Get("User-Agent")
	names := make([]string, 0, len(b.archives))
	for k := range b.archives {
		names = append(names, k)
	}
	eco, isArchive := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/all.zip")
	data, found := b.archives[eco]
	b.mu.Unlock()

	if b.Fail.Load() > 0 {
		b.Fail.Add(-1)
		w.WriteHeader(b.FailStatus)
		return
	}
	if r.URL.Path == "/ecosystems.txt" {
		b.ListRequests.Add(1)
		slices.Sort(names)
		list := strings.Join(append(names, b.ExtraEcosystems...), "\n") + "\n"
		w.Header().Set("Content-Length", strconv.Itoa(len(list)))
		if b.TruncateList.Load() > 0 {
			b.TruncateList.Add(-1)
			list = list[:len(list)/2]
		}
		_, _ = io.WriteString(w, list)
		return
	}
	if !isArchive || !found {
		http.NotFound(w, r)
		return
	}
	b.Requests.Add(1)
	etag := fmt.Sprintf(`"%x"`, md5.Sum(data)) // #nosec G401 -- test ETag
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", "Tue, 22 Dec 2026 16:18:45 GMT")
	hashes := GoogHash(data)
	if b.BadHash.Load() {
		hashes = GoogHash(append([]byte("x"), data...))
	}
	for _, h := range hashes {
		w.Header().Add("X-Goog-Hash", h)
	}
	w.Header().Set("Content-Type", "application/zip")
	_, _ = w.Write(data)
}
