// SPDX-License-Identifier: AGPL-3.0-or-later

// Package kevtest provides a local stand-in for the CISA KEV feed and
// builders for synthetic catalogs, for tests only. Synthetic entries use
// the identifiers CVE-0000-NNNN, which match the schema pattern but can
// never be assigned.
package kevtest

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Entry returns a synthetic catalog entry for CVE-0000-<n> with the given
// knownRansomwareCampaignUse value.
func Entry(n int, ransomware string) string {
	return fmt.Sprintf(`{"cveID":"CVE-0000-%04d","vendorProject":"Example","product":"Example Product",`+
		`"vulnerabilityName":"Synthetic test entry","dateAdded":"2026-01-02","shortDescription":"Synthetic.",`+
		`"requiredAction":"None, test data.","dueDate":"2026-01-23","knownRansomwareCampaignUse":%q,`+
		`"notes":"","cwes":["CWE-20"]}`, n, ransomware)
}

// Catalog returns a catalog document with the given entries and a count
// that matches them. released is the dateReleased value.
func Catalog(released string, entries ...string) []byte {
	return CatalogCount(released, strconv.Itoa(len(entries)), entries...)
}

// CatalogCount is [Catalog] with an explicit count value.
func CatalogCount(released, count string, entries ...string) []byte {
	return []byte(`{"title":"Synthetic catalog","catalogVersion":"` + released[:10] + `","dateReleased":"` + released + `",` +
		`"count":` + count + `,"vulnerabilities":[` + strings.Join(entries, ",") + `]}`)
}

// Feed serves a catalog document like the CISA feed, with an ETag and
// Last-Modified, and answers matching conditional requests with 304.
type Feed struct {
	// URL is the feed URL.
	URL string
	// Fail, when positive, makes that many requests answer with HTTP 503.
	Fail atomic.Int32
	// Requests counts all requests.
	Requests atomic.Int32

	srv  *httptest.Server
	mu   sync.Mutex
	body []byte
	etag string
	ua   string
	inm  string
}

// NewFeed starts a feed serving body; it stops when the test ends.
func NewFeed(t testing.TB, body []byte) *Feed {
	t.Helper()
	f := &Feed{body: body, etag: `"1"`}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	f.URL = f.srv.URL + "/feeds/known_exploited_vulnerabilities.json"
	return f
}

// Set replaces the served document and changes the ETag.
func (f *Feed) Set(body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.body = body
	n, _ := strconv.Atoi(strings.Trim(f.etag, `"`))
	f.etag = strconv.Quote(strconv.Itoa(n + 1))
}

// UserAgent returns the User-Agent of the last request.
func (f *Feed) UserAgent() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ua
}

// IfNoneMatch returns the If-None-Match header of the last request.
func (f *Feed) IfNoneMatch() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inm
}

var lastModified = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func (f *Feed) serve(w http.ResponseWriter, r *http.Request) {
	f.Requests.Add(1)
	f.mu.Lock()
	f.ua, f.inm = r.UserAgent(), r.Header.Get("If-None-Match")
	body, etag := f.body, f.etag
	f.mu.Unlock()
	if f.Fail.Load() > 0 {
		f.Fail.Add(-1)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", lastModified.Format(http.TimeFormat))
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}
