// SPDX-License-Identifier: AGPL-3.0-or-later

package kev

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// feed is a local stand-in for the KEV feed.
type feed struct {
	srv          *httptest.Server
	mu           sync.Mutex
	body         []byte
	etag         string
	lastModified time.Time
	// fail makes that many requests answer with failStatus.
	fail       atomic.Int32
	failStatus int
	retryAfter string
	// short makes the server announce more bytes than it sends.
	short    atomic.Bool
	requests atomic.Int32
	lastReq  atomic.Pointer[http.Header]
}

func newFeed(t *testing.T, body []byte) *feed {
	t.Helper()
	f := &feed{body: body, etag: `"v1"`, lastModified: time.Date(2026, 12, 22, 17, 44, 22, 0, time.UTC), failStatus: http.StatusServiceUnavailable}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *feed) set(body []byte, etag string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.body, f.etag = body, etag
}

func (f *feed) setFailure(status int, retryAfter string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failStatus, f.retryAfter = status, retryAfter
}

func (f *feed) serve(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	h := r.Header.Clone()
	f.lastReq.Store(&h)
	if f.fail.Load() > 0 {
		f.fail.Add(-1)
		f.mu.Lock()
		status, ra := f.failStatus, f.retryAfter
		f.mu.Unlock()
		if ra != "" {
			w.Header().Set("Retry-After", ra)
		}
		w.WriteHeader(status)
		return
	}
	f.mu.Lock()
	body, etag, lm := f.body, f.etag, f.lastModified
	f.mu.Unlock()
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", lm.Format(http.TimeFormat))
	if inm := r.Header.Get("If-None-Match"); inm != "" && inm == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	n := len(body)
	if f.short.Load() {
		n += 10
	}
	w.Header().Set("Content-Length", strconv.Itoa(n))
	_, _ = w.Write(body)
}

func newProvider(t *testing.T, url string, mod func(*Options)) *Provider {
	t.Helper()
	opts := Options{
		URL:       url,
		UserAgent: "antguard/test",
		Backoff:   time.Millisecond,
		Now:       func() time.Time { return time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC) },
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

func TestFetch(t *testing.T) {
	f := newFeed(t, readFixture(t))
	p := newProvider(t, f.srv.URL+"/kev.json", nil)
	if p.Name() != SourceName || p.URL() != f.srv.URL+"/kev.json" {
		t.Errorf("name %q, url %q", p.Name(), p.URL())
	}
	res, err := p.Fetch(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	if res.NotModified || res.Catalog == nil || len(res.Catalog.Entries) != 5 || res.ETag != `"v1"` ||
		!res.LastModified.Equal(f.lastModified) || res.Bytes != int64(len(f.body)) ||
		!res.FetchedAt.Equal(time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC)) {
		t.Errorf("result = %+v", res)
	}
	h := *f.lastReq.Load()
	if h.Get("User-Agent") != "antguard/test" || h.Get("If-None-Match") != "" || h.Get("If-Modified-Since") != "" || h.Get("Cookie") != "" {
		t.Errorf("request headers = %v", h)
	}

	// Conditional request: unchanged.
	res, err = p.Fetch(context.Background(), Request{ETag: `"v1"`, LastModified: f.lastModified})
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotModified || res.Catalog != nil || res.ETag != `"v1"` || res.Bytes != 0 {
		t.Errorf("not modified result = %+v", res)
	}
	h = *f.lastReq.Load()
	if h.Get("If-None-Match") != `"v1"` || h.Get("If-Modified-Since") != "Tue, 22 Dec 2026 17:44:22 GMT" {
		t.Errorf("conditional headers = %v", h)
	}

	// Changed: the new catalog is returned with the new validator.
	f.set(readFixture(t), `"v2"`)
	res, err = p.Fetch(context.Background(), Request{ETag: `"v1"`})
	if err != nil || res.NotModified || res.ETag != `"v2"` || res.Catalog == nil {
		t.Errorf("changed: %+v, %v", res, err)
	}
}

func TestFetchUnconditional304(t *testing.T) {
	// A 304 to a request without validators is not a valid answer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	t.Cleanup(srv.Close)
	_, err := newProvider(t, srv.URL, nil).Fetch(context.Background(), Request{})
	if !errors.Is(err, ErrNetwork) || !strings.Contains(err.Error(), "HTTP 304") {
		t.Errorf("err = %v", err)
	}
}

func TestFetchRetries(t *testing.T) {
	f := newFeed(t, readFixture(t))
	f.fail.Store(2)
	p := newProvider(t, f.srv.URL, nil)
	res, err := p.Fetch(context.Background(), Request{})
	if err != nil || res.Catalog == nil {
		t.Fatalf("after two failures: %v", err)
	}
	if n := f.requests.Load(); n != 3 {
		t.Errorf("requests = %d, want 3", n)
	}

	// Every attempt fails: 1 + 3 retries, then ErrNetwork.
	f.requests.Store(0)
	f.fail.Store(100)
	_, err = p.Fetch(context.Background(), Request{})
	if !errors.Is(err, ErrNetwork) || !strings.Contains(err.Error(), "HTTP 503") {
		t.Errorf("err = %v", err)
	}
	if n := f.requests.Load(); n != 4 {
		t.Errorf("requests = %d, want 4", n)
	}

	// 429 with Retry-After is retried; retries can be disabled.
	f.fail.Store(1)
	f.setFailure(http.StatusTooManyRequests, "0")
	if _, err := p.Fetch(context.Background(), Request{}); err != nil {
		t.Errorf("429 then OK: %v", err)
	}
	f.fail.Store(1)
	noRetry := newProvider(t, f.srv.URL, func(o *Options) { o.Retries = -1 })
	if _, err := noRetry.Fetch(context.Background(), Request{}); !errors.Is(err, ErrNetwork) {
		t.Errorf("without retries: %v", err)
	}

	// Client errors are not retried.
	f.requests.Store(0)
	f.fail.Store(1)
	f.setFailure(http.StatusNotFound, "")
	if _, err := p.Fetch(context.Background(), Request{}); !errors.Is(err, ErrNetwork) || f.requests.Load() != 1 {
		t.Errorf("404: %v after %d requests", err, f.requests.Load())
	}
}

func TestFetchTruncatedBody(t *testing.T) {
	f := newFeed(t, readFixture(t))
	f.short.Store(true)
	_, err := newProvider(t, f.srv.URL, nil).Fetch(context.Background(), Request{})
	if !errors.Is(err, ErrNetwork) {
		t.Errorf("err = %v", err)
	}
	if n := f.requests.Load(); n != 4 {
		t.Errorf("requests = %d, want 4 (truncation is retried)", n)
	}
}

func TestFetchSizeLimit(t *testing.T) {
	body := readFixture(t)
	f := newFeed(t, body)
	limit := func(n int64) func(*Options) { return func(o *Options) { o.MaxSize = n } }
	_, err := newProvider(t, f.srv.URL, limit(int64(len(body)-1))).Fetch(context.Background(), Request{})
	if !errors.Is(err, ErrCatalog) || !strings.Contains(err.Error(), "limit") {
		t.Errorf("Content-Length over the limit: %v", err)
	}
	if n := f.requests.Load(); n != 1 {
		t.Errorf("requests = %d, want 1 (not retried)", n)
	}
	if _, err := newProvider(t, f.srv.URL, limit(int64(len(body)))).Fetch(context.Background(), Request{}); err != nil {
		t.Errorf("at the limit: %v", err)
	}

	// Without Content-Length (chunked), the limit applies while reading.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fl := w.(http.Flusher)
		for range 4 {
			_, _ = w.Write(body[:len(body)/2])
			fl.Flush()
		}
	}))
	t.Cleanup(srv.Close)
	_, err = newProvider(t, srv.URL, limit(int64(len(body)))).Fetch(context.Background(), Request{})
	if !errors.Is(err, ErrCatalog) || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("chunked over the limit: %v", err)
	}
}

func TestFetchInvalidCatalog(t *testing.T) {
	for name, body := range map[string]string{
		"html":           "<html>maintenance</html>",
		"empty":          "",
		"count mismatch": syntheticCatalog("3", syntheticEntry(1, "Known")),
		"bad ransomware": syntheticCatalog("1", syntheticEntry(1, "Yes")),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFeed(t, []byte(body))
			_, err := newProvider(t, f.srv.URL, nil).Fetch(context.Background(), Request{})
			if !errors.Is(err, ErrCatalog) {
				t.Errorf("err = %v", err)
			}
			if n := f.requests.Load(); n != 1 {
				t.Errorf("requests = %d: invalid content must not be retried", n)
			}
		})
	}
}

func TestFetchCancel(t *testing.T) {
	f := newFeed(t, readFixture(t))
	f.fail.Store(100)
	ctx, cancel := context.WithCancel(context.Background())
	p := newProvider(t, f.srv.URL, func(o *Options) { o.Backoff = time.Hour })
	go func() {
		for f.requests.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	if _, err := p.Fetch(ctx, Request{}); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

func TestURLPolicy(t *testing.T) {
	for _, u := range []string{"http://www.cisa.gov/kev.json", "ftp://example.invalid/x", "file:///etc/passwd", "https://", "::"} {
		if _, err := New(Options{URL: u}); err == nil {
			t.Errorf("New(%q) accepted", u)
		}
	}
	for _, u := range []string{DefaultURL, "", "http://127.0.0.1:1/x", "http://localhost/x", "http://[::1]/x"} {
		if _, err := New(Options{URL: u}); err != nil {
			t.Errorf("New(%q): %v", u, err)
		}
	}

	// Redirects are followed only to HTTPS (or loopback) URLs.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/kev.json", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	_, err := newProvider(t, srv.URL, func(o *Options) { o.Retries = -1 }).Fetch(context.Background(), Request{})
	if err == nil || !strings.Contains(err.Error(), "must be fetched over HTTPS") {
		t.Errorf("redirect to plain HTTP: %v", err)
	}

	c := newHTTPClient()
	tr := c.Transport.(*http.Transport)
	if tr.TLSClientConfig.MinVersion < 0x0303 || tr.TLSClientConfig.InsecureSkipVerify || !tr.DisableCompression || c.Timeout == 0 {
		t.Errorf("client settings: %+v", tr.TLSClientConfig)
	}
}

func TestRetryAfter(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 0, "x": 0, "-1": 0, "2": 2 * time.Second, "3600": maxRetryAfter} {
		if got := retryAfter(in); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}
