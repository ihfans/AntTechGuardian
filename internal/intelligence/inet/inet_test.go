// SPDX-License-Identifier: AGPL-3.0-or-later

package inet

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// openErr opens u and returns only the error, closing any body.
func openErr(ctx context.Context, c *Client, u string) error {
	resp, err := c.Open(ctx, Request{URL: u})
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestOpenRetriesTransientStatuses(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("User-Agent") != "antguard/test" {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		if calls < 3 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	c := New(Options{UserAgent: "antguard/test", Backoff: time.Millisecond})
	resp, err := c.Open(context.Background(), Request{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if calls != 3 {
		t.Errorf("calls = %d, want 3", calls)
	}
}

func TestOpenFailsFastOnClientErrors(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.NotFound(w, r)
	}))
	defer srv.Close()
	c := New(Options{Backoff: time.Millisecond})
	err := openErr(context.Background(), c, srv.URL)
	var se *StatusError
	if !errors.Is(err, ErrNetwork) || !errors.As(err, &se) || se.Status != http.StatusNotFound {
		t.Fatalf("err = %v", err)
	}
	if calls != 1 {
		t.Errorf("calls = %d, want 1", calls)
	}
}

func TestOpenGivesUp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()
	c := New(Options{Backoff: time.Millisecond, Retries: 1})
	if err := openErr(context.Background(), c, srv.URL); !errors.Is(err, ErrNetwork) {
		t.Fatalf("err = %v, want ErrNetwork", err)
	}
	c = New(Options{Retries: -1})
	if c.opts.Retries != 0 {
		t.Errorf("negative retries = %d, want 0", c.opts.Retries)
	}
}

func TestOpenHonoursContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := New(Options{Backoff: time.Hour})
	if err := openErr(ctx, c, srv.URL); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestRetryTransient(t *testing.T) {
	c := New(Options{Backoff: time.Millisecond, Retries: 2})
	n := 0
	err := c.Retry(context.Background(), "test", func() error {
		n++
		if n < 3 {
			return Transient(io.ErrUnexpectedEOF)
		}
		return nil
	})
	if err != nil || n != 3 {
		t.Fatalf("err = %v, n = %d", err, n)
	}
	n = 0
	permanent := errors.New("bad data")
	if err := c.Retry(context.Background(), "test", func() error { n++; return permanent }); !errors.Is(err, permanent) || n != 1 {
		t.Fatalf("permanent: err = %v, n = %d", err, n)
	}
	if err := c.Retry(context.Background(), "test", func() error { return Transient(io.ErrUnexpectedEOF) }); !errors.Is(err, ErrNetwork) {
		t.Fatalf("exhausted: err = %v, want ErrNetwork", err)
	}
}

func TestCheckURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://index.golang.org": true,
		"http://127.0.0.1:8080":    true,
		"http://[::1]:8080":        true,
		"http://localhost/x":       true,
		"http://example.com":       false,
		"ftp://example.com":        false,
		"https://":                 false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := CheckURL(u) == nil; got != ok {
			t.Errorf("CheckURL(%s) ok = %v, want %v", raw, got, ok)
		}
	}
	if err := openErr(context.Background(), New(Options{}), "http://example.com"); err == nil {
		t.Error("Open accepted plain HTTP to a remote host")
	}
}

func TestRedirectToHTTPRefused(t *testing.T) {
	c := NewHTTPClient()
	via := []*http.Request{{}}
	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com"}}
	if err := c.CheckRedirect(req, via); err == nil {
		t.Error("redirect to plain HTTP accepted")
	}
	if err := c.CheckRedirect(&http.Request{URL: &url.URL{Scheme: "https", Host: "example.com"}}, make([]*http.Request, MaxRedirects)); err == nil {
		t.Error("too many redirects accepted")
	}
}

func TestOpenPartial(t *testing.T) {
	status := http.StatusPartialContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=0-1" {
			t.Errorf("Range = %q", r.Header.Get("Range"))
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	c := New(Options{Backoff: time.Millisecond})
	req := Request{URL: srv.URL, Header: http.Header{"Range": {"bytes=0-1"}}, Partial: true}
	resp, err := c.Open(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	// A server that ignores the range would send everything.
	status = http.StatusOK
	if resp, err := c.Open(context.Background(), req); !errors.Is(err, ErrNetwork) {
		if err == nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("full response to a range request: err = %v", err)
	}
}

// Request and body share one set of attempts, and only errors marked
// transient repeat the request.
func TestDo(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	c := New(Options{Backoff: time.Millisecond, Retries: 2})
	req := Request{URL: srv.URL}
	handled := 0
	if err := c.Do(context.Background(), req, func(resp *http.Response) error {
		handled++
		if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "ok" {
			t.Errorf("body = %q, %v", b, err)
		}
		if handled == 1 {
			return Transient(io.ErrUnexpectedEOF)
		}
		return nil
	}); err != nil || calls != 3 || handled != 2 {
		t.Fatalf("err = %v, calls = %d, handled = %d", err, calls, handled)
	}

	calls = 0
	err := c.Do(context.Background(), req, func(*http.Response) error { return Transient(io.ErrUnexpectedEOF) })
	if !errors.Is(err, ErrNetwork) || !errors.Is(err, io.ErrUnexpectedEOF) || calls != 3 {
		t.Fatalf("exhausted: err = %v after %d requests, want 3", err, calls)
	}

	calls = 1
	bad := errors.New("bad data")
	err = c.Do(context.Background(), req, func(*http.Response) error { return bad })
	if !errors.Is(err, bad) || errors.Is(err, ErrNetwork) || calls != 2 {
		t.Fatalf("permanent: err = %v, calls = %d", err, calls)
	}

	if err := c.Do(context.Background(), Request{URL: "http://example.com"}, nil); err == nil || errors.Is(err, ErrNetwork) {
		t.Errorf("plain HTTP to a remote host: %v", err)
	}
}

func TestConditional(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
	defer srv.Close()
	c := New(Options{Retries: -1})
	etag := http.Header{"If-None-Match": {`"v1"`}}
	since := http.Header{"If-Modified-Since": {"Tue, 22 Dec 2026 17:44:22 GMT"}}
	for name, tc := range map[string]struct {
		req Request
		ok  bool
	}{
		"etag":          {Request{Header: etag, Conditional: true}, true},
		"last modified": {Request{Header: since, Conditional: true}, true},
		"no validator":  {Request{Conditional: true}, false},
		"empty etag":    {Request{Header: http.Header{"If-None-Match": {""}}, Conditional: true}, false},
		"not asked for": {Request{Header: etag}, false},
		"partial":       {Request{Header: etag, Conditional: true, Partial: true}, false},
	} {
		tc.req.URL = srv.URL
		status := 0
		err := c.Do(context.Background(), tc.req, func(resp *http.Response) error { status = resp.StatusCode; return nil })
		var se *StatusError
		if tc.ok && (err != nil || status != http.StatusNotModified) {
			t.Errorf("%s: status %d, err %v", name, status, err)
		}
		if !tc.ok && (status != 0 || !errors.As(err, &se) || se.Status != http.StatusNotModified) {
			t.Errorf("%s: status %d, err %v, want HTTP 304 as an error", name, status, err)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"": 0, "x": 0, "-1": 0, "2": 2 * time.Second, "3600": maxRetryAfter, "99999": maxRetryAfter,
	} {
		if got := retryAfter(in); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestHTTPClientSettings(t *testing.T) {
	tr := NewHTTPClient().Transport.(*http.Transport)
	if tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Error("TLS verification weakened")
	}
	if tr.ResponseHeaderTimeout == 0 || tr.TLSHandshakeTimeout == 0 || !tr.DisableCompression || tr.MaxResponseHeaderBytes == 0 {
		t.Error("client without bounds")
	}
}
