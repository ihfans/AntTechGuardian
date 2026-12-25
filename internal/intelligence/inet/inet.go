// SPDX-License-Identifier: AGPL-3.0-or-later

// Package inet is the HTTP client shared by intelligence providers that
// stream their data. It enforces the network rules of antguard once: TLS
// verification with a minimum of TLS 1.2, HTTPS-only URLs and redirects
// (plain HTTP only for loopback hosts, for tests and local mirrors),
// bounded waits, no transparent decompression (so size limits apply to the
// bytes on the wire), and retries with exponential backoff for failures
// that are worth retrying.
//
// [Client.Open] retries only the start of a response: once a 200 response
// is handed to the caller, reading the body is the caller's job, including
// resuming after a truncated stream. [Client.Do] is for documents that are
// read as a whole: request and body share one set of attempts.
package inet

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ErrNetwork means a request failed after all retries, or was refused by
// the server with a status that is not worth retrying.
var ErrNetwork = errors.New("request failed")

// StatusError is an unexpected HTTP status.
type StatusError struct {
	URL    string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: HTTP %d %s", e.URL, e.Status, http.StatusText(e.Status))
}

const (
	// MaxRedirects is how many redirects one request may follow.
	MaxRedirects  = 5
	maxRetryAfter = time.Minute
	// DefaultHeaderTimeout is how long the server may take to start
	// answering.
	DefaultHeaderTimeout = time.Minute
)

// Options configure a [Client].
type Options struct {
	// UserAgent is sent with every request; empty means "antguard".
	UserAgent string
	// HTTP is the HTTP client; nil means one built by [NewHTTPClient].
	HTTP *http.Client
	// Retries is the number of retries after a failed attempt; zero means
	// 3, a negative value disables retries.
	Retries int
	// Backoff is the delay before the first retry, doubled for every
	// further retry; zero means one second.
	Backoff time.Duration
	// Logger receives diagnostics; nil discards them.
	Logger *slog.Logger
}

// Client performs requests under the shared network rules.
type Client struct {
	http *http.Client
	opts Options
}

// New returns a client.
func New(opts Options) *Client {
	if opts.UserAgent == "" {
		opts.UserAgent = "antguard"
	}
	switch {
	case opts.Retries == 0:
		opts.Retries = 3
	case opts.Retries < 0:
		opts.Retries = 0
	}
	if opts.Backoff <= 0 {
		opts.Backoff = time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	h := opts.HTTP
	if h == nil {
		h = NewHTTPClient()
	}
	return &Client{http: h, opts: opts}
}

// NewHTTPClient returns an HTTP client with TLS verification, a minimum of
// TLS 1.2, bounded handshake and header waits, no overall timeout (bodies
// are streamed under the caller's context) and HTTPS-only redirects. It
// honours the standard proxy environment variables.
func NewHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.TLSHandshakeTimeout = 15 * time.Second
	tr.ResponseHeaderTimeout = DefaultHeaderTimeout
	tr.MaxResponseHeaderBytes = 1 << 20
	tr.DisableCompression = true
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= MaxRedirects {
				return fmt.Errorf("stopped after %d redirects", MaxRedirects)
			}
			return CheckURL(req.URL)
		},
	}
}

// NewSameHostClient is [NewHTTPClient] limited to redirects that stay on the
// host that was asked, for sources that need no other host.
func NewSameHostClient() *http.Client {
	c := NewHTTPClient()
	check := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("refusing the redirect from %s to %s", via[0].URL.Host, req.URL.Host)
		}
		return check(req, via)
	}
	return c
}

// CheckURL accepts HTTPS URLs, and plain HTTP only for loopback hosts.
func CheckURL(u *url.URL) error {
	switch u.Scheme {
	case "https":
		if u.Host != "" {
			return nil
		}
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("refusing %q: data must be fetched over HTTPS", u.Redacted())
}

// Request describes one request.
type Request struct {
	// Method is the HTTP method; empty means GET.
	Method string
	URL    string
	// Header is added to the request.
	Header http.Header
	// Body is the request body, if any.
	Body []byte
	// Partial is set for range requests: the answer must then be 206
	// Partial Content, and a full 200 response is refused.
	Partial bool
	// Conditional hands a 304 Not Modified answer to the caller too. It
	// has an effect only when Header carries If-None-Match or
	// If-Modified-Since: a 304 to any other request stays an error, so
	// that it never stands in for missing data.
	Conditional bool
}

// accepts reports whether status is an answer the caller asked for.
func (r *Request) accepts(status int) bool {
	switch {
	case r.Partial:
		return status == http.StatusPartialContent
	case status == http.StatusNotModified:
		return r.Conditional && (r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "")
	}
	return status == http.StatusOK
}

type transientError struct{ err error }

func (e *transientError) Error() string { return e.err.Error() }
func (e *transientError) Unwrap() error { return e.err }

// Transient marks err as worth retrying by [Client.Retry], for example a
// response body that ended early.
func Transient(err error) error { return &transientError{err} }

// Retry runs fn until it succeeds, fails with an error that is not
// [Transient], or the retries are used up (then the error wraps
// [ErrNetwork]). Delays grow exponentially from the configured backoff.
func (c *Client) Retry(ctx context.Context, what string, fn func() error) error {
	_, err := retryLoop(c, ctx, what, func() (struct{}, time.Duration, error) { return struct{}{}, 0, fn() })
	return err
}

func retryLoop[T any](c *Client, ctx context.Context, what string, fn func() (T, time.Duration, error)) (T, error) {
	var zero T
	var lastErr error
	delay := c.opts.Backoff
	for attempt := 0; attempt <= c.opts.Retries; attempt++ {
		if attempt > 0 {
			c.opts.Logger.Info("retrying request", "request", what, "attempt", attempt+1, "delay", delay, "error", lastErr)
			if err := sleep(ctx, delay); err != nil {
				return zero, err
			}
			delay *= 2
		}
		v, wait, err := fn()
		if err == nil {
			return v, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return zero, ctxErr
		}
		var te *transientError
		if !errors.As(err, &te) {
			return zero, err
		}
		lastErr = te.err
		delay = max(delay, wait)
	}
	return zero, fmt.Errorf("%w: %w", ErrNetwork, lastErr)
}

// Open sends the request and returns the response once the server answers
// 200 (206 for a [Request.Partial] request, also 304 for a
// [Request.Conditional] one). Network errors and the statuses 408, 429 and
// 5xx are retried with backoff (honouring Retry-After); any other status fails at once. The
// caller must close the body. The returned error wraps [ErrNetwork] unless
// the context ended or the URL was refused.
func (c *Client) Open(ctx context.Context, r Request) (*http.Response, error) {
	u, err := parseURL(r.URL)
	if err != nil {
		return nil, err
	}
	return retryLoop(c, ctx, u.Redacted(), func() (*http.Response, time.Duration, error) {
		return c.attempt(ctx, r, u)
	})
}

// Do sends the request like [Client.Open] and passes the response to
// handle, which reads the body. An error of handle that is marked
// [Transient] repeats the request within the same number of attempts, so
// handle may run more than once; any other error is returned as it is. Do
// closes the body.
func (c *Client) Do(ctx context.Context, r Request, handle func(*http.Response) error) error {
	u, err := parseURL(r.URL)
	if err != nil {
		return err
	}
	_, err = retryLoop(c, ctx, u.Redacted(), func() (struct{}, time.Duration, error) {
		resp, wait, err := c.attempt(ctx, r, u)
		if err != nil {
			return struct{}{}, wait, err
		}
		defer discard(resp)
		return struct{}{}, 0, handle(resp)
	})
	return err
}

func parseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url: %w", err)
	}
	return u, CheckURL(u)
}

// discard closes the body after reading a small rest of it, so that the
// connection can be used again.
func discard(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}

func (c *Client) attempt(ctx context.Context, r Request, u *url.URL) (*http.Response, time.Duration, error) {
	method := r.Method
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader = http.NoBody
	if r.Body != nil {
		body = bytes.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, 0, err
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("User-Agent", c.opts.UserAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, &transientError{err}
	}
	if r.accepts(resp.StatusCode) {
		return resp, 0, nil
	}
	wait := retryAfter(resp.Header.Get("Retry-After"))
	discard(resp)
	se := &StatusError{URL: u.Redacted(), Status: resp.StatusCode}
	switch {
	case resp.StatusCode == http.StatusRequestTimeout, resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode >= 500:
		return nil, wait, &transientError{se}
	default:
		return nil, 0, fmt.Errorf("%w: %w", ErrNetwork, se)
	}
}

// retryAfter parses a Retry-After header in seconds, capped.
func retryAfter(v string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 {
		return 0
	}
	return min(time.Duration(secs)*time.Second, maxRetryAfter)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
