// SPDX-License-Identifier: AGPL-3.0-or-later

package kev

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// StatusError is an unexpected HTTP status.
type StatusError struct {
	URL    string
	Status int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("GET %s: HTTP %d %s", e.URL, e.Status, http.StatusText(e.Status))
}

const (
	maxRedirects   = 5
	maxRetryAfter  = time.Minute
	requestTimeout = 5 * time.Minute
)

// newHTTPClient returns a client with TLS verification (the default), a
// minimum of TLS 1.2, bounded handshake and header waits, an overall limit
// for one request and HTTPS-only redirects.
func newHTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.TLSHandshakeTimeout = 15 * time.Second
	tr.ResponseHeaderTimeout = time.Minute
	tr.MaxResponseHeaderBytes = 1 << 20
	// The size limit applies to the bytes on the wire and to the decoded
	// document alike; transparent decompression would hide the former.
	tr.DisableCompression = true
	return &http.Client{
		Transport: tr,
		Timeout:   requestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("stopped after %d redirects", maxRedirects)
			}
			return checkURL(req.URL)
		},
	}
}

// checkURL accepts HTTPS URLs, and plain HTTP only for loopback hosts.
func checkURL(u *url.URL) error {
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
	return fmt.Errorf("refusing %q: the KEV catalog must be fetched over HTTPS", u.Redacted())
}

// transientError marks a failure worth retrying.
type transientError struct{ err error }

func (e *transientError) Error() string { return e.err.Error() }
func (e *transientError) Unwrap() error { return e.err }

// response summarizes a completed request.
type response struct {
	NotModified  bool
	ETag         string
	LastModified time.Time
	Body         []byte
}

// validators are the cache validators of a previous download.
type validators struct {
	ETag         string
	LastModified time.Time
}

func (v validators) conditional() bool { return v.ETag != "" || !v.LastModified.IsZero() }

// get performs a GET with retries and exponential backoff. Network errors,
// truncated bodies and HTTP 408, 429 and 5xx are retried.
func (p *Provider) get(ctx context.Context, u string, prev validators) (response, error) {
	var lastErr error
	delay := p.opts.Backoff
	for attempt := 0; attempt <= p.opts.Retries; attempt++ {
		if attempt > 0 {
			p.opts.Logger.Info("retrying KEV request", "url", u, "attempt", attempt+1, "delay", delay, "error", lastErr)
			if err := sleep(ctx, delay); err != nil {
				return response{}, err
			}
			delay *= 2
		}
		res, wait, err := p.attempt(ctx, u, prev)
		if err == nil {
			return res, nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return response{}, ctxErr
		}
		var te *transientError
		if !errors.As(err, &te) {
			return response{}, err
		}
		lastErr = te.err
		if wait > delay {
			delay = wait
		}
	}
	return response{}, fmt.Errorf("%w: %w", ErrNetwork, lastErr)
}

func (p *Provider) attempt(ctx context.Context, u string, prev validators) (response, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return response{}, 0, err
	}
	req.Header.Set("User-Agent", p.opts.UserAgent)
	req.Header.Set("Accept", "application/json")
	if prev.ETag != "" {
		req.Header.Set("If-None-Match", prev.ETag)
	}
	if !prev.LastModified.IsZero() {
		req.Header.Set("If-Modified-Since", prev.LastModified.UTC().Format(http.TimeFormat))
	}
	resp, err := p.opts.Client.Do(req)
	if err != nil {
		return response{}, 0, &transientError{err}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}()
	res := response{ETag: resp.Header.Get("ETag")}
	if lm, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
		res.LastModified = lm.UTC()
	}
	switch {
	case resp.StatusCode == http.StatusNotModified && prev.conditional():
		res.NotModified = true
		return res, 0, nil
	case resp.StatusCode == http.StatusOK:
		body, err := p.readBody(resp)
		if err != nil {
			return response{}, 0, err
		}
		res.Body = body
		return res, 0, nil
	case resp.StatusCode == http.StatusRequestTimeout, resp.StatusCode == http.StatusTooManyRequests,
		resp.StatusCode >= 500:
		return response{}, retryAfter(resp.Header.Get("Retry-After")), &transientError{&StatusError{URL: u, Status: resp.StatusCode}}
	default:
		return response{}, 0, fmt.Errorf("%w: %w", ErrNetwork, &StatusError{URL: u, Status: resp.StatusCode})
	}
}

// readBody reads the catalog under the size limit. A body shorter than
// its Content-Length is retried; a body over the limit is an error.
func (p *Provider) readBody(resp *http.Response) ([]byte, error) {
	maxSize := p.opts.MaxSize
	if resp.ContentLength > maxSize {
		return nil, fmt.Errorf("%w: catalog is %d bytes, limit %d", ErrCatalog, resp.ContentLength, maxSize)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, &transientError{fmt.Errorf("read %s: %w", resp.Request.URL.Redacted(), err)}
	}
	if int64(len(body)) > maxSize {
		return nil, fmt.Errorf("%w: catalog is larger than %d bytes", ErrCatalog, maxSize)
	}
	if resp.ContentLength >= 0 && int64(len(body)) != resp.ContentLength {
		return nil, &transientError{fmt.Errorf("read %s: got %d of %d bytes", resp.Request.URL.Redacted(), len(body), resp.ContentLength)}
	}
	return body, nil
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
