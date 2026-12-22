// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- integrity check against the checksum the server publishes, not a security boundary
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// ErrNetwork reports that a source could not be reached or answered with an
// error after all retries.
var ErrNetwork = errors.New("OSV export download failed")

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
	requestTimeout = 30 * time.Minute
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
	// Checksums refer to the stored bytes; transparent decompression
	// would get in the way.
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
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("refusing %q: OSV exports must be fetched over HTTPS", u.Redacted())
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
}

// get performs a GET with retries and exponential backoff. Network errors,
// HTTP 408, 429 and 5xx, and errors from handle marked transient are
// retried; handle runs for a 200 response and may be called once per
// attempt.
func (p *Provider) get(ctx context.Context, u, etag string, handle func(*http.Response) error) (response, error) {
	var lastErr error
	delay := p.opts.Backoff
	for attempt := 0; attempt <= p.opts.Retries; attempt++ {
		if attempt > 0 {
			p.opts.Logger.Info("retrying OSV request", "url", u, "attempt", attempt+1, "delay", delay, "error", lastErr)
			if err := sleep(ctx, delay); err != nil {
				return response{}, err
			}
			delay *= 2
		}
		res, wait, err := p.attempt(ctx, u, etag, handle)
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

func (p *Provider) attempt(ctx context.Context, u, etag string, handle func(*http.Response) error) (response, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return response{}, 0, err
	}
	req.Header.Set("User-Agent", p.opts.UserAgent)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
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
	case resp.StatusCode == http.StatusNotModified && etag != "":
		res.NotModified = true
		return res, 0, nil
	case resp.StatusCode == http.StatusOK:
		if err := handle(resp); err != nil {
			return response{}, 0, err
		}
		return res, 0, nil
	case resp.StatusCode == http.StatusRequestTimeout, resp.StatusCode == http.StatusTooManyRequests,
		resp.StatusCode >= 500:
		return response{}, retryAfter(resp.Header.Get("Retry-After")), &transientError{&StatusError{URL: u, Status: resp.StatusCode}}
	default:
		return response{}, 0, fmt.Errorf("%w: %w", ErrNetwork, &StatusError{URL: u, Status: resp.StatusCode})
	}
}

// download copies an archive body into f, enforcing the download limit and
// verifying the x-goog-hash checksums when the server sends them.
func (p *Provider) download(resp *http.Response, f *os.File, res *ArchiveResult) error {
	maxSize := p.opts.Limits.MaxDownload
	if resp.ContentLength > maxSize {
		return fmt.Errorf("%w: archive is %d bytes, limit %d", ErrArchive, resp.ContentLength, maxSize)
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	crc := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	sum := md5.New() // #nosec G401 -- see the import comment
	n, err := io.Copy(io.MultiWriter(f, crc, sum), io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return &transientError{fmt.Errorf("read %s: %w", resp.Request.URL.Redacted(), err)}
	}
	if n > maxSize {
		return fmt.Errorf("%w: archive is larger than %d bytes", ErrArchive, maxSize)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return &transientError{fmt.Errorf("read %s: got %d of %d bytes", resp.Request.URL.Redacted(), n, resp.ContentLength)}
	}
	verified, err := verifyGoogHash(resp.Header.Values("X-Goog-Hash"), map[string]hash.Hash{"crc32c": crc, "md5": sum})
	if err != nil {
		return &transientError{fmt.Errorf("%s: %w", resp.Request.URL.Redacted(), err)}
	}
	res.Bytes = n
	res.ChecksumVerified = verified
	return nil
}

// verifyGoogHash checks the "x-goog-hash: crc32c=<b64>,md5=<b64>" values
// published by Google Cloud Storage. It reports whether at least one known
// checksum matched; a mismatch is an error. Unknown algorithms are ignored.
func verifyGoogHash(values []string, sums map[string]hash.Hash) (bool, error) {
	verified := false
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			algo, b64, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			h, known := sums[strings.ToLower(algo)]
			if !known {
				continue
			}
			want, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				return false, fmt.Errorf("malformed %s checksum %q", algo, b64)
			}
			if !bytes.Equal(h.Sum(nil), want) {
				return false, fmt.Errorf("%s checksum mismatch", algo)
			}
			verified = true
		}
	}
	return verified, nil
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
