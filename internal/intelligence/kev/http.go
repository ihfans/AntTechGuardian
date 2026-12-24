// SPDX-License-Identifier: AGPL-3.0-or-later

package kev

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
)

// StatusError is an unexpected HTTP status.
type StatusError = inet.StatusError

// requestTimeout bounds one attempt, including reading the catalog.
const requestTimeout = 5 * time.Minute

// newHTTPClient returns the shared HTTP client with an overall limit for
// one request.
func newHTTPClient() *http.Client {
	c := inet.NewHTTPClient()
	c.Timeout = requestTimeout
	return c
}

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

// get performs a GET, conditional when prev holds a validator. Network
// errors, truncated bodies and HTTP 408, 429 and 5xx are retried.
func (p *Provider) get(ctx context.Context, u string, prev validators) (response, error) {
	req := inet.Request{URL: u, Header: http.Header{"Accept": {"application/json"}}, Conditional: true}
	if prev.ETag != "" {
		req.Header.Set("If-None-Match", prev.ETag)
	}
	if !prev.LastModified.IsZero() {
		req.Header.Set("If-Modified-Since", prev.LastModified.UTC().Format(http.TimeFormat))
	}
	var res response
	err := p.client.Do(ctx, req, func(resp *http.Response) (err error) {
		res = response{ETag: resp.Header.Get("ETag"), NotModified: resp.StatusCode == http.StatusNotModified}
		if lm, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
			res.LastModified = lm.UTC()
		}
		if !res.NotModified {
			res.Body, err = p.readBody(resp)
		}
		return err
	})
	if errors.Is(err, inet.ErrNetwork) {
		err = fmt.Errorf("%w: %w", ErrNetwork, err)
	}
	if err != nil {
		return response{}, err
	}
	return res, nil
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
		return nil, inet.Transient(fmt.Errorf("read %s: %w", resp.Request.URL.Redacted(), err))
	}
	if int64(len(body)) > maxSize {
		return nil, fmt.Errorf("%w: catalog is larger than %d bytes", ErrCatalog, maxSize)
	}
	if resp.ContentLength >= 0 && int64(len(body)) != resp.ContentLength {
		return nil, inet.Transient(fmt.Errorf("read %s: got %d of %d bytes", resp.Request.URL.Redacted(), len(body), resp.ContentLength))
	}
	return body, nil
}
