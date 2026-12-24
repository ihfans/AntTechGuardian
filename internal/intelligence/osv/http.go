// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"bytes"
	"context"
	"crypto/md5" // #nosec G501 -- integrity check against the checksum the server publishes, not a security boundary
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
)

// ErrNetwork reports that a source could not be reached or answered with an
// error after all retries.
var ErrNetwork = errors.New("OSV export download failed")

// StatusError is an unexpected HTTP status.
type StatusError = inet.StatusError

// requestTimeout bounds one attempt, including reading the archive.
const requestTimeout = 30 * time.Minute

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
}

// get performs a GET, conditional when etag is set. handle runs for a 200
// response and may be called once per attempt: its errors marked
// [inet.Transient] are retried like network errors.
func (p *Provider) get(ctx context.Context, u, etag string, handle func(*http.Response) error) (response, error) {
	req := inet.Request{URL: u, Header: http.Header{}, Conditional: true}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	var res response
	err := p.client.Do(ctx, req, func(resp *http.Response) error {
		res = response{ETag: resp.Header.Get("ETag"), NotModified: resp.StatusCode == http.StatusNotModified}
		if lm, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
			res.LastModified = lm.UTC()
		}
		if res.NotModified {
			return nil
		}
		return handle(resp)
	})
	if errors.Is(err, inet.ErrNetwork) {
		err = fmt.Errorf("%w: %w", ErrNetwork, err)
	}
	if err != nil {
		return response{}, err
	}
	return res, nil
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
		return inet.Transient(fmt.Errorf("read %s: %w", resp.Request.URL.Redacted(), err))
	}
	if n > maxSize {
		return fmt.Errorf("%w: archive is larger than %d bytes", ErrArchive, maxSize)
	}
	if resp.ContentLength >= 0 && n != resp.ContentLength {
		return inet.Transient(fmt.Errorf("read %s: got %d of %d bytes", resp.Request.URL.Redacted(), n, resp.ContentLength))
	}
	verified, err := verifyGoogHash(resp.Header.Values("X-Goog-Hash"), map[string]hash.Hash{"crc32c": crc, "md5": sum})
	if err != nil {
		return inet.Transient(fmt.Errorf("%s: %w", resp.Request.URL.Redacted(), err))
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
