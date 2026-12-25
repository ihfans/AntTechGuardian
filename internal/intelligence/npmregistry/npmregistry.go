// SPDX-License-Identifier: AGPL-3.0-or-later

// Package npmregistry asks the public npm registry about single packages. A
// request tells the registry the name of the package, so callers must decide
// first whether a name may leave the machine; see package registrylookup.
//
// The publication time of a version is only in the "time" object of the full
// package document. The abbreviated document and the document of one version
// do not have it, and the Last-Modified header of the latter is the time at
// which a cache fetched it. Compressed, the full document is not much larger
// than the abbreviated one (measured 1.2 to 1.9 times), so it is requested
// at once and read as a stream.
package npmregistry

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
)

// BaseURL is the public npm registry.
const BaseURL = "https://registry.npmjs.org"

// Limits of one response and of all responses of a [Client].
const (
	// MaxWireSize bounds a package document as transferred.
	MaxWireSize = 32 << 20
	// MaxDocumentSize bounds a package document after decompression. The
	// largest ones in use have about 32 MiB.
	MaxDocumentSize = 128 << 20
	// MaxTotalSize bounds what one client transfers.
	MaxTotalSize = 1 << 30

	maxDepth = 64
)

// Errors of [Client.Times].
var (
	// ErrNotFound: the registry has no such package.
	ErrNotFound = errors.New("not in the npm registry")
	// ErrName: the text cannot be the name of an npm package. No request was
	// made.
	ErrName = errors.New("not an npm package name")
	// ErrInvalid: the answer is not a usable package document.
	ErrInvalid = errors.New("invalid package document")
	// ErrTooLarge: a size limit was reached.
	ErrTooLarge = errors.New("package document too large")
)

// Client asks one registry. It is safe for concurrent use.
type Client struct {
	inet        *inet.Client
	base        string
	transferred atomic.Int64
	// The Max constants, except in tests.
	maxWire, maxDocument, maxTotal int64
}

// New returns a client for the registry at base. The caller configures the
// retries of c, and that it does not follow redirects to other hosts.
func New(c *inet.Client, base string) *Client {
	return &Client{
		inet: c, base: strings.TrimSuffix(base, "/"),
		maxWire: MaxWireSize, maxDocument: MaxDocumentSize, maxTotal: MaxTotalSize,
	}
}

// nameRe accepts current and legacy names. They have no "/" other than the
// one after a scope, so that a name cannot select another endpoint.
var nameRe = regexp.MustCompile(`^(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~!'()*-]*$`)

// ValidName reports whether name can be the name of an npm package.
func ValidName(name string) bool { return len(name) <= 214 && nameRe.MatchString(name) }

// Times returns when each version of a package was published. A version that
// is not in the result was never published. A zero time means that the
// registry does not state a usable one. Versions that were removed later can
// be in the result.
func (c *Client) Times(ctx context.Context, name string) (map[string]time.Time, error) {
	if !ValidName(name) {
		return nil, ErrName
	}
	var out map[string]time.Time
	err := c.inet.Do(ctx, inet.Request{
		URL:    c.base + "/" + url.PathEscape(name),
		Header: http.Header{"Accept": {"application/json"}, "Accept-Encoding": {"gzip"}},
	}, func(resp *http.Response) error {
		body, err := c.body(resp)
		if err != nil {
			return err
		}
		out, err = parseTimes(body, name)
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return inet.Transient(err)
		}
		return err
	})
	var se *inet.StatusError
	if errors.As(err, &se) && se.Status == http.StatusNotFound {
		return nil, ErrNotFound
	}
	return out, err
}

// body returns the decompressed body of resp under the size limits.
func (c *Client) body(resp *http.Response) (io.Reader, error) {
	var r io.Reader = &limited{r: resp.Body, left: c.maxWire, total: &c.transferred, maxTotal: c.maxTotal}
	switch enc := strings.ToLower(resp.Header.Get("Content-Encoding")); enc {
	case "", "identity":
		return r, nil
	case "gzip":
		z, err := gzip.NewReader(r)
		if err != nil {
			return nil, bodyError(err)
		}
		return &limited{r: z, left: c.maxDocument}, nil
	default:
		return nil, fmt.Errorf("%w: content encoding %q", ErrInvalid, enc)
	}
}

// bodyError marks failures of the transfer as worth another attempt.
func bodyError(err error) error {
	if errors.Is(err, ErrTooLarge) {
		return err
	}
	return inet.Transient(fmt.Errorf("read package document: %w", err))
}

// limited fails, instead of ending early, when there is more than left. It
// also adds to total, if set, what it reads, and keeps that below maxTotal.
type limited struct {
	r        io.Reader
	left     int64
	total    *atomic.Int64
	maxTotal int64
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.left -= int64(n)
	if l.left < 0 || l.total != nil && l.total.Add(int64(n)) > l.maxTotal {
		return 0, ErrTooLarge
	}
	return n, err
}

// parseTimes reads the "time" object of the package document of name.
func parseTimes(r io.Reader, name string) (map[string]time.Time, error) {
	d := json.NewDecoder(r)
	if err := open(d); err != nil {
		return nil, err
	}
	var out map[string]time.Time
	named := false
	for d.More() {
		key, err := text(d)
		if err != nil {
			return nil, err
		}
		switch {
		case key == "name" && !named:
			got, err := text(d)
			if err != nil {
				return nil, err
			}
			if got != name {
				return nil, fmt.Errorf("%w: it is about another package", ErrInvalid)
			}
			named = true
		case key == "time" && out == nil:
			if out, err = times(d); err != nil {
				return nil, err
			}
		case key == "name", key == "time":
			return nil, fmt.Errorf("%w: %q occurs twice", ErrInvalid, key)
		default:
			if err := skip(d); err != nil {
				return nil, err
			}
		}
	}
	if _, err := token(d); err != nil { // the closing brace
		return nil, err
	}
	switch _, err := d.Token(); {
	case err == nil:
		return nil, fmt.Errorf("%w: text after the document", ErrInvalid)
	case !errors.Is(err, io.EOF):
		return nil, jsonError(err)
	}
	if !named || out == nil {
		return nil, fmt.Errorf("%w: no name or no publication times", ErrInvalid)
	}
	return out, nil
}

// times reads the object that maps versions to publication times. It also
// has the keys "created" and "modified", and "unpublished" with an object
// when the whole package was removed.
func times(d *json.Decoder) (map[string]time.Time, error) {
	if err := open(d); err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for d.More() {
		key, err := text(d)
		if err != nil {
			return nil, err
		}
		if key == "created" || key == "modified" || key == "unpublished" {
			if err := skip(d); err != nil {
				return nil, err
			}
			continue
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%w: a version occurs twice", ErrInvalid)
		}
		v, err := text(d)
		if err != nil {
			return nil, err
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil || t.Year() < 2009 { // npm did not exist.
			t = time.Time{}
		}
		out[key] = t.UTC()
	}
	_, err := token(d)
	return out, err
}

func open(d *json.Decoder) error {
	t, err := token(d)
	if err == nil && t != json.Delim('{') {
		err = fmt.Errorf("%w: an object is missing", ErrInvalid)
	}
	return err
}

func text(d *json.Decoder) (string, error) {
	t, err := token(d)
	if err != nil {
		return "", err
	}
	s, ok := t.(string)
	if !ok {
		return "", fmt.Errorf("%w: a text is missing", ErrInvalid)
	}
	return s, nil
}

// skip reads one value of any kind.
func skip(d *json.Decoder) error {
	for depth := 0; ; {
		t, err := token(d)
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			if depth++; depth > maxDepth {
				return fmt.Errorf("%w: nested too deeply", ErrInvalid)
			}
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

func token(d *json.Decoder) (json.Token, error) {
	t, err := d.Token()
	if err != nil {
		return nil, jsonError(err)
	}
	return t, nil
}

// jsonError tells a broken document from a broken transfer.
func jsonError(err error) error {
	var syntax *json.SyntaxError
	switch {
	case errors.Is(err, io.EOF):
		return io.ErrUnexpectedEOF
	case errors.As(err, &syntax):
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, ErrTooLarge):
		return err
	}
	return bodyError(err)
}
