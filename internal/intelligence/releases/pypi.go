// SPDX-License-Identifier: AGPL-3.0-or-later

package releases

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
)

// PyPI feed facts.
const (
	// PyPIURL is the XML-RPC endpoint of PyPI.
	PyPIURL = "https://pypi.org/pypi"
	// PyPISourceName names the PyPI release index in the database.
	PyPISourceName = "release-index/pypi"
)

const (
	// maxPyPIResponse bounds one response. PyPI answers with about 50,000
	// events (14 MB) per request.
	maxPyPIResponse = 256 << 20
	maxPyPIRows     = 1_000_000
	// maxStartProbes bounds the search for a start serial; the serial space
	// is under 2^31, so 40 halvings always suffice.
	maxStartProbes = 40
)

// PyPIOptions configure a [PyPI] source.
type PyPIOptions struct {
	// URL is the XML-RPC endpoint; empty means [PyPIURL].
	URL string
	// Client performs the requests; nil means a default [inet.Client].
	Client *inet.Client
}

// PyPI reads the PyPI changelog. A version's publication time is the time
// of its "new release" event.
type PyPI struct {
	url    string
	client *inet.Client
}

// NewPyPI returns a PyPI changelog source.
func NewPyPI(opts PyPIOptions) (*PyPI, error) {
	if opts.URL == "" {
		opts.URL = PyPIURL
	}
	u, err := url.Parse(opts.URL)
	if err != nil {
		return nil, fmt.Errorf("pypi url: %w", err)
	}
	if err := inet.CheckURL(u); err != nil {
		return nil, err
	}
	if opts.Client == nil {
		opts.Client = inet.New(inet.Options{})
	}
	return &PyPI{url: opts.URL, client: opts.Client}, nil
}

// Ecosystem implements [Source].
func (*PyPI) Ecosystem() string { return "PyPI" }

// Name implements [Source].
func (*PyPI) Name() string { return PyPISourceName }

// Scope implements [Source].
func (*PyPI) Scope() string { return "" }

// Origin implements [Source].
func (p *PyPI) Origin() string { return p.url }

// License implements [Source]. PyPI publishes no license for the
// changelog; package metadata belongs to the package authors.
func (*PyPI) License() (spdx, attribution, link string) {
	return "NOASSERTION", "Python Package Index changelog (pypi.org)", "https://pypi.org/policy/terms-of-use/"
}

// open sends an XML-RPC call with at most one integer argument.
func (p *PyPI) open(ctx context.Context, method string, arg *int64) (*http.Response, error) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><methodCall><methodName>` + method + `</methodName>`)
	if arg != nil {
		b.WriteString(`<params><param><value><int>` + strconv.FormatInt(*arg, 10) + `</int></value></param></params>`)
	}
	b.WriteString(`</methodCall>`)
	return p.client.Open(ctx, inet.Request{
		Method: http.MethodPost, URL: p.url, Body: []byte(b.String()),
		Header: http.Header{"Content-Type": {"text/xml"}},
	})
}

// lastSerial asks for the newest serial.
func (p *PyPI) lastSerial(ctx context.Context) (int64, error) {
	var out int64
	err := p.client.Retry(ctx, "pypi last serial", func() error {
		resp, err := p.open(ctx, "changelog_last_serial", nil)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		rows, err := readRows(&capReader{r: resp.Body, n: 1 << 20}, 1, true)
		if err != nil {
			return err
		}
		if len(rows.scalar) != 1 {
			return fmt.Errorf("%w: changelog_last_serial answered %d values", ErrFeed, len(rows.scalar))
		}
		out, err = strconv.ParseInt(rows.scalar[0], 10, 64)
		if err != nil || out < 0 {
			return fmt.Errorf("%w: changelog_last_serial answered %q", ErrFeed, rows.scalar[0])
		}
		return nil
	})
	return out, err
}

// firstTime returns the time of the first event after serial, or false if
// there is none. It stops reading after that event.
func (p *PyPI) firstTime(ctx context.Context, serial int64) (time.Time, bool, error) {
	var ts time.Time
	var ok bool
	err := p.client.Retry(ctx, "pypi probe", func() error {
		resp, err := p.open(ctx, "changelog_since_serial", &serial)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		rows, err := readRows(&capReader{r: resp.Body, n: maxPyPIResponse}, 1, false)
		if err != nil {
			return err
		}
		if len(rows.events) > 0 {
			ts, ok = rows.events[0].ts, true
		}
		return nil
	})
	return ts, ok, err
}

// Start implements [Source]: it searches for a cursor from which reading
// yields every event published at or after from, and at most one older
// event (which the caller drops). Serials grow with time, so a binary
// search over them needs about 25 small probes.
func (p *PyPI) Start(ctx context.Context, from time.Time) (string, error) {
	hi, err := p.lastSerial(ctx)
	if err != nil {
		return "", err
	}
	// Invariant: the event after lo is older than from (or lo is 0), the
	// event after hi is not (or does not exist).
	lo := int64(0)
	for i := 0; i < maxStartProbes && hi-lo > 1; i++ {
		mid := lo + (hi-lo)/2
		ts, ok, err := p.firstTime(ctx, mid)
		if err != nil {
			return "", err
		}
		if !ok || !ts.Before(from) {
			hi = mid
		} else {
			lo = mid
		}
	}
	return strconv.FormatInt(lo, 10), nil
}

// Next implements [Source].
func (p *PyPI) Next(ctx context.Context, cursor string) (Page, error) {
	serial, err := strconv.ParseInt(cursor, 10, 64)
	if err != nil || serial < 0 {
		return Page{}, fmt.Errorf("pypi cursor %q is not a serial", cursor)
	}
	var rows rowSet
	err = p.client.Retry(ctx, "pypi changelog", func() error {
		resp, err := p.open(ctx, "changelog_since_serial", &serial)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		rows, err = readRows(&capReader{r: resp.Body, n: maxPyPIResponse}, maxPyPIRows, false)
		return err
	})
	if err != nil {
		return Page{}, err
	}
	page := Page{Next: cursor, Done: len(rows.events) == 0}
	prev := serial
	for _, e := range rows.events {
		if e.serial <= prev {
			return Page{}, fmt.Errorf("%w: serial %d does not follow %d", ErrFeed, e.serial, prev)
		}
		prev = e.serial
		page.Reached = e.ts
		page.Next = strconv.FormatInt(e.serial, 10)
		if e.action == "new release" && e.version != "" {
			name, version := releaseindex.Key(domain.EcosystemPyPI, e.name, e.version)
			page.Releases = append(page.Releases, Release{Name: name, Version: version, Published: e.ts})
		}
	}
	return page, nil
}

type event struct {
	name, version, action string
	ts                    time.Time
	serial                int64
}

type rowSet struct {
	events []event
	// scalar holds the values of a response that is a single scalar.
	scalar []string
}

// readRows parses an XML-RPC response with a streaming decoder. When
// scalarOnly is set the result is one scalar value, otherwise an array of
// [name, version, timestamp, action, serial] rows. It stops after limit
// rows only when limit is 1 (probes); otherwise more rows than limit are
// an error. A fault, a malformed row or a truncated document is an error.
func readRows(r io.Reader, limit int, scalarOnly bool) (rowSet, error) {
	dec := xml.NewDecoder(r)
	dec.Strict = true
	var (
		out     rowSet
		depth   int // array nesting
		row     []string
		inFault bool
	)
	probe := limit == 1 && !scalarOnly
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return rowSet{}, inet.Transient(fmt.Errorf("pypi response ended early: %w", io.ErrUnexpectedEOF))
			}
			return rowSet{}, classify(err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "fault":
				inFault = true
			case "array":
				depth++
			case "string", "int", "i4", "i8", "nil", "boolean":
				text, err := scalarText(dec, t)
				if err != nil {
					return rowSet{}, err
				}
				switch {
				case inFault:
					if t.Name.Local == "string" {
						return rowSet{}, fmt.Errorf("%w: pypi fault: %s", ErrFeed, truncate(text, 200))
					}
				case scalarOnly:
					out.scalar = append(out.scalar, text)
				case depth == 2:
					row = append(row, tagged(t.Name.Local, text))
				}
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "array":
				if depth == 2 && !scalarOnly {
					ev, err := parseRow(row)
					if err != nil {
						return rowSet{}, err
					}
					row = row[:0]
					out.events = append(out.events, ev)
					if probe {
						return out, nil
					}
					if len(out.events) > limit {
						return rowSet{}, fmt.Errorf("%w: more than %d events in one response", ErrFeed, limit)
					}
				}
				depth--
			case "methodResponse":
				if inFault {
					return rowSet{}, fmt.Errorf("%w: pypi answered with a fault", ErrFeed)
				}
				return out, nil
			}
		}
	}
}

// scalarText reads the text of a scalar element up to its end tag.
func scalarText(dec *xml.Decoder, start xml.StartElement) (string, error) {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", inet.Transient(io.ErrUnexpectedEOF)
			}
			return "", classify(err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			if b.Len()+len(t) > 4096 {
				return "", fmt.Errorf("%w: a value is longer than 4096 bytes", ErrFeed)
			}
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("%w: element %s inside %s", ErrFeed, t.Name.Local, start.Name.Local)
		}
	}
}

// tagged prefixes a value with its XML-RPC type so that a row can be
// checked without guessing: "s:" string, "i:" integer, "n:" nil.
func tagged(typ, text string) string {
	switch typ {
	case "string":
		return "s:" + text
	case "int", "i4", "i8":
		return "i:" + text
	case "nil":
		return "n:"
	}
	return "x:" + text
}

func parseRow(row []string) (event, error) {
	if len(row) != 5 {
		return event{}, fmt.Errorf("%w: a changelog row has %d fields, want 5", ErrFeed, len(row))
	}
	str := func(i int, nilOK bool) (string, error) {
		switch {
		case strings.HasPrefix(row[i], "s:"):
			return row[i][2:], nil
		case nilOK && row[i] == "n:":
			return "", nil
		}
		return "", fmt.Errorf("%w: changelog field %d is not a string", ErrFeed, i+1)
	}
	num := func(i int) (int64, error) {
		if !strings.HasPrefix(row[i], "i:") {
			return 0, fmt.Errorf("%w: changelog field %d is not an integer", ErrFeed, i+1)
		}
		v, err := strconv.ParseInt(strings.TrimSpace(row[i][2:]), 10, 64)
		if err != nil || v < 0 {
			return 0, fmt.Errorf("%w: changelog field %d: invalid integer", ErrFeed, i+1)
		}
		return v, nil
	}
	var ev event
	var err error
	if ev.name, err = str(0, false); err != nil {
		return event{}, err
	}
	if ev.version, err = str(1, true); err != nil {
		return event{}, err
	}
	ts, err := num(2)
	if err != nil {
		return event{}, err
	}
	ev.ts = time.Unix(ts, 0).UTC()
	if ev.action, err = str(3, false); err != nil {
		return event{}, err
	}
	if ev.serial, err = num(4); err != nil {
		return event{}, err
	}
	if ev.name == "" {
		return event{}, fmt.Errorf("%w: changelog row without a name", ErrFeed)
	}
	return ev, nil
}

// classify sorts a decoder error: a document that ends early or a broken
// connection can be asked for again, everything else is a bad document.
func classify(err error) error {
	var se *xml.SyntaxError
	switch {
	case errors.Is(err, errTooLarge):
		return fmt.Errorf("%w: %w", ErrFeed, err)
	case errors.As(err, &se) && se.Msg != "unexpected EOF":
		return fmt.Errorf("%w: %w", ErrFeed, err)
	}
	return inet.Transient(fmt.Errorf("read pypi response: %w", err))
}

var errTooLarge = errors.New("response is too large")

// capReader fails with errTooLarge once more than n bytes were read.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n < 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > c.n+1 {
		p = p[:c.n+1]
	}
	k, err := c.r.Read(p)
	c.n -= int64(k)
	if c.n < 0 {
		return k, errTooLarge
	}
	return k, err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
