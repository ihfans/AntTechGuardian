// SPDX-License-Identifier: AGPL-3.0-or-later

package releases

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/version/golang"
)

// Go module index facts.
const (
	// GoIndexURL is the official Go module index.
	GoIndexURL = "https://index.golang.org"
	// GoPageSize is the number of entries asked for per request; the index
	// serves at most this many.
	GoPageSize = 2000
	// GoSourceName names the Go release index in the database.
	GoSourceName = "release-index/go"
)

const (
	maxGoLine = 64 << 10
	// maxGoPage bounds one response: 2000 entries of at most 64 KiB would
	// be absurd; real entries are about 130 bytes.
	maxGoPage = 16 << 20
)

// GoOptions configure a [Go] source.
type GoOptions struct {
	// BaseURL is the index location; empty means [GoIndexURL].
	BaseURL string
	// Client performs the requests; nil means a default [inet.Client].
	Client *inet.Client
	// PageSize is the number of entries per request; zero means
	// [GoPageSize].
	PageSize int
}

// Go reads the Go module index. Pseudo-versions (one per commit, millions
// a month) are not indexed: the cooldown applies to tagged releases, and
// the source says so through [Go.Scope].
type Go struct {
	base   string
	client *inet.Client
	size   int
}

// NewGo returns a Go module index source.
func NewGo(opts GoOptions) (*Go, error) {
	if opts.BaseURL == "" {
		opts.BaseURL = GoIndexURL
	}
	u, err := url.Parse(opts.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("go index url: %w", err)
	}
	if err := inet.CheckURL(u); err != nil {
		return nil, err
	}
	if opts.Client == nil {
		opts.Client = inet.New(inet.Options{})
	}
	if opts.PageSize <= 0 {
		opts.PageSize = GoPageSize
	}
	return &Go{base: strings.TrimRight(opts.BaseURL, "/"), client: opts.Client, size: opts.PageSize}, nil
}

// Ecosystem implements [Source].
func (*Go) Ecosystem() string { return "Go" }

// Name implements [Source].
func (*Go) Name() string { return GoSourceName }

// Scope implements [Source].
func (*Go) Scope() string { return "tagged" }

// Origin implements [Source].
func (g *Go) Origin() string { return g.base + "/index" }

// License implements [Source]. The index publishes no license for its
// data; it is the public record of the Go module mirror.
func (*Go) License() (spdx, attribution, link string) {
	return "NOASSERTION", "Go module index (index.golang.org)", "https://proxy.golang.org/"
}

// Start implements [Source]: the index is addressed by time.
func (*Go) Start(_ context.Context, from time.Time) (string, error) {
	return from.UTC().Format(time.RFC3339Nano), nil
}

type goEntry struct {
	Path      string `json:"Path"`
	Version   string `json:"Version"`
	Timestamp string `json:"Timestamp"`
}

// Next implements [Source].
func (g *Go) Next(ctx context.Context, cursor string) (Page, error) {
	since, err := time.Parse(time.RFC3339Nano, cursor)
	if err != nil {
		return Page{}, fmt.Errorf("go index cursor %q: %w", cursor, err)
	}
	q := url.Values{"since": {cursor}, "limit": {strconv.Itoa(g.size)}}
	var page Page
	var n int
	err = g.client.Retry(ctx, "go index", func() error {
		resp, err := g.client.Open(ctx, inet.Request{URL: g.base + "/index?" + q.Encode(), Header: http.Header{"Accept": {"application/json"}}})
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		page, n, err = parseGoPage(io.LimitReader(resp.Body, maxGoPage+1), since)
		return err
	})
	if err != nil {
		return Page{}, err
	}
	if n == g.size && page.Reached.Equal(since) {
		return Page{}, fmt.Errorf("%w: a full page of entries all stamped %s", ErrFeed, cursor)
	}
	page.Done = n < g.size
	if !page.Reached.IsZero() {
		page.Next = page.Reached.UTC().Format(time.RFC3339Nano)
	} else {
		page.Next = cursor
	}
	return page, nil
}

// parseGoPage reads JSON lines. It returns the page with the tagged
// releases, and the number of entries read. Timestamps must not go
// backwards and must not precede since.
func parseGoPage(r io.Reader, since time.Time) (Page, int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxGoLine)
	var page Page
	n := 0
	var read int64
	for sc.Scan() {
		line := sc.Bytes()
		read += int64(len(line)) + 1
		if read > maxGoPage {
			return Page{}, 0, fmt.Errorf("%w: response larger than %d bytes", ErrFeed, maxGoPage)
		}
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		var e goEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return Page{}, 0, fmt.Errorf("%w: entry %d: %w", ErrFeed, n+1, err)
		}
		if e.Path == "" || e.Version == "" || e.Timestamp == "" {
			return Page{}, 0, fmt.Errorf("%w: entry %d lacks Path, Version or Timestamp", ErrFeed, n+1)
		}
		ts, err := time.Parse(time.RFC3339Nano, e.Timestamp)
		if err != nil {
			return Page{}, 0, fmt.Errorf("%w: entry %d: timestamp: %w", ErrFeed, n+1, err)
		}
		if ts.Before(since) || ts.Before(page.Reached) {
			return Page{}, 0, fmt.Errorf("%w: entry %d is stamped %s, before the previous one", ErrFeed, n+1, e.Timestamp)
		}
		n++
		page.Reached = ts
		if golang.IsPseudoVersion(e.Version) {
			continue
		}
		page.Releases = append(page.Releases, Release{Name: e.Path, Version: e.Version, Published: ts})
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return Page{}, 0, fmt.Errorf("%w: an entry is longer than %d bytes", ErrFeed, maxGoLine)
		}
		// The connection broke: the same page can be asked for again.
		return Page{}, 0, inet.Transient(fmt.Errorf("read go index: %w", err))
	}
	return page, n, nil
}
