// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ghsa is the intelligence provider for the GitHub Advisory
// Database. It reads two public sources that GitHub keeps apart:
//
//   - The repository github/advisory-database holds the advisories GitHub
//     reviewed, in the OSV format, for every ecosystem including GitHub
//     Actions. [Provider.FetchReviewed] downloads it as one archive.
//   - Malicious package advisories are not in the repository. The REST API
//     serves them, and [Provider.FetchMalware] reads the ones that changed
//     since a given time.
//
// Neither needs an account, and antguard never looks for or sends a token.
// Without one the REST API allows 60 requests per hour and address, which
// is why the malware history is not downloaded.
//
// Requests carry a User-Agent of the form "antguard/<version>" and no
// project data or package names. Integrity rests on HTTPS: GitHub publishes
// no checksum or signature for either source.
package ghsa

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
)

// Source names, recorded in provenance and as freshness entries.
const (
	// SourceReviewed is the repository of reviewed advisories.
	SourceReviewed = "ghsa"
	// SourceMalware is the REST API's list of malicious packages.
	SourceMalware = "ghsa-malware"
)

// Default locations.
const (
	// DefaultArchiveURL is the current content of the main branch.
	DefaultArchiveURL = "https://codeload.github.com/github/advisory-database/tar.gz/refs/heads/main"
	// DefaultAPIURL lists global security advisories.
	DefaultAPIURL = "https://api.github.com/advisories"
	// repositoryURL is the repository the archive is made from.
	repositoryURL = "https://github.com/github/advisory-database"
)

// License of the data and the attribution it requires, from the license
// file of the repository.
const (
	License     = "CC-BY-4.0"
	Attribution = "GitHub Advisory Database"
	LicenseURL  = repositoryURL + "/blob/main/LICENSE.md"
)

// ErrInvalid reports data that violates a limit or has an unexpected
// layout. It is never retried.
var ErrInvalid = errors.New("invalid GitHub advisory data")

// ErrRateLimited reports that the REST API refused a request because the
// hourly quota of this network address is used up.
var ErrRateLimited = errors.New("the GitHub API rate limit for requests without an account is used up; try again in an hour")

// downloadTimeout bounds one attempt to download the archive.
const downloadTimeout = 30 * time.Minute

// Options configure a [Provider].
type Options struct {
	// ArchiveURL and APIURL are the locations; empty means the defaults.
	// They must use HTTPS, except for loopback hosts.
	ArchiveURL, APIURL string
	// UserAgent is sent with every request; empty means "antguard".
	UserAgent string
	// Limits bound downloads and archives.
	Limits Limits
	// Retries and Backoff are passed to [inet.New].
	Retries int
	Backoff time.Duration
	// TempDir holds the downloaded archive; empty means [os.TempDir].
	TempDir string
	// Logger receives diagnostics; nil discards them.
	Logger *slog.Logger
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
}

// Provider fetches advisories.
type Provider struct {
	client  *inet.Client
	archive string
	api     *url.URL
	opts    Options
}

// New returns a provider.
func New(opts Options) (*Provider, error) {
	if opts.ArchiveURL == "" {
		opts.ArchiveURL = DefaultArchiveURL
	}
	if opts.APIURL == "" {
		opts.APIURL = DefaultAPIURL
	}
	archive, err := url.Parse(opts.ArchiveURL)
	if err != nil {
		return nil, fmt.Errorf("archive url: %w", err)
	}
	api, err := url.Parse(opts.APIURL)
	if err != nil {
		return nil, fmt.Errorf("api url: %w", err)
	}
	for _, u := range []*url.URL{archive, api} {
		if err := inet.CheckURL(u); err != nil {
			return nil, err
		}
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	opts.Limits = opts.Limits.withDefaults()
	return &Provider{
		client: inet.New(inet.Options{
			UserAgent: opts.UserAgent, HTTP: sameHostClient(),
			Retries: opts.Retries, Backoff: opts.Backoff, Logger: opts.Logger,
		}),
		archive: archive.String(), api: api, opts: opts,
	}, nil
}

// sameHostClient returns the shared HTTP client, limited to redirects that
// stay on the host that was asked: neither source needs any other.
func sameHostClient() *http.Client {
	c := inet.NewHTTPClient()
	check := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("refusing the redirect from %s to %s", via[0].URL.Host, req.URL.Host)
		}
		return check(req, via)
	}
	return c
}

// ArchiveURL is where [Provider.FetchReviewed] downloads from.
func (p *Provider) ArchiveURL() string { return p.archive }

// MalwareURL is the list [Provider.FetchMalware] reads.
func (p *Provider) MalwareURL() string {
	u := *p.api
	u.RawQuery = url.Values{"type": {"malware"}}.Encode()
	return u.String()
}

// ReviewedResult describes a processed repository archive.
type ReviewedResult struct {
	URL       string
	FetchedAt time.Time
	// ETag is the validator reported by the server.
	ETag        string
	NotModified bool
	// Bytes is the size of the downloaded archive.
	Bytes int64
	// Commit is the commit the archive was made from, "" if not recorded.
	Commit string
	// CommitTime is the time of that commit.
	CommitTime time.Time
	// Records counts reviewed advisories in the archive, Delivered those
	// passed to yield, Rejected those that failed to normalize, Withdrawn
	// the delivered withdrawn ones.
	Records, Delivered, Rejected, Withdrawn int
	// Unreviewed counts advisories GitHub did not review. They are not
	// delivered: practically none of them names a package.
	Unreviewed int
	// Unknown counts advisories in directories antguard does not know.
	Unknown int
}

// FetchReviewed downloads the repository and calls yield for every reviewed
// advisory and reject (if not nil) for every one that fails to normalize.
// etag is the validator of a previous download: when the content did not
// change, nothing is delivered and the result says NotModified. begin (if
// not nil) is called with the commit before the first record and can refuse
// the archive. The records are only complete when no error is returned.
func (p *Provider) FetchReviewed(ctx context.Context, etag string, begin func(*ReviewedResult) error,
	yield func(*osv.Normalized) error, reject func(id string, err error)) (*ReviewedResult, error) {
	res := &ReviewedResult{URL: p.archive, FetchedAt: p.opts.Now().UTC()}
	tmp, err := os.CreateTemp(p.opts.TempDir, "antguard-ghsa-*.tar.gz")
	if err != nil {
		return nil, fmt.Errorf("create temporary file: %w", err)
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	if err := p.client.Retry(ctx, p.archive, func() error { return p.download(ctx, etag, tmp, res) }); err != nil {
		return nil, err
	}
	if res.NotModified {
		return res, nil
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	started := false
	start := func(h archiveHead) error {
		started = true
		res.Commit, res.CommitTime = h.commit, h.time
		if h.time.After(res.FetchedAt.Add(time.Hour)) {
			return fmt.Errorf("%w: the commit is dated in the future (%s)", ErrInvalid, h.time.Format(time.RFC3339))
		}
		if begin != nil {
			return begin(res)
		}
		return nil
	}
	err = readArchive(ctx, tmp, p.opts.Limits, start, func(e archiveEntry) error {
		switch e.kind {
		case entryUnreviewed:
			res.Unreviewed++
			return nil
		case entryUnknown:
			res.Unknown++
			return nil
		}
		res.Records++
		n, err := normalizeReviewed(e, recordURL(res, e.path), res.FetchedAt)
		if err != nil {
			res.Rejected++
			if reject != nil {
				reject(e.id, err)
			}
			return nil
		}
		if err := yield(n); err != nil {
			return err
		}
		res.Delivered++
		if n.Advisory.IsWithdrawn() {
			res.Withdrawn++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !started || res.Delivered == 0 {
		return nil, fmt.Errorf("%w: the archive holds no usable reviewed advisory", ErrInvalid)
	}
	if res.Unknown > 0 {
		p.opts.Logger.Warn("the advisory database has a directory antguard does not know; its records were not imported", "records", res.Unknown)
	}
	return res, nil
}

// recordURL is the page of one record at the commit it was read from.
func recordURL(res *ReviewedResult, path string) string {
	if res.Commit == "" {
		return res.URL
	}
	return repositoryURL + "/blob/" + res.Commit + "/" + path
}

// normalizeReviewed converts a record of the repository, which uses the OSV
// format.
func normalizeReviewed(e archiveEntry, u string, fetched time.Time) (*osv.Normalized, error) {
	n, err := osv.Normalize(e.data, osv.Provenance{URL: u, FetchedAt: fetched})
	if err != nil {
		return nil, err
	}
	if string(n.Advisory.ID) != e.id {
		return nil, fmt.Errorf("the file of %s holds the record %s", e.id, n.Advisory.ID)
	}
	n.Advisory.Provenance.Source = SourceReviewed
	return n, nil
}

// download makes one attempt to store the archive in f.
func (p *Provider) download(ctx context.Context, etag string, f *os.File, res *ReviewedResult) error {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	h := http.Header{}
	if etag != "" {
		h.Set("If-None-Match", etag)
	}
	resp, err := p.client.Open(ctx, inet.Request{URL: p.archive, Header: h})
	if err != nil {
		var se *inet.StatusError
		if etag != "" && errors.As(err, &se) && se.Status == http.StatusNotModified {
			res.NotModified, res.ETag = true, etag
			return nil
		}
		return err
	}
	defer resp.Body.Close()
	maxSize := p.opts.Limits.MaxDownload
	if resp.ContentLength > maxSize {
		return fmt.Errorf("%w: the archive is %d bytes, limit %d", ErrInvalid, resp.ContentLength, maxSize)
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	src := &readErr{r: io.LimitReader(resp.Body, maxSize+1)}
	n, err := io.Copy(f, src)
	switch {
	case src.err != nil:
		return inet.Transient(fmt.Errorf("read %s: %w", p.archive, src.err))
	case err != nil:
		return err // writing the file failed
	case n > maxSize:
		return fmt.Errorf("%w: the archive is larger than %d bytes", ErrInvalid, maxSize)
	case resp.ContentLength >= 0 && n != resp.ContentLength:
		return inet.Transient(fmt.Errorf("read %s: got %d of %d bytes", p.archive, n, resp.ContentLength))
	}
	res.Bytes, res.ETag = n, resp.Header.Get("ETag")
	return nil
}

// readErr remembers a read error, to tell it from a write error of io.Copy.
type readErr struct {
	r   io.Reader
	err error
}

func (r *readErr) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}
	return n, err
}
