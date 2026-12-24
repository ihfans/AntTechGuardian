// SPDX-License-Identifier: AGPL-3.0-or-later

// Package kev is the intelligence provider for the CISA Known Exploited
// Vulnerabilities (KEV) catalog, read from its official JSON feed:
//
//	https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
//
// The catalog lists CVEs that are known to be exploited in the wild, with
// the date CISA added them, the remediation due date for US federal
// agencies and the knownRansomwareCampaignUse flag. It names vendors and
// products, not packages: entries reach findings through the CVE aliases
// of the advisories in the local database.
//
// Requests carry only a User-Agent of the form "antguard/<version>" and
// the cache validators of the previous download; no project data is sent.
// The document is read under a size limit and validated strictly against
// the published schema (see [Parse]). Integrity rests on HTTPS only: CISA
// publishes no checksum or signature for the feed.
//
// The catalog is distributed by CISA under CC0 1.0 ([License],
// [LicenseURL]); the license does not allow using the CISA logo or the DHS
// seal or implying an endorsement.
package kev

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
)

// Catalog source facts.
const (
	// DefaultURL is the official JSON feed of the catalog.
	DefaultURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// SchemaURL is the published JSON schema of the feed.
	SchemaURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities_schema.json"
	// SourceName names the source in the database (source freshness and
	// data licenses).
	SourceName = "cisa-kev"
	// License is the SPDX identifier of the catalog license.
	License = "CC0-1.0"
	// LicenseURL is the license statement CISA links from the catalog
	// page.
	LicenseURL = "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt"
	// Attribution names the catalog in attribution notices.
	Attribution = "CISA Known Exploited Vulnerabilities Catalog"
)

// DefaultMaxSize bounds the downloaded document. The catalog is about
// 2 MiB.
const DefaultMaxSize int64 = 64 << 20

// Errors. Use [errors.Is] to test for them.
var (
	// ErrNetwork means the feed could not be reached or answered with an
	// error after all retries.
	ErrNetwork = errors.New("KEV catalog download failed")
	// ErrCatalog means the downloaded document is not a valid catalog.
	ErrCatalog = errors.New("invalid KEV catalog")
)

// Options configure a [Provider].
type Options struct {
	// URL is the feed location; empty means [DefaultURL]. It must use
	// HTTPS, except for loopback hosts (tests, local mirrors).
	URL string
	// UserAgent is sent with every request; empty means "antguard".
	UserAgent string
	// Client is the HTTP client; nil means a client with conservative
	// timeouts that honours the standard proxy environment variables.
	Client *http.Client
	// MaxSize bounds the document; zero means [DefaultMaxSize].
	MaxSize int64
	// Retries is the number of retries after a failed attempt; zero means
	// 3, a negative value disables retries.
	Retries int
	// Backoff is the delay before the first retry, doubled for every
	// further retry; zero means one second.
	Backoff time.Duration
	// Logger receives diagnostics; nil discards them.
	Logger *slog.Logger
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
}

// Provider fetches the KEV catalog.
type Provider struct {
	url    *url.URL
	client *inet.Client
	opts   Options
}

// New returns a provider.
func New(opts Options) (*Provider, error) {
	if opts.URL == "" {
		opts.URL = DefaultURL
	}
	u, err := url.Parse(opts.URL)
	if err != nil {
		return nil, fmt.Errorf("kev url: %w", err)
	}
	if err := inet.CheckURL(u); err != nil {
		return nil, err
	}
	if opts.Client == nil {
		opts.Client = newHTTPClient()
	}
	if opts.MaxSize <= 0 {
		opts.MaxSize = DefaultMaxSize
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Provider{url: u, opts: opts, client: inet.New(inet.Options{
		UserAgent: opts.UserAgent, HTTP: opts.Client,
		Retries: opts.Retries, Backoff: opts.Backoff, Logger: opts.Logger,
	})}, nil
}

// Name returns the source name, [SourceName].
func (p *Provider) Name() string { return SourceName }

// URL returns the feed URL.
func (p *Provider) URL() string { return p.url.String() }

// Request describes a fetch.
type Request struct {
	// ETag and LastModified are the validators of a previous download.
	// When the server reports the catalog unchanged, Result.NotModified
	// is set and no catalog is returned.
	ETag         string
	LastModified time.Time
}

// Result describes one fetch.
type Result struct {
	URL       string
	FetchedAt time.Time
	// ETag and LastModified are the validators reported by the server;
	// on NotModified they are those of the request unless the server sent
	// new ones.
	ETag         string
	LastModified time.Time
	NotModified  bool
	// Bytes is the size of the downloaded document.
	Bytes int64
	// Catalog is the parsed catalog; nil when NotModified is set.
	Catalog *Catalog
}

// Fetch downloads and parses the catalog. Network failures match
// [ErrNetwork], invalid documents [ErrCatalog]; a cancelled ctx returns
// ctx.Err().
func (p *Provider) Fetch(ctx context.Context, req Request) (*Result, error) {
	res := &Result{URL: p.URL(), FetchedAt: p.opts.Now().UTC()}
	resp, err := p.get(ctx, res.URL, validators(req))
	if err != nil {
		return nil, err
	}
	res.ETag = resp.ETag
	res.LastModified = resp.LastModified
	if resp.NotModified {
		res.NotModified = true
		if res.ETag == "" {
			res.ETag = req.ETag
		}
		if res.LastModified.IsZero() {
			res.LastModified = req.LastModified
		}
		return res, nil
	}
	res.Bytes = int64(len(resp.Body))
	cat, err := Parse(resp.Body)
	if err != nil {
		return nil, err
	}
	if len(cat.UnknownFields) > 0 {
		p.opts.Logger.Info("KEV catalog has fields antguard does not read", "fields", cat.UnknownFields)
	}
	res.Catalog = cat
	return res, nil
}
