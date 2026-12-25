// SPDX-License-Identifier: AGPL-3.0-or-later

// Package osv is the intelligence provider for OSV.dev data, read directly
// from the official per-ecosystem exports in OSV's public storage bucket
// (https://google.github.io/osv.dev/data/#data-dumps):
//
//	https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt
//	https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip
//
// Requests carry only a User-Agent of the form "antguard/<version>"; no
// project data, package names or identifiers are sent. Archives are
// downloaded to a temporary file (zip needs random access), checked against
// the checksums the storage service reports, and processed one record at a
// time under size limits. Integrity rests on HTTPS and those checksums only:
// this path has none of the signature and rollback guarantees of a signed
// database.
package osv

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
)

// DefaultBaseURL is the public OSV export bucket.
const DefaultBaseURL = "https://storage.googleapis.com/osv-vulnerabilities"

// maxEcosystemsList bounds the ecosystems.txt download.
const maxEcosystemsList = 1 << 20

// Options configure a [Provider].
type Options struct {
	// BaseURL is the export location; empty means [DefaultBaseURL]. It
	// must use HTTPS, except for loopback hosts (tests, local mirrors).
	BaseURL string
	// UserAgent is sent with every request; empty means "antguard".
	UserAgent string
	// Client is the HTTP client; nil means a client with conservative
	// timeouts that honours the standard proxy environment variables.
	Client *http.Client
	// Limits bound downloads and archives.
	Limits Limits
	// Retries is the number of retries after a failed attempt; zero means
	// 3, a negative value disables retries.
	Retries int
	// Backoff is the delay before the first retry, doubled for every
	// further retry; zero means one second.
	Backoff time.Duration
	// TempDir holds downloaded archives while they are processed; empty
	// means the system temporary directory.
	TempDir string
	// Logger receives diagnostics; nil discards them.
	Logger *slog.Logger
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
}

// Provider fetches advisories from the OSV exports. It implements
// [domain.IntelProvider].
type Provider struct {
	base   *url.URL
	client *inet.Client
	opts   Options
}

var _ domain.IntelProvider = (*Provider)(nil)

// New returns a provider.
func New(opts Options) (*Provider, error) {
	if opts.BaseURL == "" {
		opts.BaseURL = DefaultBaseURL
	}
	base, err := url.Parse(strings.TrimRight(opts.BaseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("osv base url: %w", err)
	}
	if err := inet.CheckURL(base); err != nil {
		return nil, err
	}
	if opts.Client == nil {
		opts.Client = newHTTPClient()
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	opts.Limits = opts.Limits.withDefaults()
	return &Provider{base: base, opts: opts, client: inet.New(inet.Options{
		UserAgent: opts.UserAgent, HTTP: opts.Client,
		Retries: opts.Retries, Backoff: opts.Backoff, Logger: opts.Logger,
	})}, nil
}

// Name implements [domain.IntelProvider].
func (p *Provider) Name() string { return ProviderName }

// ArchiveURL returns the export URL of one ecosystem. The name must pass
// [ValidEcosystemName]; [Provider.FetchArchive] checks it.
func (p *Provider) ArchiveURL(eco domain.Ecosystem) string {
	return p.base.JoinPath(string(eco), "all.zip").String() // #nosec G125 -- callers validate eco with ValidEcosystemName
}

// ValidEcosystemName reports whether name can be used as one path element
// of an export URL: not empty, no path separators, no "." or ".." and no
// control characters.
func ValidEcosystemName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 100 {
		return false
	}
	for _, r := range name {
		if r == '/' || r == '\\' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Ecosystems returns the ecosystem names listed in the export's
// ecosystems.txt, in the published order.
func (p *Provider) Ecosystems(ctx context.Context) ([]domain.Ecosystem, error) {
	u := p.base.JoinPath("ecosystems.txt").String()
	var out []domain.Ecosystem
	_, err := p.get(ctx, u, "", func(resp *http.Response) error {
		out = nil
		list, err := io.ReadAll(io.LimitReader(resp.Body, maxEcosystemsList))
		if err != nil {
			return inet.Transient(fmt.Errorf("read %s: %w", resp.Request.URL.Redacted(), err))
		}
		sc := bufio.NewScanner(bytes.NewReader(list))
		for sc.Scan() {
			name := strings.TrimSpace(sc.Text())
			if !ValidEcosystemName(name) {
				continue
			}
			out = append(out, domain.Ecosystem(name))
		}
		return sc.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s lists no ecosystems", u)
	}
	return out, nil
}

// ArchiveRequest selects one ecosystem export.
type ArchiveRequest struct {
	Ecosystem domain.Ecosystem
	// ETag of a previous download. When the export did not change, no
	// records are delivered and the result reports NotModified.
	ETag string
	// Since skips records not modified after this time; zero means all.
	Since time.Time
}

// ArchiveResult describes one processed export.
type ArchiveResult struct {
	Ecosystem domain.Ecosystem
	URL       string
	FetchedAt time.Time
	// ETag and LastModified are the validators reported by the server.
	ETag         string
	LastModified time.Time
	NotModified  bool
	// Bytes is the size of the downloaded archive.
	Bytes int64
	// ChecksumVerified reports whether the archive matched a checksum the
	// server reported (x-goog-hash crc32c or md5).
	ChecksumVerified bool
	// Records counts entries in the archive, Delivered those passed to
	// yield, Rejected those that failed to normalize, Withdrawn and
	// Malicious the delivered withdrawn and MAL records.
	Records, Delivered, Rejected, Withdrawn, Malicious int
	// Newest is the latest modification time of the delivered records.
	Newest time.Time
}

// RecordError reports a record that could not be normalized. It is passed
// to the reject callback of [Provider.FetchArchive]; the archive continues.
type RecordError struct {
	Entry string
	Err   error
}

func (e *RecordError) Error() string { return e.Entry + ": " + e.Err.Error() }

func (e *RecordError) Unwrap() error { return e.Err }

// FetchArchive downloads and processes the export of one ecosystem, calling
// yield for every normalized record and reject (if not nil) for every record
// that fails to normalize. It stops with yield's error, or with ctx.Err()
// when cancelled.
func (p *Provider) FetchArchive(ctx context.Context, req ArchiveRequest, yield func(*Normalized) error, reject func(*RecordError)) (*ArchiveResult, error) {
	res := &ArchiveResult{Ecosystem: req.Ecosystem, URL: p.ArchiveURL(req.Ecosystem), FetchedAt: p.opts.Now().UTC()}
	if !ValidEcosystemName(string(req.Ecosystem)) {
		return nil, fmt.Errorf("invalid ecosystem name %q", req.Ecosystem)
	}

	tmp, err := os.CreateTemp(p.opts.TempDir, "antguard-osv-*.zip")
	if err != nil {
		return nil, fmt.Errorf("create temporary file: %w", err)
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()

	dl, err := p.get(ctx, res.URL, req.ETag, func(resp *http.Response) error {
		return p.download(resp, tmp, res)
	})
	if err != nil {
		return nil, err
	}
	res.ETag = dl.ETag
	res.LastModified = dl.LastModified
	if dl.NotModified {
		res.NotModified = true
		res.ETag = req.ETag
		return res, nil
	}

	prov := Provenance{URL: res.URL, FetchedAt: res.FetchedAt}
	err = walkArchive(ctx, tmp, res.Bytes, p.opts.Limits, func(name string, data []byte) error {
		res.Records++
		n, err := Normalize(data, prov)
		if err != nil {
			res.Rejected++
			if reject != nil {
				reject(&RecordError{Entry: name, Err: err})
			}
			return nil
		}
		a := n.Advisory
		if !req.Since.IsZero() && !a.Modified.After(req.Since) {
			return nil
		}
		if err := yield(n); err != nil {
			return err
		}
		res.Delivered++
		if a.IsWithdrawn() {
			res.Withdrawn++
		}
		if a.IsMalicious() {
			res.Malicious++
		}
		if a.Modified.After(res.Newest) {
			res.Newest = a.Modified
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// Fetch implements [domain.IntelProvider]. Without ecosystems in req it
// fetches every ecosystem listed in ecosystems.txt.
func (p *Provider) Fetch(ctx context.Context, req domain.FetchRequest, yield func(*domain.Advisory) error) error {
	ecos := req.Ecosystems
	if len(ecos) == 0 {
		var err error
		if ecos, err = p.Ecosystems(ctx); err != nil {
			return err
		}
	}
	for _, eco := range ecos {
		_, err := p.FetchArchive(ctx, ArchiveRequest{Ecosystem: eco, Since: req.Since},
			func(n *Normalized) error { return yield(n.Advisory) },
			func(e *RecordError) {
				p.opts.Logger.Warn("skipping OSV record", "ecosystem", eco, "entry", e.Entry, "error", e.Err)
			})
		if err != nil {
			return err
		}
	}
	return nil
}
