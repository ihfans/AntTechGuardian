// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ghsatest provides a local stand-in for the GitHub Advisory
// Database (the repository archive and the REST API) and builders for
// synthetic data, for tests only. All records are invented.
package ghsatest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Commit is the commit that [Archive] records.
const Commit = "0123456789abcdef0123456789abcdef01234567"

// Entry is one entry of an archive. Type 0 means a regular file.
type Entry struct {
	Name string
	// Data is the content of a file or the target of a link.
	Data string
	Type byte
}

// ID returns a synthetic GHSA identifier for n (0 to 9).
func ID(n int) string {
	return "GHSA-2222-2222-222" + string("23456789cf"[n])
}

// Reviewed returns the archive entry of a reviewed advisory. extra is
// inserted into the JSON object, for example `"aliases":["CVE-0000-0001"],`.
func Reviewed(id, ecosystem, pkg, fixed, extra string) Entry {
	return Entry{
		Name: "advisory-database-main/advisories/github-reviewed/2026/01/" + id + "/" + id + ".json",
		Data: fmt.Sprintf(`{"schema_version":"1.4.0","id":%q,"modified":"2026-01-02T00:00:00Z","published":"2026-01-01T00:00:00Z",%s`+
			`"summary":"Synthetic test record","affected":[{"package":{"ecosystem":%q,"name":%q},`+
			`"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":%q}]}]}]}`, id, extra, ecosystem, pkg, fixed),
	}
}

// Archive builds an archive like the ones GitHub makes, for [Commit] at
// the given commit time.
func Archive(t testing.TB, at time.Time, entries ...Entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	write := func(h *tar.Header, data string) {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	write(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": Commit}}, "")
	write(&tar.Header{Typeflag: tar.TypeDir, Name: "advisory-database-main/", Mode: 0o755, ModTime: at}, "")
	for _, e := range entries {
		h := &tar.Header{Typeflag: e.Type, Name: e.Name, Mode: 0o644, ModTime: at}
		switch e.Type {
		case 0, tar.TypeReg:
			h.Typeflag, h.Size = tar.TypeReg, int64(len(e.Data))
			write(h, e.Data)
		default:
			h.Linkname = e.Data
			write(h, "")
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Malware is a synthetic malicious package advisory of the REST API.
type Malware struct {
	ID      string
	Updated time.Time
	// Ecosystem uses the names of the REST API, for example "pip".
	Ecosystem, Package, Range string
	// MAL is the OpenSSF record the advisory links to, "" for none.
	MAL string
	// Withdrawn marks the advisory as withdrawn.
	Withdrawn bool
}

// JSON returns the advisory as the API serves it.
func (m Malware) JSON() string {
	at := m.Updated.UTC().Format(time.RFC3339)
	refs, withdrawn := "", "null"
	if m.MAL != "" {
		refs = strconv.Quote("https://github.com/ossf/malicious-packages/blob/main/osv/malicious/x/" + m.MAL + ".json")
	}
	if m.Withdrawn {
		withdrawn = strconv.Quote(at)
	}
	return fmt.Sprintf(`{"ghsa_id":%q,"cve_id":null,"type":"malware","summary":"Synthetic malware record","description":"Invented.",`+
		`"identifiers":[{"value":%q,"type":"GHSA"}],"references":[%s],"published_at":%q,"updated_at":%q,"withdrawn_at":%s,`+
		`"vulnerabilities":[{"package":{"ecosystem":%q,"name":%q},"vulnerable_version_range":%q,"first_patched_version":null}],`+
		`"cvss_severities":{"cvss_v3":{"vector_string":null,"score":0.0},"cvss_v4":null},"cwes":[{"cwe_id":"CWE-506","name":"Embedded Malicious Code"}]}`,
		m.ID, m.ID, refs, at, at, withdrawn, m.Ecosystem, m.Package, m.Range)
}

// Server serves an archive with an ETag and a list of malware advisories.
type Server struct {
	// URL is the base URL.
	URL string
	// PageSize is the number of advisories per page. Default 2.
	PageSize int
	// Quota is how many API requests are answered before HTTP 403;
	// negative means no limit.
	Quota atomic.Int32
	// Fail, when positive, makes that many requests answer HTTP 503.
	Fail atomic.Int32
	// ArchiveRequests and APIRequests count requests.
	ArchiveRequests, APIRequests atomic.Int32

	mu       sync.Mutex
	archive  []byte
	etag     int
	malware  []Malware
	requests []*http.Request
}

// NewServer starts a server that stops when the test ends.
func NewServer(t testing.TB, archive []byte, malware ...Malware) *Server {
	t.Helper()
	s := &Server{PageSize: 2, archive: archive, etag: 1, malware: malware}
	s.Quota.Store(-1)
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// ArchiveURL is the location of the repository archive.
func (s *Server) ArchiveURL() string { return s.URL + "/archive" }

// APIURL is the location of the advisory list.
func (s *Server) APIURL() string { return s.URL + "/advisories" }

// SetArchive replaces the archive and changes its ETag.
func (s *Server) SetArchive(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.archive = b
	s.etag++
}

// SetMalware replaces the malware advisories.
func (s *Server) SetMalware(m ...Malware) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.malware = m
}

// Requests returns the requests that were received.
func (s *Server) Requests() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.requests)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, r)
	api := r.URL.Path == "/advisories"
	if api {
		s.APIRequests.Add(1)
	} else {
		s.ArchiveRequests.Add(1)
	}
	if s.Fail.Load() > 0 {
		s.Fail.Add(-1)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	switch {
	case api:
		s.list(w, r)
	case r.URL.Path == "/archive":
		etag := strconv.Quote(strconv.Itoa(s.etag))
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write(s.archive)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	if q := s.Quota.Load(); q == 0 {
		w.Header().Set("X-Ratelimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
		return
	} else if q > 0 {
		w.Header().Set("X-Ratelimit-Remaining", strconv.Itoa(int(s.Quota.Add(-1))))
	}
	q := r.URL.Query()
	since, err := time.Parse(time.RFC3339, strings.TrimPrefix(q.Get("modified"), ">="))
	if err != nil || q.Get("type") != "malware" || q.Get("sort") != "updated" || q.Get("direction") != "asc" {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	var list []Malware
	for _, m := range s.malware {
		if !m.Updated.Before(since) {
			list = append(list, m)
		}
	}
	slices.SortStableFunc(list, func(a, b Malware) int { return a.Updated.Compare(b.Updated) })
	from, _ := strconv.Atoi(q.Get("after"))
	from = min(from, len(list))
	to := min(from+s.PageSize, len(list))
	if to < len(list) {
		next := maps.Clone(q)
		next.Set("after", strconv.Itoa(to))
		w.Header().Set("Link", fmt.Sprintf(`<%s/advisories?%s>; rel="next"`, s.URL, next.Encode()))
	}
	items := make([]string, 0, to-from)
	for _, m := range list[from:to] {
		items = append(items, m.JSON())
	}
	_, _ = w.Write([]byte("[" + strings.Join(items, ",") + "]"))
}
