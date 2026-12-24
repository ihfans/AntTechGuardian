// SPDX-License-Identifier: AGPL-3.0-or-later

package ghsa

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/ghsa/ghsatest"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
)

var (
	commitTime = time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	now        = time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC)
)

func testProvider(t *testing.T, archive, api string, lim Limits) *Provider {
	t.Helper()
	dir := t.TempDir()
	p, err := New(Options{
		ArchiveURL: archive, APIURL: api, UserAgent: "antguard/test", Limits: lim,
		Retries: 1, Backoff: time.Millisecond, TempDir: dir, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if left, _ := os.ReadDir(dir); len(left) > 0 {
			t.Errorf("temporary files left behind: %v", left)
		}
	})
	return p
}

func fetchReviewed(p *Provider, etag string) (*ReviewedResult, []*domain.Advisory, []string, error) {
	var got []*domain.Advisory
	var rejected []string
	res, err := p.FetchReviewed(context.Background(), etag, nil,
		func(n *osv.Normalized) error { got = append(got, n.Advisory); return nil },
		func(id string, _ error) { rejected = append(rejected, id) })
	return res, got, rejected, err
}

func TestNewRefusesPlainHTTP(t *testing.T) {
	for _, o := range []Options{{ArchiveURL: "http://example.invalid/a"}, {APIURL: "http://example.invalid/a"}} {
		if _, err := New(o); err == nil {
			t.Errorf("New(%+v) accepted a URL without HTTPS", o)
		}
	}
}

func TestFetchReviewed(t *testing.T) {
	wrong := ghsatest.Reviewed(ghsatest.ID(2), "npm", "x", "1.0.0", "")
	wrong.Data = strings.ReplaceAll(wrong.Data, ghsatest.ID(2), ghsatest.ID(3))
	s := ghsatest.NewServer(t, ghsatest.Archive(t, commitTime,
		ghsatest.Entry{Name: "advisory-database-main/README.md", Data: "text"},
		ghsatest.Entry{Name: "advisory-database-main/link", Data: "/etc/passwd", Type: tar.TypeSymlink},
		ghsatest.Reviewed(ghsatest.ID(0), "GitHub Actions", "Example/action", "1.2", `"aliases":["CVE-0000-0001"],`),
		ghsatest.Reviewed(ghsatest.ID(1), "npm", "antguard-fixture", "1.0.0", `"withdrawn":"2026-01-02T00:00:00Z",`),
		wrong,
		ghsatest.Entry{Name: "advisory-database-main/advisories/unreviewed/2026/01/x/x.json", Data: "not read"},
		ghsatest.Entry{Name: "advisory-database-main/advisories/new-kind/x.json", Data: "not read"},
	))
	p := testProvider(t, s.ArchiveURL(), s.APIURL(), Limits{})
	res, got, rejected, err := fetchReviewed(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Commit != ghsatest.Commit || !res.CommitTime.Equal(commitTime) || res.ETag != `"1"` || res.Records != 3 ||
		res.Delivered != 2 || res.Rejected != 1 || res.Withdrawn != 1 || res.Unreviewed != 1 || res.Unknown != 1 {
		t.Errorf("result = %+v", res)
	}
	if len(rejected) != 1 || rejected[0] != ghsatest.ID(2) {
		t.Errorf("rejected = %v", rejected)
	}
	a := got[0]
	if a.Provenance.Source != "ghsa" || !a.Provenance.FetchedAt.Equal(now) || a.DataLicense != License ||
		a.Affected[0].Ecosystem != domain.EcosystemGitHubActions || a.Affected[0].Name != "Example/action" ||
		a.Provenance.URL != "https://github.com/github/advisory-database/blob/"+ghsatest.Commit+
			"/advisories/github-reviewed/2026/01/"+ghsatest.ID(0)+"/"+ghsatest.ID(0)+".json" {
		t.Errorf("advisory = %+v", a)
	}
	r := s.Requests()[0]
	if r.UserAgent() != "antguard/test" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
		t.Errorf("request sent %v %v", r.URL, r.Header)
	}

	res, got, _, err = fetchReviewed(p, res.ETag)
	if err != nil || !res.NotModified || len(got) != 0 {
		t.Errorf("unchanged: %+v, %d records, %v", res, len(got), err)
	}
}

func TestFetchReviewedInvalid(t *testing.T) {
	good := ghsatest.Reviewed(ghsatest.ID(0), "npm", "x", "1.0.0", "")
	at := func(name string) ghsatest.Entry { return ghsatest.Entry{Name: name, Data: good.Data} }
	archive := ghsatest.Archive(t, commitTime, good)
	badCRC := bytes.Clone(archive)
	badCRC[len(badCRC)-8] ^= 0xff
	reviewed := "advisory-database-main/advisories/github-reviewed/2026/01/"
	link := good
	link.Type, link.Data = tar.TypeSymlink, "/etc/passwd"
	for name, c := range map[string]struct {
		data []byte
		lim  Limits
	}{
		"not gzip":          {[]byte("<html>"), Limits{}},
		"empty":             {nil, Limits{}},
		"truncated":         {archive[:len(archive)/2], Limits{}},
		"no trailer":        {archive[:len(archive)-8], Limits{}},
		"checksum":          {badCRC, Limits{}},
		"no advisories":     {ghsatest.Archive(t, commitTime), Limits{}},
		"future commit":     {ghsatest.Archive(t, now.Add(2*time.Hour), good), Limits{}},
		"traversal":         {ghsatest.Archive(t, commitTime, good, at("advisory-database-main/../../evil.json")), Limits{}},
		"absolute":          {ghsatest.Archive(t, commitTime, good, at("/etc/evil.json")), Limits{}},
		"backslash":         {ghsatest.Archive(t, commitTime, good, at(`advisory-database-main\..\evil.json`)), Limits{}},
		"second root":       {ghsatest.Archive(t, commitTime, good, at("other/advisories/x.json")), Limits{}},
		"new layout":        {ghsatest.Archive(t, commitTime, good, at(reviewed+ghsatest.ID(1)+".json")), Limits{}},
		"directory differs": {ghsatest.Archive(t, commitTime, at(reviewed+ghsatest.ID(1)+"/"+ghsatest.ID(0)+".json")), Limits{}},
		"symlink advisory":  {ghsatest.Archive(t, commitTime, link), Limits{}},
		"download size":     {archive, Limits{MaxDownload: 100}},
		"total size":        {archive, Limits{MaxTotal: 1024}},
		"entry size":        {archive, Limits{MaxEntry: 10}},
		"entry count":       {archive, Limits{MaxEntries: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			s := ghsatest.NewServer(t, c.data)
			_, _, _, err := fetchReviewed(testProvider(t, s.ArchiveURL(), s.APIURL(), c.lim), "")
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("err = %v, want ErrInvalid", err)
			}
			if n := s.ArchiveRequests.Load(); n != 1 {
				t.Errorf("%d requests: invalid data must not be retried", n)
			}
		})
	}
}

func TestFetchReviewedNetwork(t *testing.T) {
	s := ghsatest.NewServer(t, ghsatest.Archive(t, commitTime, ghsatest.Reviewed(ghsatest.ID(0), "npm", "x", "1.0.0", "")))
	p := testProvider(t, s.ArchiveURL(), s.APIURL(), Limits{})
	s.Fail.Store(1)
	if _, got, _, err := fetchReviewed(p, ""); err != nil || len(got) != 1 {
		t.Errorf("one failure: %v, %d records", err, len(got))
	}
	s.Fail.Store(10)
	if _, _, _, err := fetchReviewed(p, ""); !errors.Is(err, inet.ErrNetwork) {
		t.Errorf("err = %v, want ErrNetwork", err)
	}
	s.Fail.Store(0)

	// A redirect to another host is refused before that host is asked.
	redirect := httptest.NewServer(http.RedirectHandler(s.ArchiveURL(), http.StatusFound))
	defer redirect.Close()
	before := s.ArchiveRequests.Load()
	if _, _, _, err := fetchReviewed(testProvider(t, redirect.URL, s.APIURL(), Limits{}), ""); err == nil {
		t.Error("followed a redirect to another host")
	}
	if s.ArchiveRequests.Load() != before {
		t.Error("the other host was asked")
	}
}

func malware(n int, updated time.Time) ghsatest.Malware {
	return ghsatest.Malware{
		ID: ghsatest.ID(n), Updated: updated, Ecosystem: "npm",
		Package: fmt.Sprintf("antguard-evil-%d", n), Range: ">= 0", MAL: fmt.Sprintf("MAL-0000-000%d", n+1),
	}
}

func fetchMalware(p *Provider, since time.Time) (*MalwareResult, []*domain.Advisory, error) {
	var got []*domain.Advisory
	res, err := p.FetchMalware(context.Background(), since,
		func(n *osv.Normalized) error { got = append(got, n.Advisory); return nil }, nil)
	return res, got, err
}

func TestFetchMalware(t *testing.T) {
	t0 := now.Add(-10 * time.Hour)
	s := ghsatest.NewServer(t, nil, malware(0, t0.Add(-time.Hour)), malware(1, t0), malware(2, t0.Add(time.Hour)),
		malware(3, t0.Add(2*time.Hour)), malware(4, t0.Add(3*time.Hour)))
	p := testProvider(t, s.ArchiveURL(), s.APIURL(), Limits{})

	res, got, err := fetchMalware(p, t0)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Complete || res.Requests != 2 || len(got) != 4 || !res.Reached.Equal(now) || !res.Newest.Equal(t0.Add(3*time.Hour)) {
		t.Errorf("result = %+v, %d records", res, len(got))
	}
	for _, r := range s.Requests() {
		if r.Header.Get("Authorization") != "" || r.UserAgent() != "antguard/test" {
			t.Errorf("headers = %v", r.Header)
		}
	}

	// The quota ends the fetch after the first page: what was read is
	// complete up to its last change, whatever way the end is noticed.
	limited := testProvider(t, s.ArchiveURL(), s.APIURL(), Limits{MaxRequests: 1})
	for _, c := range []struct {
		name  string
		quota int32
		p     *Provider
	}{{"announced by the server", 1, p}, {"own request limit", -1, limited}} {
		s.Quota.Store(c.quota)
		res, got, err = fetchMalware(c.p, t0)
		if err != nil || res.Complete || len(got) != 2 || !res.Reached.Equal(t0.Add(time.Hour)) {
			t.Errorf("%s: %+v, %d records, %v", c.name, res, len(got), err)
		}
	}
	s.Quota.Store(0)
	if _, _, err := fetchMalware(p, t0); !errors.Is(err, ErrRateLimited) {
		t.Errorf("err = %v, want ErrRateLimited", err)
	}

	// Nothing changed: complete, without a newest change.
	s.Quota.Store(-1)
	if res, got, err := fetchMalware(p, now); err != nil || !res.Complete || len(got) != 0 || !res.Newest.IsZero() {
		t.Errorf("empty: %+v, %d, %v", res, len(got), err)
	}
}

func TestFetchMalwareInvalid(t *testing.T) {
	reply := func(link, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			if link != "" {
				w.Header().Set("Link", "<"+link+`>; rel="next"`)
			}
			_, _ = w.Write([]byte(body))
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"not json":          reply("", "<html>"),
		"object":            reply("", `{"message":"x"}`),
		"large page":        reply("", "["+strings.Repeat(" ", 2000)+"]"),
		"foreign next page": reply("https://example.invalid/advisories?after=1", "[]"),
		"other list": func(w http.ResponseWriter, r *http.Request) {
			reply("http://"+r.Host+"/user/repos", "[]")(w, r)
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()
			_, _, err := fetchMalware(testProvider(t, srv.URL, srv.URL+"/advisories", Limits{MaxPage: 1000}), now)
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestNormalizeMalware(t *testing.T) {
	m := malware(0, now)
	m.Ecosystem = "pip"
	n, id, err := NormalizeMalware([]byte(m.JSON()), osv.Provenance{URL: "https://example.invalid", FetchedAt: now})
	if err != nil || id != m.ID {
		t.Fatal(id, err)
	}
	a := n.Advisory
	if !a.IsMalicious() || !reflect.DeepEqual(a.Aliases, []domain.AdvisoryID{"MAL-0000-0001"}) || a.Provenance.Source != "ghsa-malware" ||
		a.Affected[0].Ecosystem != domain.EcosystemPyPI || len(a.Severity) != 0 || len(a.CWEs) != 1 || len(n.Notes) != 0 {
		t.Errorf("advisory = %+v notes %v", a, n.Notes)
	}

	// Without the link GitHub still says it is malware.
	prov := osv.Provenance{URL: "https://example.invalid", FetchedAt: now}
	m.MAL = ""
	n, _, err = NormalizeMalware([]byte(m.JSON()), prov)
	if err != nil || !n.Advisory.IsMalicious() || len(n.Advisory.Aliases) != 0 {
		t.Errorf("without MAL: %+v, %v", n, err)
	}
	// A range that is not understood covers every version and is noted.
	m.Range = "~> 1.0"
	n, _, err = NormalizeMalware([]byte(m.JSON()), prov)
	if err != nil || len(n.Notes) != 1 || n.Advisory.Affected[0].Ranges[0].Events[0].Introduced != "0" {
		t.Errorf("unknown range: %+v, %v", n, err)
	}

	good := m.JSON()
	for name, bad := range map[string]string{
		"json":     "{",
		"id":       strings.ReplaceAll(good, m.ID, "nonsense id"),
		"other id": strings.ReplaceAll(good, m.ID, "CVE-0000-0001"),
		"type":     strings.Replace(good, `"malware"`, `"reviewed"`, 1),
	} {
		if n, _, err := NormalizeMalware([]byte(bad), prov); err == nil {
			t.Errorf("%s: accepted as %+v", name, n.Advisory)
		}
	}
}

func TestParseRange(t *testing.T) {
	type ev = domain.RangeEvent
	every := []ev{{Introduced: "0"}}
	for in, want := range map[string]struct {
		versions []string
		events   []ev
		noted    bool
	}{
		"= 1.0.0":         {versions: []string{"1.0.0"}},
		">= 0":            {events: every},
		"< 2.0":           {events: []ev{{Introduced: "0"}, {Fixed: "2.0"}}},
		"<= 2.0":          {events: []ev{{Introduced: "0"}, {LastAffected: "2.0"}}},
		">= 1.0, < 2.0":   {events: []ev{{Introduced: "1.0"}, {Fixed: "2.0"}}},
		"> 1.0, <= 2.0":   {events: []ev{{Introduced: "1.0"}, {LastAffected: "2.0"}}, noted: true},
		"":                {events: every, noted: true},
		"1.0":             {events: every, noted: true},
		"= 1.0, = 2.0":    {events: every, noted: true},
		"< 1.0, < 2.0":    {events: every, noted: true},
		">= 1.0 || < 2.0": {events: every, noted: true},
		"!= 1.0":          {events: every, noted: true},
		"> 1.0, nonsense": {events: every, noted: true},
	} {
		versions, ranges, problem := parseRange(in)
		var events []ev
		if len(ranges) == 1 {
			events = ranges[0].Events
		}
		if !reflect.DeepEqual(versions, want.versions) || !reflect.DeepEqual(events, want.events) || (problem != "") != want.noted {
			t.Errorf("parseRange(%q) = %v %+v %q", in, versions, events, problem)
		}
	}
}

func FuzzReadArchive(f *testing.F) {
	good := ghsatest.Reviewed(ghsatest.ID(0), "npm", "x", "1.0.0", "")
	f.Add(ghsatest.Archive(f, commitTime, good))
	f.Add(ghsatest.Archive(f, commitTime, good, ghsatest.Entry{Name: "advisory-database-main/../x"}))
	f.Fuzz(func(t *testing.T, data []byte) {
		started := false
		_ = readArchive(t.Context(), bytes.NewReader(data), Limits{MaxTotal: 1 << 20, MaxEntries: 1000},
			func(archiveHead) error { started = true; return nil },
			func(e archiveEntry) error {
				if !started || strings.HasPrefix(e.path, "../") || strings.Contains(e.path, "/../") || strings.HasPrefix(e.path, "/") {
					t.Errorf("entry %q (started %v)", e.path, started)
				}
				if e.kind == entryReviewed && domain.AdvisoryID(e.id).Kind() != domain.IDKindGHSA {
					t.Errorf("reviewed entry with the ID %q", e.id)
				}
				return nil
			})
	})
}

func FuzzNormalizeMalware(f *testing.F) {
	f.Add([]byte(malware(0, now).JSON()))
	f.Add([]byte(`{"ghsa_id":"GHSA-2222-2222-2222","type":"malware","vulnerabilities":[{}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		n, _, err := NormalizeMalware(data, osv.Provenance{URL: "https://example.invalid", FetchedAt: now})
		if err != nil {
			return
		}
		if err := n.Advisory.Validate(); err != nil {
			t.Errorf("accepted an invalid advisory: %v", err)
		}
		if !n.Advisory.IsMalicious() || !json.Valid(n.Raw) {
			t.Errorf("advisory = %+v", n.Advisory)
		}
	})
}

func FuzzParseRange(f *testing.F) {
	for _, s := range []string{"= 1.0", ">= 1.0, < 2.0", "> 1, <= 2", "", ","} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		versions, ranges, _ := parseRange(s)
		if len(versions)+len(ranges) != 1 {
			t.Errorf("parseRange(%q) covers nothing or is ambiguous: %v %v", s, versions, ranges)
		}
		for _, r := range ranges {
			if len(r.Events) == 0 || r.Events[0].Introduced == "" {
				t.Errorf("parseRange(%q) = %+v", s, r)
			}
		}
	})
}
