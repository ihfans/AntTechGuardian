// SPDX-License-Identifier: AGPL-3.0-or-later

package releases

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/releases/releasestest"
)

var t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func fastClient() *inet.Client {
	return inet.New(inet.Options{Backoff: time.Millisecond, Retries: 2})
}

func TestGoPages(t *testing.T) {
	idx := releasestest.NewGoIndex(t,
		releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: t0.Add(time.Hour)},
		releasestest.GoEntry{Path: "example.com/a", Version: "v0.0.0-20261201010000-abcdefabcdef", Time: t0.Add(2 * time.Hour)},
		releasestest.GoEntry{Path: "example.com/B", Version: "v2.1.0+incompatible", Time: t0.Add(3 * time.Hour)},
		releasestest.GoEntry{Path: "example.com/c", Version: "v0.1.0", Time: t0.Add(4 * time.Hour)},
	)
	g, err := NewGo(GoOptions{BaseURL: idx.URL, Client: fastClient(), PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cur, err := g.Start(ctx, t0)
	if err != nil {
		t.Fatal(err)
	}
	var got []Release
	pages := 0
	for {
		p, err := g.Next(ctx, cur)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		got = append(got, p.Releases...)
		cur = p.Next
		if p.Done {
			break
		}
		if pages > 10 {
			t.Fatal("no end")
		}
	}
	// The cursor is inclusive, so the last entry of a page comes again
	// at the start of the next one; storage keeps one row per version.
	seen := map[string]time.Time{}
	for _, r := range got {
		seen[r.Name+"@"+r.Version] = r.Published
	}
	want := map[string]time.Time{
		"example.com/a@v1.0.0":              t0.Add(time.Hour),
		"example.com/B@v2.1.0+incompatible": t0.Add(3 * time.Hour),
		"example.com/c@v0.1.0":              t0.Add(4 * time.Hour),
	}
	if len(seen) != len(want) {
		t.Fatalf("releases = %v, want %v (pseudo-versions left out)", seen, want)
	}
	for k, v := range want {
		if !seen[k].Equal(v) {
			t.Errorf("%s published %v, want %v", k, seen[k], v)
		}
	}
	if g.Scope() != "tagged" || g.Ecosystem() != "Go" || g.Name() != GoSourceName {
		t.Error("unexpected source identity")
	}
}

func TestGoFullPageOfOneTimestamp(t *testing.T) {
	idx := releasestest.NewGoIndex(t,
		releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: t0},
		releasestest.GoEntry{Path: "example.com/b", Version: "v1.0.0", Time: t0},
	)
	g, _ := NewGo(GoOptions{BaseURL: idx.URL, Client: fastClient(), PageSize: 2})
	cur, _ := g.Start(context.Background(), t0)
	if _, err := g.Next(context.Background(), cur); !errors.Is(err, ErrFeed) {
		t.Fatalf("err = %v, want ErrFeed (no progress possible)", err)
	}
}

func TestParseGoPageRejects(t *testing.T) {
	cases := map[string]string{
		"not json":       "{",
		"missing path":   `{"Version":"v1.0.0","Timestamp":"2026-12-01T00:00:00Z"}`,
		"bad time":       `{"Path":"a","Version":"v1.0.0","Timestamp":"yesterday"}`,
		"before since":   `{"Path":"a","Version":"v1.0.0","Timestamp":"2026-11-30T00:00:00Z"}`,
		"going back":     `{"Path":"a","Version":"v1.0.0","Timestamp":"2026-12-02T00:00:00Z"}` + "\n" + `{"Path":"b","Version":"v1.0.0","Timestamp":"2026-12-01T12:00:00Z"}`,
		"line too long":  `{"Path":"` + strings.Repeat("a", maxGoLine) + `"}`,
		"version absent": `{"Path":"a","Timestamp":"2026-12-01T00:00:00Z"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := parseGoPage(strings.NewReader(body), t0); !errors.Is(err, ErrFeed) {
				t.Fatalf("err = %v, want ErrFeed", err)
			}
		})
	}
}

func TestGoStatusErrors(t *testing.T) {
	idx := releasestest.NewGoIndex(t)
	idx.Fail.Store(http.StatusNotFound)
	g, _ := NewGo(GoOptions{BaseURL: idx.URL, Client: fastClient()})
	cur, _ := g.Start(context.Background(), t0)
	if _, err := g.Next(context.Background(), cur); !errors.Is(err, ErrNetwork) {
		t.Fatalf("404: err = %v, want ErrNetwork", err)
	}
	idx.Fail.Store(http.StatusServiceUnavailable)
	before := idx.Requests.Load()
	if _, err := g.Next(context.Background(), cur); !errors.Is(err, ErrNetwork) {
		t.Fatalf("503: err = %v, want ErrNetwork", err)
	}
	if n := idx.Requests.Load() - before; n != 3 {
		t.Errorf("503 tried %d times, want 3 (two retries)", n)
	}
}

func TestGoTruncatedBodyIsRetried(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			// Promise more than is sent: the client sees an early EOF.
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte(`{"Path":"example.com/a","Version":"v1.0.0","Timestamp":"2026-12-01T01:00:00Z"}` + "\n"))
			return
		}
		_, _ = w.Write([]byte(`{"Path":"example.com/a","Version":"v1.0.0","Timestamp":"2026-12-01T01:00:00Z"}` + "\n"))
	}))
	defer srv.Close()
	g, _ := NewGo(GoOptions{BaseURL: srv.URL, Client: fastClient()})
	cur, _ := g.Start(context.Background(), t0)
	p, err := g.Next(context.Background(), cur)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(p.Releases) != 1 || !p.Done {
		t.Fatalf("calls = %d, page = %+v", calls, p)
	}
}

func TestNewRefusesPlainHTTP(t *testing.T) {
	if _, err := NewGo(GoOptions{BaseURL: "http://index.example"}); err == nil {
		t.Error("Go: plain HTTP to a remote host accepted")
	}
	if _, err := NewPyPI(PyPIOptions{URL: "http://pypi.example/pypi"}); err == nil {
		t.Error("PyPI: plain HTTP to a remote host accepted")
	}
}

func pypiEvents() []releasestest.PyPIEvent {
	var ev []releasestest.PyPIEvent
	add := func(name, version, action string, h int) {
		ev = append(ev, releasestest.PyPIEvent{Name: name, Version: version, Action: action, Time: t0.Add(time.Duration(h) * time.Hour)})
	}
	add("Old_Package", "", "create", 1)
	add("Old_Package", "1.0", "new release", 1)
	add("Old_Package", "1.0", "add py3 file old_package-1.0-py3-none-any.whl", 1)
	add("Zope.Interface", "7.0.0RC1", "new release", 10)
	add("Zope.Interface", "7.0.0RC1", "add source file zope.interface-7.0.0rc1.tar.gz", 10)
	add("requests", "2.40.0", "new release", 20)
	add("requests", "2.39.0", "remove release", 21)
	add("legacy", "2004d", "new release", 30)
	return ev
}

func TestPyPIStartAndPages(t *testing.T) {
	srv := releasestest.NewPyPI(t, pypiEvents()...)
	srv.PageSize = 3
	p, err := NewPyPI(PyPIOptions{URL: srv.URL, Client: fastClient()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cur, err := p.Start(ctx, t0.Add(5*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// The first event at or after hour 5 is serial 4. The search may
	// start one event early (serial 3, read from cursor 2); the caller
	// drops releases older than its window.
	if cur != "2" {
		t.Fatalf("start cursor = %q, want 2", cur)
	}
	var got []Release
	for i := 0; ; i++ {
		page, err := p.Next(ctx, cur)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, page.Releases...)
		cur = page.Next
		if page.Done {
			break
		}
		if i > 10 {
			t.Fatal("no end")
		}
	}
	want := []Release{
		{Name: "zope-interface", Version: "7.0.0rc1", Published: t0.Add(10 * time.Hour)},
		{Name: "requests", Version: "2.40.0", Published: t0.Add(20 * time.Hour)},
		{Name: "legacy", Version: "2004d", Published: t0.Add(30 * time.Hour)},
	}
	if len(got) != len(want) {
		t.Fatalf("releases = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Version != want[i].Version || !got[i].Published.Equal(want[i].Published) {
			t.Errorf("release %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if cur != "8" {
		t.Errorf("final cursor = %q, want 8", cur)
	}
}

func TestPyPIStartBeforeEverything(t *testing.T) {
	srv := releasestest.NewPyPI(t, pypiEvents()...)
	p, _ := NewPyPI(PyPIOptions{URL: srv.URL, Client: fastClient()})
	cur, err := p.Start(context.Background(), t0.Add(-time.Hour))
	if err != nil || cur != "0" {
		t.Fatalf("cursor = %q, err = %v; want 0", cur, err)
	}
	cur, err = p.Start(context.Background(), t0.Add(100*time.Hour))
	if err != nil || cur != "7" {
		// Nothing is that new: the search ends just before the last
		// serial, and reading from there yields no new release.
		t.Fatalf("cursor = %q, err = %v; want 7", cur, err)
	}
}

const rowsHead = `<?xml version='1.0'?><methodResponse><params><param><value><array><data>`
const rowsTail = `</data></array></value></param></params></methodResponse>`

func row(fields ...string) string {
	return `<value><array><data>` + strings.Join(fields, "") + `</data></array></value>`
}

func TestReadRows(t *testing.T) {
	doc := rowsHead +
		row(`<value><string>a</string></value>`, `<value><nil/></value>`, `<value><int>1797000000</int></value>`, `<value><string>create</string></value>`, `<value><int>5</int></value>`) +
		row(`<value><string>a</string></value>`, `<value><string>1.0</string></value>`, `<value><i4>1797000001</i4></value>`, `<value><string>new release</string></value>`, `<value><int>6</int></value>`) +
		rowsTail
	rs, err := readRows(strings.NewReader(doc), 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.events) != 2 || rs.events[0].version != "" || rs.events[1].version != "1.0" || rs.events[1].serial != 6 ||
		!rs.events[1].ts.Equal(time.Unix(1797000001, 0)) {
		t.Fatalf("events = %+v", rs.events)
	}
	// A probe stops after the first row.
	rs, err = readRows(strings.NewReader(doc[:len(doc)-40]), 1, false)
	if err != nil || len(rs.events) != 1 {
		t.Fatalf("probe: %+v, %v", rs, err)
	}
}

func TestReadRowsRejects(t *testing.T) {
	good := []string{`<value><string>a</string></value>`, `<value><string>1.0</string></value>`, `<value><int>1797000000</int></value>`, `<value><string>new release</string></value>`, `<value><int>6</int></value>`}
	mut := func(i int, v string) string {
		f := append([]string(nil), good...)
		f[i] = v
		return rowsHead + row(f...) + rowsTail
	}
	cases := map[string]string{
		"fault":          `<?xml version='1.0'?><methodResponse><fault><value><struct><member><name>faultString</name><value><string>boom</string></value></member></struct></value></fault></methodResponse>`,
		"four fields":    rowsHead + row(good[:4]...) + rowsTail,
		"name not str":   mut(0, `<value><int>1</int></value>`),
		"name nil":       mut(0, `<value><nil/></value>`),
		"time not int":   mut(2, `<value><string>now</string></value>`),
		"negative time":  mut(2, `<value><int>-1</int></value>`),
		"serial not int": mut(4, `<value><string>6</string></value>`),
		"empty name":     mut(0, `<value><string></string></value>`),
		"nested element": mut(0, `<value><string><b>x</b></string></value>`),
		"long value":     mut(0, `<value><string>`+strings.Repeat("a", 5000)+`</string></value>`),
		"bad xml":        rowsHead + `<value><array><data><value><string>a</value>` + rowsTail,
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := readRows(strings.NewReader(doc), 10, false)
			if !errors.Is(err, ErrFeed) {
				t.Fatalf("err = %v, want ErrFeed", err)
			}
		})
	}
}

func TestReadRowsTruncatedIsTransient(t *testing.T) {
	doc := rowsHead + `<value><array><data><value><string>a</string></value>`
	_, err := readRows(strings.NewReader(doc), 10, false)
	if err == nil || errors.Is(err, ErrFeed) {
		t.Fatalf("err = %v, want a retryable error", err)
	}
}

func TestReadRowsSizeLimit(t *testing.T) {
	doc := rowsHead + strings.Repeat(row(`<value><string>a</string></value>`, `<value><string>1</string></value>`, `<value><int>1</int></value>`, `<value><string>x</string></value>`, `<value><int>1</int></value>`), 100) + rowsTail
	_, err := readRows(&capReader{r: strings.NewReader(doc), n: 1000}, 1000, false)
	if !errors.Is(err, ErrFeed) {
		t.Fatalf("err = %v, want ErrFeed (too large)", err)
	}
	_, err = readRows(strings.NewReader(doc), 10, false)
	if !errors.Is(err, ErrFeed) {
		t.Fatalf("err = %v, want ErrFeed (too many rows)", err)
	}
}

func TestPyPISerialsMustGrow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(rowsHead +
			row(`<value><string>a</string></value>`, `<value><string>1</string></value>`, `<value><int>1797000000</int></value>`, `<value><string>new release</string></value>`, `<value><int>9</int></value>`) +
			row(`<value><string>b</string></value>`, `<value><string>1</string></value>`, `<value><int>1797000000</int></value>`, `<value><string>new release</string></value>`, `<value><int>9</int></value>`) +
			rowsTail))
	}))
	defer srv.Close()
	p, _ := NewPyPI(PyPIOptions{URL: srv.URL, Client: fastClient()})
	if _, err := p.Next(context.Background(), "5"); !errors.Is(err, ErrFeed) {
		t.Fatalf("err = %v, want ErrFeed", err)
	}
	if _, err := p.Next(context.Background(), "x"); err == nil {
		t.Fatal("invalid cursor accepted")
	}
}

func FuzzParseGoPage(f *testing.F) {
	f.Add([]byte(`{"Path":"example.com/a","Version":"v1.0.0","Timestamp":"2026-12-01T01:00:00Z"}` + "\n"))
	f.Add([]byte(`{"Path":"a","Version":"v0.0.0-20261201010000-abcdefabcdef","Timestamp":"2026-12-01T01:00:00.5Z"}`))
	f.Add([]byte("\n\n{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, n, err := parseGoPage(strings.NewReader(string(data)), t0)
		if err != nil {
			return
		}
		if len(p.Releases) > n {
			t.Fatalf("%d releases from %d entries", len(p.Releases), n)
		}
		for _, r := range p.Releases {
			if r.Name == "" || r.Version == "" || r.Published.Before(t0) {
				t.Fatalf("invalid release %+v", r)
			}
		}
	})
}

func FuzzReadRows(f *testing.F) {
	f.Add([]byte(rowsHead + row(`<value><string>a</string></value>`, `<value><nil/></value>`, `<value><int>1</int></value>`, `<value><string>create</string></value>`, `<value><int>5</int></value>`) + rowsTail))
	f.Add([]byte(`<?xml version='1.0'?><methodResponse><params><param><value><int>45605521</int></value></param></params></methodResponse>`))
	f.Add([]byte(`<methodResponse><fault></fault></methodResponse>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		rs, err := readRows(&capReader{r: strings.NewReader(string(data)), n: 1 << 20}, 1000, false)
		if err != nil {
			return
		}
		for _, e := range rs.events {
			if e.name == "" || e.serial < 0 {
				t.Fatalf("invalid event %+v", e)
			}
		}
		_, _ = readRows(strings.NewReader(string(data)), 1, true)
	})
}
