// SPDX-License-Identifier: AGPL-3.0-or-later

// Package releasestest provides local stand-ins for the Go module index,
// the PyPI XML-RPC changelog and the crates.io database dump, for tests
// only. Package names are synthetic.
package releasestest

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// GoEntry is one module index entry.
type GoEntry struct {
	Path, Version string
	Time          time.Time
}

// GoIndex serves /index like index.golang.org: entries at or after since,
// in time order, at most limit of them.
type GoIndex struct {
	URL      string
	Requests atomic.Int64
	mu       sync.Mutex
	entries  []GoEntry
	// Fail, when set, answers every request with this status.
	Fail atomic.Int64
}

// NewGoIndex starts a fake index; it is closed with the test.
func NewGoIndex(t testing.TB, entries ...GoEntry) *GoIndex {
	t.Helper()
	g := &GoIndex{}
	g.Add(entries...)
	srv := httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(srv.Close)
	g.URL = srv.URL
	return g
}

// Add appends entries; the index keeps them in time order.
func (g *GoIndex) Add(entries ...GoEntry) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.entries = append(g.entries, entries...)
	sort.SliceStable(g.entries, func(i, j int) bool { return g.entries[i].Time.Before(g.entries[j].Time) })
}

func (g *GoIndex) serve(w http.ResponseWriter, r *http.Request) {
	g.Requests.Add(1)
	if s := g.Fail.Load(); s != 0 {
		http.Error(w, "fail", int(s))
		return
	}
	if r.URL.Path != "/index" {
		http.NotFound(w, r)
		return
	}
	since, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get("since"))
	if err != nil {
		http.Error(w, "bad since", http.StatusBadRequest)
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || limit <= 0 {
		limit = 2000
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, e := range g.entries {
		if e.Time.Before(since) {
			continue
		}
		if n == limit {
			break
		}
		fmt.Fprintf(w, "{\"Path\":%q,\"Version\":%q,\"Timestamp\":%q}\n", e.Path, e.Version, e.Time.UTC().Format(time.RFC3339Nano))
		n++
	}
}

// PyPIEvent is one changelog event.
type PyPIEvent struct {
	Name, Version, Action string
	Time                  time.Time
}

// PyPI serves the XML-RPC methods changelog_last_serial and
// changelog_since_serial. Event serials are 1, 2, 3, ... in the order
// added; a response carries at most PageSize events.
type PyPI struct {
	URL      string
	PageSize int
	Requests atomic.Int64
	mu       sync.Mutex
	events   []PyPIEvent
}

// NewPyPI starts a fake PyPI; it is closed with the test.
func NewPyPI(t testing.TB, events ...PyPIEvent) *PyPI {
	t.Helper()
	p := &PyPI{PageSize: 50000}
	p.Add(events...)
	srv := httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(srv.Close)
	p.URL = srv.URL + "/pypi"
	return p
}

// Add appends events with the next serials.
func (p *PyPI) Add(events ...PyPIEvent) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, events...)
}

var intArg = regexp.MustCompile(`<int>(\d+)</int>`)

func (p *PyPI) serve(w http.ResponseWriter, r *http.Request) {
	p.Requests.Add(1)
	if r.Method != http.MethodPost {
		http.Error(w, "post only", http.StatusMethodNotAllowed)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	call := string(body)
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "text/xml")
	switch {
	case strings.Contains(call, "<methodName>changelog_last_serial</methodName>"):
		fmt.Fprintf(w, `<?xml version='1.0'?><methodResponse><params><param><value><int>%d</int></value></param></params></methodResponse>`, len(p.events))
	case strings.Contains(call, "<methodName>changelog_since_serial</methodName>"):
		m := intArg.FindStringSubmatch(call)
		if m == nil {
			http.Error(w, "no serial", http.StatusBadRequest)
			return
		}
		since, _ := strconv.Atoi(m[1])
		_, _ = io.WriteString(w, `<?xml version='1.0'?><methodResponse><params><param><value><array><data>`+"\n")
		for i := since; i < len(p.events) && i < since+p.PageSize; i++ {
			e := p.events[i]
			ver := "<string>" + e.Version + "</string>"
			if e.Version == "" {
				ver = "<nil/>"
			}
			fmt.Fprintf(w, "<value><array><data>\n<value><string>%s</string></value>\n<value>%s</value>\n<value><int>%d</int></value>\n<value><string>%s</string></value>\n<value><int>%d</int></value>\n</data></array></value>\n",
				e.Name, ver, e.Time.Unix(), e.Action, i+1)
		}
		_, _ = io.WriteString(w, `</data></array></value></param></params></methodResponse>`)
	default:
		_, _ = io.WriteString(w, `<?xml version='1.0'?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>-32601</int></value></member><member><name>faultString</name><value><string>unknown method</string></value></member></struct></value></fault></methodResponse>`)
	}
}
