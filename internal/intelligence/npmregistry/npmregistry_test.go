// SPDX-License-Identifier: AGPL-3.0-or-later

package npmregistry

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
)

const isOdd = `{"_id":"is-odd","name":"is-odd","versions":{"3.0.1":{"name":"other","time":{"3.0.1":"x"},"a":[1,{"b":[]}]}},
"time":{"created":"2015-02-24T05:53:13.392Z","modified":"2026-04-14T14:26:11.557Z","3.0.1":"2018-05-31T20:04:53.306Z","0.0.1":"never","0.0.2":"1970-01-01T00:00:00Z"},"readme":"text"}`

func newClient(url string) *Client {
	return New(inet.New(inet.Options{HTTP: inet.NewSameHostClient(), Retries: 1, Backoff: time.Millisecond}), url)
}

func zip(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func TestTimes(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(zip(strings.ReplaceAll(isOdd, "is-odd", "@acme/is-odd")))
	}))
	defer srv.Close()
	times, err := newClient(srv.URL).Times(t.Context(), "@acme/is-odd")
	if err != nil {
		t.Fatal(err)
	}
	if got.URL.EscapedPath() != "/@acme%2Fis-odd" || got.URL.RawQuery != "" || got.Header.Get("Authorization")+got.Header.Get("Cookie")+got.Header.Get("Referer") != "" {
		t.Errorf("request = %s %v", got.URL, got.Header)
	}
	if want := time.Date(2018, 5, 31, 20, 4, 53, 306e6, time.UTC); !times["3.0.1"].Equal(want) || len(times) != 3 {
		t.Errorf("times = %v", times)
	}
	for _, v := range []string{"0.0.1", "0.0.2"} { // stated, but not usable
		if at, ok := times[v]; !ok || !at.IsZero() {
			t.Errorf("%s = %v, %v", v, at, ok)
		}
	}
}

func TestTimesErrors(t *testing.T) {
	truncated := zip(isOdd)[:60]
	for _, tt := range []struct {
		name     string
		status   int
		encoding string
		body     []byte
		want     error
		requests int32
	}{
		{"unknown package", 404, "", []byte(`{"error":"Not found"}`), ErrNotFound, 1},
		{"refused", 403, "", nil, inet.ErrNetwork, 1},
		{"unavailable", 503, "", nil, inet.ErrNetwork, 2},
		{"truncated", 200, "gzip", truncated, inet.ErrNetwork, 2},
		{"cut JSON", 200, "", []byte(isOdd[:200]), inet.ErrNetwork, 2},
		{"another package", 200, "", []byte(strings.Replace(isOdd, `"name":"is-odd"`, `"name":"is-even"`, 1)), ErrInvalid, 1},
		{"no times", 200, "", []byte(`{"name":"is-odd"}`), ErrInvalid, 1},
		{"no name", 200, "", []byte(`{"time":{}}`), ErrInvalid, 1},
		{"times twice", 200, "", []byte(`{"name":"is-odd","time":{},"time":{}}`), ErrInvalid, 1},
		{"version twice", 200, "", []byte(`{"name":"is-odd","time":{"1.0.0":"a","1.0.0":"b"}}`), ErrInvalid, 1},
		{"no text", 200, "", []byte(`{"name":"is-odd","time":{"1.0.0":1}}`), ErrInvalid, 1},
		{"more text", 200, "", []byte(isOdd + "{}"), ErrInvalid, 1},
		{"HTML", 200, "", []byte("<html>"), ErrInvalid, 1},
		{"deep", 200, "", []byte(`{"a":` + strings.Repeat("[", 100)), ErrInvalid, 1},
		{"encoding", 200, "br", []byte(isOdd), ErrInvalid, 1},
		{"bomb", 200, "gzip", zip(`{"name":"is-odd","a":[` + strings.Repeat("1,", 1<<19)), ErrTooLarge, 1},
		{"large", 200, "", []byte(`{"name":"is-odd","a":"` + strings.Repeat("a", 1<<16)), ErrTooLarge, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				n.Add(1)
				if tt.encoding != "" {
					w.Header().Set("Content-Encoding", tt.encoding)
				}
				w.WriteHeader(tt.status)
				_, _ = w.Write(tt.body)
			}))
			defer srv.Close()
			c := newClient(srv.URL)
			c.maxWire, c.maxDocument = 1<<15, 1<<18
			times, err := c.Times(t.Context(), "is-odd")
			if !errors.Is(err, tt.want) || times != nil || n.Load() != tt.requests {
				t.Errorf("%v, %v after %d requests; want %v after %d", times, err, n.Load(), tt.want, tt.requests)
			}
		})
	}
}

// TestNamesCannotSelectAnotherEndpoint: a hostile lockfile decides the name.
func TestNamesCannotSelectAnotherEndpoint(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n.Add(1) }))
	defer srv.Close()
	for _, name := range []string{
		"", ".", "..", "a/b", "@a", "@a/", "@a/b/c", "@../x", "a?b", "a#b", "a b", "a%2fb", "a\nb", "-/npm/v1/user", "é", strings.Repeat("a", 215),
	} {
		if _, err := newClient(srv.URL).Times(t.Context(), name); !errors.Is(err, ErrName) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if n.Load() != 0 {
		t.Errorf("%d requests", n.Load())
	}
}

func TestRedirectToAnotherHost(t *testing.T) {
	var n atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL+"/is-odd", http.StatusFound))
	defer srv.Close()
	if _, err := newClient(srv.URL).Times(t.Context(), "is-odd"); !errors.Is(err, inet.ErrNetwork) || n.Load() != 0 {
		t.Errorf("%v, %d requests at the other host", err, n.Load())
	}
}

// TestTotalSize: the limit holds for all responses together.
func TestTotalSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(isOdd)) }))
	defer srv.Close()
	c := newClient(srv.URL)
	c.maxTotal = int64(len(isOdd)) * 3 / 2
	if _, err := c.Times(t.Context(), "is-odd"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Times(t.Context(), "is-odd"); !errors.Is(err, ErrTooLarge) {
		t.Errorf("second: %v", err)
	}
}

func FuzzParseTimes(f *testing.F) {
	for _, s := range []string{isOdd, `{}`, `{"name":"is-odd","time":{"unpublished":{"time":"x","versions":["1"]}}}`, `[`, `{"time":[]}`, isOdd[:150]} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		times, err := parseTimes(bytes.NewReader(data), "is-odd")
		if (err == nil) != (times != nil) {
			t.Fatalf("%v, %v", times, err)
		}
		for v, at := range times {
			if v == "modified" || !at.IsZero() && at.Year() < 2009 {
				t.Errorf("%q: %v", v, at)
			}
		}
	})
}
