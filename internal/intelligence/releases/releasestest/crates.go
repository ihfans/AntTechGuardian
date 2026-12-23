// SPDX-License-Identifier: AGPL-3.0-or-later

package releasestest

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// CrateVersion is one published version of a crate.
type CrateVersion struct {
	Name, Version string
	Time          time.Time
	Yanked        bool
}

// DumpFile is one file of a dump archive.
type DumpFile struct{ Name, Content string }

// CratesDump serves a crates.io database dump archive with range requests,
// like static.crates.io.
type CratesDump struct {
	URL      string
	Requests atomic.Int64
	// Sent counts the body bytes.
	Sent atomic.Int64
	// BreakAfter, when positive, ends every response after this many body
	// bytes, as a broken connection does.
	BreakAfter atomic.Int64
	// Fail, when set, answers every request with this status.
	Fail atomic.Int64
	// OnRequest, if set, runs before each request is answered.
	OnRequest func(n int64)

	mu      sync.Mutex
	archive []byte
}

// NewCratesDump starts a server with a dump made at made that holds the
// given versions; it is closed with the test.
func NewCratesDump(t testing.TB, made time.Time, versions ...CrateVersion) *CratesDump {
	t.Helper()
	d := &CratesDump{}
	d.Set(t, CratesDumpFiles(made, versions...)...)
	srv := httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(srv.Close)
	d.URL = srv.URL + "/db-dump.zip"
	return d
}

// Set replaces the archive.
func (d *CratesDump) Set(t testing.TB, files ...DumpFile) {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, f := range files {
		fw, err := w.Create(f.Name)
		if err == nil {
			_, err = fw.Write([]byte(f.Content))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	d.SetArchive(buf.Bytes())
}

// Archive returns the archive that is served.
func (d *CratesDump) Archive() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return bytes.Clone(d.archive)
}

// SetArchive replaces the archive with raw bytes.
func (d *CratesDump) SetArchive(b []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.archive = b
}

func (d *CratesDump) serve(w http.ResponseWriter, r *http.Request) {
	n := d.Requests.Add(1)
	if d.OnRequest != nil {
		d.OnRequest(n)
	}
	if s := d.Fail.Load(); s != 0 {
		http.Error(w, "fail", int(s))
		return
	}
	b := d.Archive()
	w.Header().Set("ETag", fmt.Sprintf(`"%08x-%d"`, crc32.ChecksumIEEE(b), len(b)))
	http.ServeContent(&breakingWriter{ResponseWriter: w, d: d}, r, "db-dump.zip", time.Time{}, bytes.NewReader(b))
}

type breakingWriter struct {
	http.ResponseWriter
	d    *CratesDump
	sent int64
}

func (w *breakingWriter) Write(p []byte) (int, error) {
	limit := w.d.BreakAfter.Load()
	broken := limit > 0 && w.sent+int64(len(p)) > limit
	if broken {
		p = p[:limit-w.sent]
	}
	n, err := w.ResponseWriter.Write(p)
	w.sent += int64(n)
	w.d.Sent.Add(int64(n))
	if broken {
		_ = http.NewResponseController(w.ResponseWriter).Flush()
		panic(http.ErrAbortHandler)
	}
	return n, err
}

// CratesDumpFiles returns the files of a dump, with the same column names
// as the real one but only some of its columns. The free text columns hold
// quotes, commas and line breaks.
func CratesDumpFiles(made time.Time, versions ...CrateVersion) []DumpFile {
	ids := map[string]int{}
	crates := [][]string{{"created_at", "description", "id", "name", "readme"}}
	rows := [][]string{{"crate_id", "created_at", "description", "id", "num", "yanked"}}
	const ts = "2006-01-02 15:04:05.999999-07"
	for i, v := range versions {
		id, ok := ids[v.Name]
		if !ok {
			id = len(ids) + 1
			ids[v.Name] = id
			crates = append(crates, []string{v.Time.UTC().Format(ts), "synthetic, \"test\" crate", strconv.Itoa(id), v.Name, "# readme\n\n1,2,\"x\"\n"})
		}
		yanked := "f"
		if v.Yanked {
			yanked = "t"
		}
		rows = append(rows, []string{strconv.Itoa(id), v.Time.UTC().Format(ts), "line one\nline \"two\"", strconv.Itoa(i + 1), v.Version, yanked})
	}
	return []DumpFile{
		{"README.md", "synthetic dump for tests\n"},
		{"metadata.json", fmt.Sprintf("{\n  \"timestamp\": %q,\n  \"crates_io_commit\": \"0000\"\n}", made.UTC().Format(time.RFC3339Nano))},
		{"data/crates.csv", toCSV(crates)},
		{"data/versions.csv", toCSV(rows)},
	}
}

func toCSV(rows [][]string) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.WriteAll(rows)
	return buf.String()
}
