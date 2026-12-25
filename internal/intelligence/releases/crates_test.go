// SPDX-License-Identifier: AGPL-3.0-or-later

package releases

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/releases/releasestest"
)

var dumpMade = time.Date(2026, 12, 23, 2, 0, 25, 638788274, time.UTC)

func dumpVersions() []releasestest.CrateVersion {
	return []releasestest.CrateVersion{
		{Name: "Synthetic_One", Version: "1.0.0", Time: dumpMade.Add(-400 * 24 * time.Hour)},
		{Name: "synthetic-two", Version: "0.1.0+build.5", Time: dumpMade.Add(-49 * time.Hour)},
		{Name: "Synthetic_One", Version: "1.0.1", Time: dumpMade.Add(-3 * time.Hour), Yanked: true},
		{Name: "synthetic-two", Version: "0.1.1", Time: dumpMade.Add(20 * time.Second)},
	}
}

func cratesSource(t testing.TB, url string) *Crates {
	t.Helper()
	c, err := NewCrates(CratesOptions{URL: url, Client: fastClient()})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func readDump(t testing.TB, c *Crates, window time.Duration) (Page, error) {
	t.Helper()
	cursor, err := c.Start(context.Background(), dumpMade.Add(-window))
	if err != nil {
		t.Fatal(err)
	}
	return c.Next(context.Background(), cursor)
}

func TestCratesDump(t *testing.T) {
	d := releasestest.NewCratesDump(t, dumpMade, dumpVersions()...)
	c := cratesSource(t, d.URL)
	var received, total int64
	c.progress = func(r, tot int64) { received, total = r, tot }
	page, err := readDump(t, c, 72*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !page.Done || !page.Reached.Equal(dumpMade) || page.Next != "dump:2026-12-23T02:00:25.638788274Z" {
		t.Fatalf("page = %+v", page)
	}
	var got []string
	for _, r := range page.Releases {
		got = append(got, r.Name+"@"+r.Version+" "+r.Published.Format(time.RFC3339))
	}
	want := []string{
		"synthetic-two@0.1.0+build.5 2026-12-21T01:00:25Z",
		"synthetic-one@1.0.1 2026-12-22T23:00:25Z",
		"synthetic-two@0.1.1 2026-12-23T02:00:45Z",
	}
	if !slices.Equal(got, want) {
		t.Errorf("releases = %q", got)
	}
	listed := map[string]string{}
	yanked := map[string]string{}
	for l := range page.Listed {
		listed[l.Name], yanked[l.Name] = strings.Join(l.Versions, " "), strings.Join(l.Yanked, " ")
	}
	if len(listed) != 2 || listed["synthetic-one"] != "1.0.0 1.0.1" || listed["synthetic-two"] != "0.1.0+build.5 0.1.1" {
		t.Errorf("listed = %v", listed)
	}
	if yanked["synthetic-one"] != "1.0.1" || yanked["synthetic-two"] != "" {
		t.Errorf("yanked = %v", yanked)
	}
	if received == 0 || received != total {
		t.Errorf("progress ended at %d of %d", received, total)
	}

	// The same dump again: only its metadata is read.
	before := d.Requests.Load()
	again, err := c.Next(context.Background(), page.Next)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Done || again.Next != page.Next || len(again.Releases) != 0 || again.Listed != nil || !again.Reached.IsZero() {
		t.Errorf("unchanged dump = %+v", again)
	}
	if n := d.Requests.Load() - before; n > 2 {
		t.Errorf("%d requests for an unchanged dump", n)
	}

	// A newer dump is read from shortly before the previous one.
	next := dumpMade.Add(24 * time.Hour)
	d.Set(t, releasestest.CratesDumpFiles(next, append(dumpVersions(),
		releasestest.CrateVersion{Name: "synthetic-new", Version: "0.0.1", Time: next.Add(-time.Hour)})...)...)
	page, err = c.Next(context.Background(), page.Next)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Releases) != 2 || page.Releases[1].Name != "synthetic-new" || page.Listed == nil {
		t.Errorf("next dump = %+v", page.Releases)
	}
}

func TestCratesResumesBrokenDownloads(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // reproducible test data
	files := releasestest.CratesDumpFiles(dumpMade, dumpVersions()...)
	// Files that do not compress, so that the archive exceeds the tail.
	noise := make([]byte, 200<<10)
	for i := range noise {
		noise[i] = byte('a' + rnd.IntN(26))
	}
	files[3].Content = strings.Replace(files[3].Content, "line one", string(noise), 1)
	d := releasestest.NewCratesDump(t, dumpMade)
	d.Set(t, files...)
	d.BreakAfter.Store(70 << 10)
	page, err := readDump(t, cratesSource(t, d.URL), 72*time.Hour)
	if err != nil || len(page.Releases) != 3 {
		t.Fatalf("page = %+v, %v", page, err)
	}

	// A connection that keeps breaking is a network failure in the end.
	d.BreakAfter.Store(66 << 10)
	d.OnRequest = func(n int64) {
		if n > 1 {
			d.BreakAfter.Store(100)
		}
	}
	d.Requests.Store(0)
	if _, err := readDump(t, cratesSource(t, d.URL), 72*time.Hour); !errors.Is(err, ErrNetwork) {
		t.Fatalf("err = %v, want ErrNetwork", err)
	}
}

func TestCratesStalledDownloadIsResumed(t *testing.T) {
	d := releasestest.NewCratesDump(t, dumpMade, dumpVersions()...)
	archive := d.Archive()
	stalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"x"`)
		if !strings.HasPrefix(r.Header.Get("Range"), "bytes=-") && !stalled {
			stalled = true
			w.Header().Set("Content-Range", contentRangeFor(r, len(archive)))
			w.WriteHeader(http.StatusPartialContent)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			return
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(archive))
	}))
	defer srv.Close()
	c := cratesSource(t, srv.URL)
	c.stall = 50 * time.Millisecond
	page, err := readDump(t, c, 72*time.Hour)
	if err != nil || len(page.Releases) != 3 || !stalled {
		t.Fatalf("stalled %v, page = %+v, %v", stalled, page, err)
	}
}

func contentRangeFor(r *http.Request, size int) string {
	return "bytes " + strings.TrimPrefix(r.Header.Get("Range"), "bytes=") + "/" + strconv.Itoa(size)
}

func TestCratesDumpReplacedDuringDownload(t *testing.T) {
	d := releasestest.NewCratesDump(t, dumpMade, dumpVersions()...)
	newer := releasestest.CratesDumpFiles(dumpMade.Add(time.Hour), dumpVersions()...)
	d.OnRequest = func(n int64) {
		if n == 3 {
			d.Set(t, newer...)
		}
	}
	page, err := readDump(t, cratesSource(t, d.URL), 72*time.Hour)
	if err != nil || !page.Reached.Equal(dumpMade.Add(time.Hour)) {
		t.Fatalf("page = %+v, %v; want the newer dump", page, err)
	}

	// Replaced every time.
	d.OnRequest = func(n int64) {
		d.Set(t, releasestest.CratesDumpFiles(dumpMade.Add(time.Duration(n)*time.Minute), dumpVersions()...)...)
	}
	if _, err := readDump(t, cratesSource(t, d.URL), 72*time.Hour); !errors.Is(err, ErrNetwork) || !errors.Is(err, errChanged) {
		t.Fatalf("err = %v", err)
	}
}

func TestCratesRejects(t *testing.T) {
	const versionsHeader = "crate_id,created_at,num,yanked\n"
	const okVersion = "1,2026-12-22 00:00:00+00,1.0.0,f\n"
	const okCrates = "id,name\n1,synthetic\n"
	file := func(i int, content string) func([]releasestest.DumpFile) []releasestest.DumpFile {
		return func(f []releasestest.DumpFile) []releasestest.DumpFile {
			f[i].Content = content
			return f
		}
	}
	for name, c := range map[string]struct {
		change func([]releasestest.DumpFile) []releasestest.DumpFile
		want   string
	}{
		"no versions file":   {func(f []releasestest.DumpFile) []releasestest.DumpFile { return f[:3] }, `no file "data/versions.csv"`},
		"no metadata":        {func(f []releasestest.DumpFile) []releasestest.DumpFile { return f[2:] }, `no file "metadata.json"`},
		"file twice":         {func(f []releasestest.DumpFile) []releasestest.DumpFile { return append(f, f[3]) }, "in the archive twice"},
		"bad metadata":       {file(1, "{"), "metadata.json"},
		"no timestamp":       {file(1, "{}"), "timestamp"},
		"large metadata":     {file(1, strings.Repeat(" ", maxCratesMetadata+1)), "out of bounds"},
		"column missing":     {file(3, "crate_id,num\n1,1.0.0\n"), `0 columns named "created_at"`},
		"column twice":       {file(3, "crate_id,num,num,created_at\n"), `2 columns named "num"`},
		"no yanked column":   {file(3, "crate_id,created_at,num\n1,2026-12-22 00:00:00+00,1.0.0\n"), `0 columns named "yanked"`},
		"bad yanked":         {file(3, versionsHeader+"1,2026-12-22 00:00:00+00,1.0.0,true\n"), "invalid boolean"},
		"no yanked value":    {file(3, versionsHeader+"1,2026-12-22 00:00:00+00,1.0.0,\n"), "invalid boolean"},
		"empty versions":     {file(3, versionsHeader), "no versions"},
		"empty file":         {file(3, ""), "no header"},
		"bad crate id":       {file(3, versionsHeader+"x,2026-12-22 00:00:00+00,1.0.0,f\n"), "crate_id"},
		"bad time":           {file(3, versionsHeader+"1,yesterday,1.0.0,f\n"), "created_at"},
		"after the dump":     {file(3, versionsHeader+"1,2026-12-24 00:00:00+00,1.0.0,f\n"), "after the dump was made"},
		"bad version":        {file(3, versionsHeader+"1,2026-12-22 00:00:00+00,1 0,f\n"), "invalid version"},
		"empty version":      {file(3, versionsHeader+"1,2026-12-22 00:00:00+00,,f\n"), "invalid version"},
		"duplicate version":  {file(3, versionsHeader+okVersion+okVersion), "twice"},
		"few columns":        {file(3, versionsHeader+"1,1.0.0\n"), "does not have 4 columns"},
		"many columns":       {file(3, versionsHeader+"1,2026-12-22 00:00:00+00,1.0.0,f,x\n"), "does not have 4 columns"},
		"ends in a row":      {file(3, versionsHeader+okVersion+"1,2026"), "ends inside a row"},
		"unknown crate":      {file(3, versionsHeader+"77,2026-12-22 00:00:00+00,1.0.0,f\n"), "crate 77"},
		"duplicate crate id": {file(2, okCrates+"1,other\n"), "ID 1 is used twice"},
		"duplicate name":     {file(2, "id,name\n1,syn-the\n2,Syn_The\n"), "is used twice"},
		"bad name":           {file(2, "id,name\n1,a b\n"), "invalid crate name"},
	} {
		t.Run(name, func(t *testing.T) {
			d := releasestest.NewCratesDump(t, dumpMade)
			d.Set(t, c.change(releasestest.CratesDumpFiles(dumpMade, dumpVersions()...))...)
			_, err := readDump(t, cratesSource(t, d.URL), 72*time.Hour)
			if !errors.Is(err, ErrFeed) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want ErrFeed with %q", err, c.want)
			}
		})
	}
}

func TestCratesDamagedArchive(t *testing.T) {
	d := releasestest.NewCratesDump(t, dumpMade, dumpVersions()...)
	good := d.Archive()
	dir := bytes.LastIndex(good, []byte("PK\x01\x02")) // entry of versions.csv
	for name, c := range map[string]struct {
		change func(b []byte) []byte
		want   string
	}{
		"not a zip":     {func([]byte) []byte { return []byte("<html>maintenance</html>") }, "zip"},
		"cut off":       {func(b []byte) []byte { return b[:len(b)/2] }, "zip"},
		"wrong crc":     {func(b []byte) []byte { b[dir+16]++; return b }, "wrong CRC-32"},
		"size too low":  {func(b []byte) []byte { b[dir+24]--; return b }, "more data than declared"},
		"size too high": {func(b []byte) []byte { b[dir+24]++; return b }, "less than declared"},
		"huge size":     {func(b []byte) []byte { binary.LittleEndian.PutUint32(b[dir+20:], 1<<31); return b }, "out of bounds"},
		"method":        {func(b []byte) []byte { b[dir+10] = 0; return b }, "compression method"},
	} {
		t.Run(name, func(t *testing.T) {
			d.SetArchive(c.change(bytes.Clone(good)))
			_, err := readDump(t, cratesSource(t, d.URL), 72*time.Hour)
			if !errors.Is(err, ErrFeed) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want ErrFeed with %q", err, c.want)
			}
		})
	}
}

func TestCratesServerAnswers(t *testing.T) {
	archive := releasestest.NewCratesDump(t, dumpMade, dumpVersions()...).Archive()
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		want    error
	}{
		"no range support": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archive) }, ErrNetwork},
		"not found":        {http.NotFound, ErrNetwork},
		"no etag": {func(w http.ResponseWriter, r *http.Request) {
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(archive))
		}, ErrFeed},
		"too large": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("ETag", `"x"`)
			w.Header().Set("Content-Range", "bytes 99999934464-99999999999/100000000000")
			w.WriteHeader(http.StatusPartialContent)
		}, ErrFeed},
		"bad content range": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Range", "bytes */5")
			w.WriteHeader(http.StatusPartialContent)
		}, ErrFeed},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(c.handler)
			defer srv.Close()
			if _, err := readDump(t, cratesSource(t, srv.URL), time.Hour); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestCratesCursorAndURL(t *testing.T) {
	c := cratesSource(t, "http://127.0.0.1:1")
	for _, cursor := range []string{"", "12", "dump:x", "since:"} {
		if _, err := c.Next(context.Background(), cursor); err == nil {
			t.Errorf("cursor %q accepted", cursor)
		}
	}
	if _, err := NewCrates(CratesOptions{URL: "http://example.com/db-dump.zip"}); err == nil {
		t.Error("plain HTTP accepted")
	}
}

func TestCratesCancel(t *testing.T) {
	d := releasestest.NewCratesDump(t, dumpMade, dumpVersions()...)
	ctx, cancel := context.WithCancel(context.Background())
	d.OnRequest = func(n int64) {
		if n == 2 {
			cancel()
		}
	}
	if _, err := cratesSource(t, d.URL).Next(ctx, "since:2026-12-01T00:00:00Z"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestDumpCSVLimits(t *testing.T) {
	for name, in := range map[string]string{
		"kept value":     "a,b\n" + strings.Repeat("x", maxCSVValue+1) + ",1\n",
		"quoted kept":    "a,b\n\"" + strings.Repeat("x", maxCSVValue+1) + "\",1\n",
		"column name":    strings.Repeat("x", maxCSVValue+1) + ",a\n",
		"columns":        strings.Repeat("x,", maxCSVColumns) + "a\n",
		"bare quote":     "a,b\nx\"y,1\n",
		"after quote":    "a,b\n\"x\"y,1\n",
		"carriage":       "a,b\r\n1,2\r\n",
		"no header":      "",
		"unclosed quote": "a,b\n1,\"" + strings.Repeat("x", 1000),
	} {
		c, err := newDumpCSV(strings.NewReader(in), "a")
		if err == nil {
			_, err = c.next()
		}
		if !errors.Is(err, ErrFeed) {
			t.Errorf("%s: err = %v, want ErrFeed", name, err)
		}
	}
	// A value that is read over may be long, but not endless.
	endless := io.MultiReader(strings.NewReader("a,b\n1,\""), io.LimitReader(filler{}, maxCSVSkipped+csvBuffer))
	c, err := newDumpCSV(endless, "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.next(); !errors.Is(err, ErrFeed) || !strings.Contains(err.Error(), "longer than") {
		t.Errorf("endless value: err = %v", err)
	}
}

type filler struct{}

func (filler) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

// FuzzDumpCSV checks that whatever the reader accepts, encoding/csv reads
// in the same way.
func FuzzDumpCSV(f *testing.F) {
	for _, s := range []string{
		"a,b\n1,2\n", "b,a\n\"x \"\"y\"\"\n,\",\n", "a\n\n", "x,a,y\n,\"\",\n\"\n\",1,\"\"\n", "a,a\n", "a\n\"", "a\n1",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		c, err := newDumpCSV(strings.NewReader(in), "a")
		if err != nil {
			return
		}
		var got []string
		for {
			v, err := c.next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				if !errors.Is(err, ErrFeed) {
					t.Fatalf("unexpected error type: %v", err)
				}
				return
			}
			got = append(got, string(v[0]))
		}
		if strings.Contains(in, "\r") || strings.Contains("\n"+in, "\n\n") {
			return // encoding/csv drops these
		}
		r := csv.NewReader(strings.NewReader(in))
		rows, err := r.ReadAll()
		if err != nil {
			t.Fatalf("accepted what encoding/csv rejects: %v", err)
		}
		col := slices.Index(rows[0], "a")
		var want []string
		for _, row := range rows[1:] {
			want = append(want, row[col])
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}

// memoryTransport serves an archive without a network, for fuzzing.
type memoryTransport struct{ data []byte }

func (m memoryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	w.Header().Set("ETag", `"fuzz"`)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(m.data))
	return w.Result(), nil
}

func fuzzClient(data []byte) *inet.Client {
	return inet.New(inet.Options{HTTP: &http.Client{Transport: memoryTransport{data}}, Retries: -1})
}

// FuzzCratesDump feeds damaged archives to the whole reader: it must
// return a page or an error that names the feed, and never panic.
func FuzzCratesDump(f *testing.F) {
	d := releasestest.NewCratesDump(f, dumpMade, dumpVersions()...)
	f.Add(d.Archive())
	f.Add([]byte("PK\x05\x06" + strings.Repeat("\x00", 18)))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		c, err := NewCrates(CratesOptions{URL: "http://localhost/db-dump.zip", Client: fuzzClient(data)})
		if err != nil {
			t.Fatal(err)
		}
		page, err := c.Next(context.Background(), "since:2026-12-01T00:00:00Z")
		if err != nil {
			if !errors.Is(err, ErrFeed) && !errors.Is(err, ErrNetwork) {
				t.Fatalf("unexpected error type: %v", err)
			}
			return
		}
		n := 0
		for l := range page.Listed {
			if l.Name == "" || len(l.Versions) == 0 || len(l.Yanked) > len(l.Versions) {
				t.Fatalf("bad listing %+v", l)
			}
			n += len(l.Versions)
		}
		if n < len(page.Releases) {
			t.Fatalf("%d releases but %d listed versions", len(page.Releases), n)
		}
	})
}
