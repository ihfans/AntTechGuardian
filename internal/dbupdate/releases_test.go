// SPDX-License-Identifier: AGPL-3.0-or-later

package dbupdate

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/releases"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/releases/releasestest"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

var relNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func relClient() *inet.Client { return inet.New(inet.Options{Backoff: time.Millisecond, Retries: 1}) }

func goSource(t *testing.T, url string) releases.Source {
	t.Helper()
	s, err := releases.NewGo(releases.GoOptions{BaseURL: url, Client: relClient(), PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pypiSource(t *testing.T, url string) releases.Source {
	t.Helper()
	s, err := releases.NewPyPI(releases.PyPIOptions{URL: url, Client: relClient()})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func updateRel(t *testing.T, path string, now time.Time, window time.Duration, srcs ...releases.Source) (*ReleasesReport, error) {
	t.Helper()
	return UpdateReleases(context.Background(), ReleasesOptions{
		Path: path, Sources: srcs, Window: window, Now: func() time.Time { return now },
	})
}

func TestUpdateReleases(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	day := 24 * time.Hour
	idx := releasestest.NewGoIndex(t,
		releasestest.GoEntry{Path: "example.com/old", Version: "v1.0.0", Time: relNow.Add(-40 * day)},
		releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(-20 * day)},
		releasestest.GoEntry{Path: "example.com/a", Version: "v0.0.0-20261231000000-abcdefabcdef", Time: relNow.Add(-19 * day)},
		releasestest.GoEntry{Path: "example.com/b", Version: "v2.0.0", Time: relNow.Add(-2 * day)},
	)
	py := releasestest.NewPyPI(t,
		releasestest.PyPIEvent{Name: "Old", Version: "1.0", Action: "new release", Time: relNow.Add(-50 * day)},
		releasestest.PyPIEvent{Name: "Requests", Version: "2.40.0", Action: "new release", Time: relNow.Add(-day)},
		releasestest.PyPIEvent{Name: "Requests", Version: "2.40.0", Action: "add py3 file requests-2.40.0-py3-none-any.whl", Time: relNow.Add(-day)},
	)
	var progress int
	rep, err := UpdateReleases(context.Background(), ReleasesOptions{
		Path: path, Sources: []releases.Source{goSource(t, idx.URL), pypiSource(t, py.URL)},
		Now:      func() time.Time { return relNow },
		Progress: func(string, time.Time, int64) { progress++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Window != DefaultReleaseWindow || len(rep.Ecosystems) != 2 || progress == 0 {
		t.Fatalf("report = %+v, progress calls %d", rep, progress)
	}
	g := rep.Ecosystems[0]
	if g.Ecosystem != "Go" || g.Resumed || g.Releases != 2 || g.Coverage.Scope != storage.ScopeTagged ||
		!g.Coverage.From.Equal(relNow.Add(-30*day)) || !g.Coverage.To.Equal(relNow.Add(-2*day)) {
		t.Fatalf("go = %+v", g)
	}
	p := rep.Ecosystems[1]
	if p.Ecosystem != "PyPI" || p.Releases != 1 || p.Coverage.Scope != storage.ScopeAll {
		t.Fatalf("pypi = %+v", p)
	}

	st, err := storage.Open(context.Background(), path, storage.Options{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.Release(context.Background(), "PyPI", "requests", "2.40.0"); !ok {
		t.Error("requests 2.40.0 missing (name must be normalized)")
	}
	if _, ok, _ := st.Release(context.Background(), "Go", "example.com/old", "v1.0.0"); ok {
		t.Error("release before the window stored")
	}
	meta, err := st.Metadata(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	found := map[string]bool{}
	for _, s := range meta.Sources {
		found[s.Source] = true
	}
	if !found[releases.GoSourceName] || !found[releases.PyPISourceName] {
		t.Errorf("sources = %+v", meta.Sources)
	}
	lic := map[string]string{}
	for _, l := range meta.Licenses {
		lic[l.Source] = l.License
	}
	if lic[releases.GoSourceName] != "NOASSERTION" {
		t.Errorf("licenses = %+v", meta.Licenses)
	}

	// A day later: continued from the stored position, nothing read twice
	// beyond the inclusive boundary.
	idx.Add(releasestest.GoEntry{Path: "example.com/c", Version: "v0.1.0", Time: relNow.Add(time.Hour)})
	before := idx.Requests.Load()
	rep, err = updateRel(t, path, relNow.Add(day), 0, goSource(t, idx.URL))
	if err != nil {
		t.Fatal(err)
	}
	g = rep.Ecosystems[0]
	if !g.Resumed || g.Releases != 3 || !g.Coverage.To.Equal(relNow.Add(time.Hour)) || !g.Coverage.From.Equal(relNow.Add(-29*day)) {
		t.Fatalf("resumed go = %+v", g)
	}
	if n := idx.Requests.Load() - before; n > 2 {
		t.Errorf("resume made %d requests, want at most 2", n)
	}

	// A longer window than stored cannot be continued: read again.
	rep, err = updateRel(t, path, relNow.Add(day), 45*day, goSource(t, idx.URL))
	if err != nil {
		t.Fatal(err)
	}
	if g = rep.Ecosystems[0]; g.Resumed || g.Releases != 4 {
		t.Fatalf("rebuilt go = %+v", g)
	}
}

func TestUpdateReleasesFailureKeepsDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t, releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(-time.Hour)})
	if _, err := updateRel(t, path, relNow, 0, goSource(t, idx.URL)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	idx.Fail.Store(http.StatusInternalServerError)
	_, err = updateRel(t, path, relNow.Add(time.Hour), 0, goSource(t, idx.URL))
	if r, ok := exitcode.ReasonOf(err); !ok || r != domain.ReasonDBUpdateFailed || !errors.Is(err, releases.ErrNetwork) {
		t.Fatalf("err = %v, want DB_UPDATE_FAILED wrapping ErrNetwork", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Error("database changed by a failed update")
	}
}

func TestUpdateReleasesRejectsFutureTimes(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t, releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(time.Hour)})
	_, err := updateRel(t, path, relNow, 0, goSource(t, idx.URL))
	if r, ok := exitcode.ReasonOf(err); !ok || r != domain.ReasonDBUpdateFailed || !errors.Is(err, releases.ErrFeed) {
		t.Fatalf("err = %v, want DB_UPDATE_FAILED wrapping ErrFeed", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("database created by a failed update: %v", err)
	}
}

// stuckSource never advances its cursor.
type stuckSource struct{ releases.Source }

func (stuckSource) Next(context.Context, string) (releases.Page, error) {
	return releases.Page{Next: "same"}, nil
}
func (stuckSource) Start(context.Context, time.Time) (string, error) { return "same", nil }

func TestUpdateReleasesNoProgress(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t)
	_, err := updateRel(t, path, relNow, 0, stuckSource{goSource(t, idx.URL)})
	if !errors.Is(err, releases.ErrFeed) {
		t.Fatalf("err = %v, want ErrFeed", err)
	}
}

func TestUpdateReleasesCancelled(t *testing.T) {
	path := filepath.Join(t.TempDir(), storage.FileName)
	idx := releasestest.NewGoIndex(t, releasestest.GoEntry{Path: "example.com/a", Version: "v1.0.0", Time: relNow.Add(-time.Hour)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := UpdateReleases(ctx, ReleasesOptions{Path: path, Sources: []releases.Source{goSource(t, idx.URL)}, Now: func() time.Time { return relNow }})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if _, err := UpdateReleases(context.Background(), ReleasesOptions{Path: path}); err == nil {
		t.Error("update without sources accepted")
	}
}
