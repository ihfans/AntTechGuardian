// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/releases/releasestest"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// fakeReleaseFeeds points the CLI at local release feeds with recent and
// old releases.
func fakeReleaseFeeds(t *testing.T) (*releasestest.GoIndex, *releasestest.PyPI) {
	t.Helper()
	now := time.Now().UTC()
	day := 24 * time.Hour
	g := releasestest.NewGoIndex(t,
		releasestest.GoEntry{Path: "example.com/old", Version: "v1.0.0", Time: now.Add(-40 * day)},
		releasestest.GoEntry{Path: "example.com/a", Version: "v1.2.0", Time: now.Add(-2 * day)},
		releasestest.GoEntry{Path: "example.com/a", Version: "v0.0.0-20261201000000-abcdefabcdef", Time: now.Add(-day)},
	)
	p := releasestest.NewPyPI(t,
		releasestest.PyPIEvent{Name: "Requests", Version: "2.40.0", Action: "new release", Time: now.Add(-day)},
	)
	oldGo, oldPy, oldBackoff := goIndexURL, pypiURL, osvRetryBackoff
	goIndexURL, pypiURL, osvRetryBackoff = g.URL, p.URL, time.Millisecond
	t.Cleanup(func() { goIndexURL, pypiURL, osvRetryBackoff = oldGo, oldPy, oldBackoff })
	return g, p
}

func TestDBUpdateReleaseIndex(t *testing.T) {
	g, _ := fakeReleaseFeeds(t)
	db := t.TempDir() + "/vulndb.sqlite"
	r := exec(t, nil, "db", "update", "--source", "release-index", "--ecosystem", "go", "--ecosystem", "PyPI", "--ecosystem", "Go", "--db-path", db)
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{
		"Go: release index built: 1 releases read, 1 in the index",
		"Go: only tagged releases are indexed.",
		"PyPI: release index built: 1 releases read, 1 in the index",
		"Release index updated: ",
		"protected by HTTPS only",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	if !strings.HasSuffix(r.stdout, "\n\n"+attribution.Terminal()+"\n") {
		t.Errorf("stdout does not end with the attribution line:\n%s", r.stdout)
	}
	if !strings.Contains(r.stderr, "Go: downloading "+g.URL+"/index") {
		t.Errorf("no progress on stderr: %s", r.stderr)
	}

	// Continued, JSON output, Indonesian is not needed for JSON.
	r = exec(t, nil, "db", "update", "--source", "release-index", "--ecosystem", "Go", "--db-path", db, "-o", "json", "--quiet")
	if r.code != domain.ExitOK {
		t.Fatalf("second update: exit %d: %s", r.code, r.stderr)
	}
	var rep releaseUpdateJSON
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, r.stdout)
	}
	if rep.Source != "release-index" || len(rep.Ecosystems) != 1 || !rep.Ecosystems[0].Resumed ||
		rep.Ecosystems[0].Scope != "tagged" || rep.Ecosystems[0].Releases != 1 || rep.Ecosystems[0].WindowSeconds != 7*24*3600 ||
		rep.Signed || rep.Attribution.Text == "" {
		t.Errorf("report = %+v", rep)
	}

	// db status lists the index and judges its freshness.
	r = exec(t, nil, "db", "status", "--db-path", db)
	for _, want := range []string{"Release index:", "Go: 1 releases published", "PyPI: 1 releases published", "tagged releases only", "release index"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status lacks %q:\n%s", want, r.stdout)
		}
	}
	r = exec(t, nil, "db", "status", "--db-path", db, "-o", "json")
	var st statusJSON
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.ReleaseIndex) != 2 || st.ReleaseIndex[0].Ecosystem != "Go" {
		t.Errorf("status release_index = %+v", st.ReleaseIndex)
	}

	// Indonesian text output.
	r = exec(t, nil, "db", "update", "--source", "release-index", "--ecosystem", "PyPI", "--db-path", db, "--lang", "id", "--quiet")
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "PyPI: indeks rilis dilanjutkan") {
		t.Errorf("id: exit %d\n%s", r.code, r.stdout)
	}
}

// The default window depends on the ecosystem, --window holds for all of
// them, and a cooldown that is longer than the default Go window reports
// the versions as not checked.
func TestDBUpdateReleaseIndexWindow(t *testing.T) {
	fakeReleaseFeeds(t)
	db := newTestDB(t, time.Now(), testEcosystems)
	update := func(args ...string) map[string]int64 {
		t.Helper()
		r := exec(t, nil, append([]string{"db", "update", "--source", "release-index", "--ecosystem", "Go", "--ecosystem", "PyPI", "--db-path", db, "-o", "json", "--quiet"}, args...)...)
		if r.code != domain.ExitOK {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		var rep releaseUpdateJSON
		if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
			t.Fatal(err)
		}
		days := map[string]int64{}
		for _, e := range rep.Ecosystems {
			days[e.Ecosystem] = e.WindowSeconds / (24 * 3600)
			if got := time.Since(e.From).Hours() / 24; got < float64(days[e.Ecosystem]) || got > float64(days[e.Ecosystem])+0.1 {
				t.Errorf("%s: covered from %s, %.2f days ago, want %d", e.Ecosystem, e.From, got, days[e.Ecosystem])
			}
		}
		return days
	}
	if d := update("--window", "20d"); d["Go"] != 20 || d["PyPI"] != 20 {
		t.Errorf("--window 20d: %v", d)
	}
	if d := update(); d["Go"] != 7 || d["PyPI"] != 30 {
		t.Errorf("default windows: %v", d)
	}

	dir := temprepo.New(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.24\n\nrequire example.com/b v1.0.0\n",
		"go.sum": "example.com/b v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nexample.com/b v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
	}, temprepo.Options{})
	for age, want := range map[string]bool{"3d": false, "14d": true} {
		r := execIn(t, t.Context(), dir, []string{"ANTGUARD_MINIMUM_RELEASE_AGE=" + age}, "scan", "--db-path", db, "--output", "json")
		rep := decodeScan(t, r)
		tooShort := false
		for _, n := range rep.Cooldown.NotChecked {
			tooShort = tooShort || n.Ecosystem == "Go" && n.Reason == "window_too_short"
		}
		if tooShort != want {
			t.Errorf("cooldown %s: not_checked = %+v, want window_too_short %v (exit %d, %s)", age, rep.Cooldown.NotChecked, want, r.code, r.stderr)
		}
	}
}

// The window of an update can cut the stored index and be too short for the
// cooldown. Both are warnings on stderr, also with --quiet, and in the JSON
// output, and neither changes the exit code.
func TestDBUpdateReleaseIndexWarnings(t *testing.T) {
	g, _ := fakeReleaseFeeds(t)
	db := t.TempDir() + "/vulndb.sqlite"
	const day = 24 * 3600
	cut := func(days int64) releaseWarningJSON {
		return releaseWarningJSON{Code: warnWindowCutsIndex, PreviousWindowSeconds: days * day}
	}
	below := func(days int64) releaseWarningJSON {
		return releaseWarningJSON{Code: warnWindowBelowCooldown, MinimumReleaseAgeSeconds: days * day}
	}
	for _, step := range []struct {
		name, age, window string
		want              map[string][]releaseWarningJSON
		stderr            []string
	}{
		{name: "first", window: "30d"},
		{name: "same", window: "30d"},
		{
			name: "an hour shorter", window: "29d23h",
			want:   map[string][]releaseWarningJSON{"Go": {cut(30)}, "PyPI": {cut(30)}},
			stderr: []string{"Warning: Go: the stored release index reaches back 30d, but this update keeps only 29d23h"},
		},
		{name: "longer", window: "30d"},
		{
			name: "default window", want: map[string][]releaseWarningJSON{"Go": {cut(30)}},
			stderr: []string{"Warning: Go: the stored release index reaches back 30d, but this update keeps only 7d"},
		},
		{name: "cooldown as long as the window", age: "7d"},
		{
			name: "long cooldown", age: "14d", want: map[string][]releaseWarningJSON{"Go": {below(14)}},
			stderr: []string{"Warning: Go: this update makes the release index reach back 7d, less than minimum_release_age (14d)", "Pass --window 14d or longer"},
		},
		{
			name: "both", window: "2d", want: map[string][]releaseWarningJSON{"Go": {cut(7), below(3)}, "PyPI": {cut(30), below(3)}},
			stderr: []string{"Go: the stored", "PyPI: the stored", "less than minimum_release_age (3d)"},
		},
		{name: "cooldown off", age: "0", window: "2d"},
	} {
		args := []string{"db", "update", "--source", "release-index", "--ecosystem", "Go", "--ecosystem", "PyPI", "--db-path", db, "-o", "json", "--quiet"}
		if step.window != "" {
			args = append(args, "--window", step.window)
		}
		var env []string
		if step.age != "" {
			env = []string{"ANTGUARD_MINIMUM_RELEASE_AGE=" + step.age}
		}
		r := exec(t, env, args...)
		if r.code != domain.ExitOK {
			t.Fatalf("%s: exit %d: %s", step.name, r.code, r.stderr)
		}
		var rep releaseUpdateJSON
		if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, e := range rep.Ecosystems {
			total += len(e.Warnings)
			if want := step.want[e.Ecosystem]; e.Warnings == nil || !slices.Equal(e.Warnings, want) {
				t.Errorf("%s: %s warnings = %+v, want %+v", step.name, e.Ecosystem, e.Warnings, want)
			}
		}
		if got := strings.Count(r.stderr, "Warning: "); got != total {
			t.Errorf("%s: %d warnings on stderr, %d in JSON:\n%s", step.name, got, total, r.stderr)
		}
		for _, want := range step.stderr {
			if !strings.Contains(r.stderr, want) {
				t.Errorf("%s: stderr lacks %q:\n%s", step.name, want, r.stderr)
			}
		}
	}

	// The warning comes before the feed is read, so also when that fails.
	g.Fail.Store(500)
	r := exec(t, []string{"ANTGUARD_MINIMUM_RELEASE_AGE=14d"}, "db", "update", "--source", "release-index", "--ecosystem", "Go", "--db-path", db, "--lang", "id")
	if r.code != domain.ExitIncomplete || r.stdout != "" || !strings.Contains(r.stderr, "kurang dari minimum_release_age (14d)") {
		t.Errorf("failed update: exit %d, stdout %q, stderr:\n%s", r.code, r.stdout, r.stderr)
	}
}

func TestDBUpdateReleaseIndexCrates(t *testing.T) {
	made := time.Now().UTC().Add(-20 * time.Hour)
	d := releasestest.NewCratesDump(t, made,
		releasestest.CrateVersion{Name: "synthetic_crate", Version: "1.0.0", Time: made.Add(-90 * 24 * time.Hour)},
		releasestest.CrateVersion{Name: "synthetic_crate", Version: "1.1.0", Time: made.Add(-24 * time.Hour)},
	)
	old, oldBackoff := cratesURL, osvRetryBackoff
	cratesURL, osvRetryBackoff = d.URL, time.Millisecond
	t.Cleanup(func() { cratesURL, osvRetryBackoff = old, oldBackoff })
	db := t.TempDir() + "/vulndb.sqlite"
	to := made.Format(time.RFC3339)
	for _, c := range []struct {
		lang         string
		update, stat []string
	}{
		{
			"en",
			[]string{"crates.io: release index built: 1 releases read, 1 in the index", " to " + to, "Versions published after it are reported as unknown"},
			[]string{"crates.io: 1 releases published", to, "a later version has an unknown age", "window of the last update: 30d", "NOASSERTION"},
		},
		{
			"id",
			[]string{"crates.io: indeks rilis dilanjutkan: 0 rilis baru, 1 ada di indeks", "Versi yang terbit sesudahnya dilaporkan tidak diketahui"},
			[]string{"umur versi yang lebih baru tidak diketahui", "jendela update terakhir: 30d"},
		},
	} {
		r := exec(t, nil, "db", "update", "--source", "release-index", "--ecosystem", "crates.io", "--db-path", db, "--lang", c.lang)
		if r.code != domain.ExitOK {
			t.Fatalf("exit %d: %s", r.code, r.stderr)
		}
		for _, want := range c.update {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("%s: stdout lacks %q:\n%s", c.lang, want, r.stdout)
			}
		}
		r = exec(t, nil, "db", "status", "--db-path", db, "--lang", c.lang)
		for _, want := range c.stat {
			if !strings.Contains(r.stdout, want) {
				t.Errorf("%s: status lacks %q:\n%s", c.lang, want, r.stdout)
			}
		}
	}
	r := exec(t, nil, "db", "status", "--db-path", db, "-o", "json")
	var st statusJSON
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.ReleaseIndex) != 1 || !st.ReleaseIndex[0].AllVersionsListed || st.ReleaseIndex[0].Source != "release-index/crates.io" ||
		st.ReleaseIndex[0].WindowSeconds != 30*24*3600 {
		t.Errorf("status release_index = %+v", st.ReleaseIndex)
	}
}

func TestDBUpdateReleaseIndexUsage(t *testing.T) {
	fakeReleaseFeeds(t)
	db := t.TempDir() + "/vulndb.sqlite"
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no ecosystem":    {[]string{"--source", "release-index"}, "needs at least one --ecosystem (Go, PyPI, crates.io)"},
		"unsupported":     {[]string{"--source", "release-index", "--ecosystem", "npm"}, `not available for ecosystem "npm"`},
		"bad window":      {[]string{"--source", "release-index", "--ecosystem", "Go", "--window", "soon"}, `invalid --window "soon"`},
		"window too long": {[]string{"--source", "release-index", "--ecosystem", "Go", "--window", "91d"}, `invalid --window "91d"`},
		"window on osv":   {[]string{"--source", "osv-direct", "--ecosystem", "Go", "--window", "7d"}, "--window applies to --source release-index only"},
		"window on kev":   {[]string{"--source", "cisa-kev", "--window", "7d"}, "--window do not apply to --source cisa-kev"},
	} {
		t.Run(name, func(t *testing.T) {
			r := exec(t, nil, append([]string{"db", "update", "--db-path", db}, c.args...)...)
			if r.code != domain.ExitUsage || !strings.Contains(r.stderr, c.want) {
				t.Fatalf("exit %d, stderr:\n%s", r.code, r.stderr)
			}
		})
	}
}

func TestDBUpdateReleaseIndexFeedFailure(t *testing.T) {
	g, _ := fakeReleaseFeeds(t)
	g.Fail.Store(500)
	db := t.TempDir() + "/vulndb.sqlite"
	r := exec(t, nil, "db", "update", "--source", "release-index", "--ecosystem", "Go", "--db-path", db, "--quiet")
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "could not update the vulnerability database") {
		t.Fatalf("exit %d, stderr:\n%s", r.code, r.stderr)
	}
}

// A stale release index does not fail a scan: it feeds the cooldown, which
// judges its freshness itself.
func TestScanIgnoresReleaseIndexFreshness(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems)
	st, err := storage.Open(context.Background(), db, storage.Options{})
	if err != nil {
		t.Fatal(err)
	}
	err = st.Update(context.Background(), func(tx *storage.Tx) error {
		return tx.SetSourceFreshness(context.Background(), storage.SourceFreshness{
			Source: "release-index/go", FetchedAt: time.Now().Add(-10 * 24 * time.Hour), Origin: "test",
		})
	})
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	dir := temprepo.New(t, npmLock("7.5.2"), temprepo.Options{})
	r := execIn(t, t.Context(), dir, []string{"CI=true"}, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitOK || rep.Database.Status != dbFresh {
		t.Fatalf("exit %d, reasons %v, database %+v", r.code, reasonCodes(rep), rep.Database)
	}
	for _, s := range rep.Database.Sources {
		if strings.HasPrefix(s.Source, "release-index/") {
			t.Errorf("scan relies on %s", s.Source)
		}
	}
	// db status still shows it as stale.
	r = exec(t, []string{"CI=true"}, "db", "status", "--db-path", db)
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stdout, "release-index/go") {
		t.Errorf("status: exit %d\n%s", r.code, r.stdout)
	}
}
