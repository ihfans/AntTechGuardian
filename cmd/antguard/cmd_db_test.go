// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv/osvtest"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// fakeOSV points the CLI at a local export bucket with synthetic records.
func fakeOSV(t *testing.T) *osvtest.Bucket {
	t.Helper()
	b := osvtest.NewBucket(t, map[string][]byte{
		"Go": osvtest.Zip(t,
			osvtest.Record("TEST-0001", "Go", "example.invalid/mod", "2026-01-01T00:00:00Z"),
			osvtest.Record("MAL-0000-0001", "Go", "example.invalid/evil", "2026-01-02T00:00:00Z"),
		),
		"crates.io": osvtest.Zip(t,
			osvtest.Record("RUSTSEC-0000-0001", "crates.io", "example-crate", "2026-01-03T00:00:00Z"),
		),
	})
	oldURL, oldBackoff := osvBaseURL, osvRetryBackoff
	osvBaseURL, osvRetryBackoff = b.URL, time.Millisecond
	t.Cleanup(func() { osvBaseURL, osvRetryBackoff = oldURL, oldBackoff })
	return b
}

func TestDBUpdateAndStatus(t *testing.T) {
	b := fakeOSV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")

	r := exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "go", "--ecosystem", "Go", "--ecosystem", "crates.io", "--db-path", db)
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{
		"Go: 2 advisories imported (invalid records skipped: 0, withdrawn: 0, malicious packages: 1)",
		"crates.io: 1 advisories imported",
		"checksum verified",
		"(3 advisories,",
		"not signed",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	if !strings.HasSuffix(r.stdout, "\n\n"+attribution.Terminal()+"\n") {
		t.Errorf("stdout does not end with the attribution line:\n%s", r.stdout)
	}
	if !strings.Contains(r.stderr, "Go: downloading "+b.URL+"/Go/all.zip") {
		t.Errorf("no progress on stderr: %s", r.stderr)
	}
	if !strings.HasPrefix(b.UserAgent(), "antguard/") || b.BadRequests.Load() != 0 {
		t.Errorf("User-Agent %q, bad requests %d", b.UserAgent(), b.BadRequests.Load())
	}

	r = exec(t, nil, "db", "status", "--db-path", db)
	if r.code != domain.ExitOK {
		t.Fatalf("status exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{
		"Advisories     : 3",
		"osv-direct/Go: fetched ",
		"upstream modified 2026-12-22T16:18:45Z",
		b.URL + "/crates.io/all.zip",
		"Rust Advisory Database, via OSV.dev: CC0-1.0 (osv/rustsec)",
		"OpenSSF Malicious Packages, via OSV.dev: Apache-2.0",
		"not signed",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status lacks %q:\n%s", want, r.stdout)
		}
	}
	if !strings.HasSuffix(r.stdout, attribution.Terminal()+"\n") {
		t.Errorf("status does not end with the attribution line:\n%s", r.stdout)
	}

	r = exec(t, nil, "db", "status", "--db-path", db, "-o", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("status json exit %d: %s", r.code, r.stderr)
	}
	var st statusJSON
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, r.stdout)
	}
	if st.Advisories != 3 || len(st.Sources) != 2 || len(st.DataLicenses) == 0 || !st.Attribution.Valid() || st.BuiltAt == nil {
		t.Errorf("status JSON = %+v", st)
	}

	// Unchanged exports, JSON output, no progress with --quiet.
	r = exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db, "-o", "json", "--quiet")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if r.stderr != "" {
		t.Errorf("stderr with --quiet: %s", r.stderr)
	}
	var up updateReportJSON
	if err := json.Unmarshal([]byte(r.stdout), &up); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, r.stdout)
	}
	if up.Source != "osv-direct" || up.Signed || up.Advisories != 3 || len(up.Archives) != 1 || !up.Archives[0].NotModified || !up.Attribution.Valid() {
		t.Errorf("update JSON = %+v", up)
	}
}

func TestDBUpdateIndonesian(t *testing.T) {
	fakeOSV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	r := exec(t, nil, "db", "update", "--lang", "id", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db)
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "Go: 2 advisory diimpor") || !strings.Contains(r.stdout, "Database diperbarui") || !strings.Contains(r.stderr, "mengunduh") {
		t.Errorf("not Indonesian:\n%s\n%s", r.stdout, r.stderr)
	}
	r = exec(t, nil, "db", "status", "--lang", "id", "--db-path", db)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "Lisensi data:") || !attribution.InTerminal(r.stdout) {
		t.Errorf("status exit %d:\n%s", r.code, r.stdout)
	}
}

func TestDBUsageErrors(t *testing.T) {
	fakeOSV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	tests := map[string][]string{
		"no subcommand":     {"db"},
		"unknown":           {"db", "upgrade"},
		"no source":         {"db", "update", "--ecosystem", "Go", "--db-path", db},
		"bad source":        {"db", "update", "--source", "ghsa", "--ecosystem", "Go", "--db-path", db},
		"no ecosystem":      {"db", "update", "--source", "osv-direct", "--db-path", db},
		"unknown ecosystem": {"db", "update", "--source", "osv-direct", "--ecosystem", "Nope", "--db-path", db},
		"bad output":        {"db", "update", "--source", "osv-direct", "--ecosystem", "Go", "-o", "xml", "--db-path", db},
		"status output":     {"db", "status", "-o", "xml", "--db-path", db},
		"status args":       {"db", "status", "extra"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			r := exec(t, nil, args...)
			if r.code != domain.ExitUsage {
				t.Errorf("exit %d, want 2\nstderr: %s", r.code, r.stderr)
			}
		})
	}
	if _, err := os.Stat(db); err == nil {
		t.Error("a usage error created the database")
	}
}

func TestDBFailClosed(t *testing.T) {
	b := fakeOSV(t)
	dir := t.TempDir()
	db := filepath.Join(dir, "vulndb.sqlite")

	r := exec(t, nil, "db", "status", "--db-path", db)
	if r.code != domain.ExitIncomplete {
		t.Errorf("status of a missing database: exit %d", r.code)
	}

	r = exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db)
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	original, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}

	// The source fails: exit 3 with a localized reason, database unchanged.
	b.Fail.Store(1000)
	r = exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db)
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "The previous database was left unchanged") || !strings.Contains(r.stderr, "HTTP 503") {
		t.Errorf("exit %d, stderr: %s", r.code, r.stderr)
	}
	r = exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db, "--lang", "id")
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "Database sebelumnya tidak diubah") {
		t.Errorf("exit %d, stderr: %s", r.code, r.stderr)
	}
	b.Fail.Store(0)

	// Only the archive fails (the ecosystem list is served).
	b.SetArchive("Go", []byte("not a zip"))
	r = exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db, "--fresh")
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "invalid OSV archive") {
		t.Errorf("exit %d, stderr: %s", r.code, r.stderr)
	}

	// Unreachable source.
	osvBaseURL = "http://127.0.0.1:1"
	r = exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db)
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "left unchanged") {
		t.Errorf("exit %d, stderr: %s", r.code, r.stderr)
	}

	// Interrupted run.
	osvBaseURL = b.URL
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r = execIn(t, ctx, t.TempDir(), nil, "db", "update", "--source", "osv-direct", "--ecosystem", "crates.io", "--db-path", db)
	if r.code != domain.ExitIncomplete {
		t.Errorf("interrupted: exit %d", r.code)
	}

	if now, _ := os.ReadFile(db); !bytes.Equal(now, original) {
		t.Error("failed updates changed the database")
	}
	// Only the database and its lock file, which is never removed.
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 || entries[1].Name() != "vulndb.sqlite.lock" {
		t.Errorf("files left in the database directory: %v", entries)
	}
}

// setClock moves the CLI clock; nothing in these tests sleeps.
func setClock(t *testing.T, at time.Time) {
	t.Helper()
	old := clock
	clock = func() time.Time { return at }
	t.Cleanup(func() { clock = old })
}

func TestDBStatusFreshness(t *testing.T) {
	fakeOSV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	if r := exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db, "--quiet"); r.code != domain.ExitOK {
		t.Fatalf("update: exit %d: %s", r.code, r.stderr)
	}
	updated := time.Now()

	// Fresh: CI passes.
	setClock(t, updated.Add(time.Hour))
	r := exec(t, []string{"CI=true"}, "db", "status", "--db-path", db)
	if r.code != domain.ExitOK || r.stderr != "" {
		t.Fatalf("fresh in CI: exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{"Freshness      : fresh", "Policy         : CI, limits 3d for advisories and 1d for malicious packages and KEV", "age 1h00m, limit 1d (malicious packages): fresh"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}

	// 25 hours later the export, which carries MAL-* entries, is stale.
	setClock(t, updated.Add(25*time.Hour))

	// Interactive: a warning on stderr, exit 0.
	r = exec(t, nil, "db", "status", "--db-path", db)
	if r.code != domain.ExitOK || !strings.Contains(r.stderr, "Warning: the vulnerability database is older than allowed: osv-direct/Go") {
		t.Errorf("interactive: exit %d, stderr %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "Freshness      : STALE") || !strings.Contains(r.stdout, "age 1d1h, limit 1d (malicious packages): STALE") || !attribution.InTerminal(r.stdout) {
		t.Errorf("interactive stdout:\n%s", r.stdout)
	}

	// CI (environment or flag): fail closed with DB_STALE, report still printed.
	for _, inv := range []struct {
		env  []string
		args []string
	}{
		{[]string{"CI=true"}, nil},
		{nil, []string{"--ci"}},
	} {
		r = exec(t, inv.env, append([]string{"db", "status", "--db-path", db}, inv.args...)...)
		if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "older than allowed: osv-direct/Go") || !strings.Contains(r.stdout, "STALE") {
			t.Errorf("CI %v %v: exit %d, stderr %s", inv.env, inv.args, r.code, r.stderr)
		}
	}
	r = exec(t, []string{"CI=true"}, "db", "status", "--db-path", db, "-o", "json")
	var st statusJSON
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, r.stdout)
	}
	if r.code != domain.ExitIncomplete || st.Freshness.State != "stale" || !st.Freshness.CI || !st.Freshness.Enforced ||
		st.Exit.Code != domain.ExitIncomplete || len(st.Exit.Reasons) != 1 || st.Exit.Reasons[0].Code != domain.ReasonDBStale ||
		len(st.Sources) != 1 || !st.Sources[0].Stale || st.Sources[0].MaxAgeSeconds != 86400 || st.Sources[0].LimitFeed != "malware" ||
		st.Sources[0].AgeSeconds < 25*3600 {
		t.Errorf("CI JSON (exit %d): %+v", r.code, st)
	}
	r = exec(t, []string{"CI=true"}, "db", "status", "--db-path", db, "--lang", "id")
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "lebih tua dari batas") || !strings.Contains(r.stdout, "Kesegaran") {
		t.Errorf("Indonesian: exit %d, stderr %s", r.code, r.stderr)
	}

	// An explicit relaxation passes CI and is shown in the report.
	r = exec(t, []string{"CI=true", "ANTGUARD_DB_MAX_AGE=3d"}, "db", "status", "--db-path", db)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "db.max_age = 3d replaces the built-in limits") {
		t.Errorf("relaxed: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = exec(t, []string{"CI=true", "ANTGUARD_DB_MAX_AGE=3d"}, "db", "status", "--db-path", db, "-o", "json")
	st = statusJSON{}
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil || !st.Freshness.Relaxed || st.Freshness.MaxAgeOverride != "3d" || st.Freshness.State != "fresh" {
		t.Errorf("relaxed JSON: %v %+v", err, st.Freshness)
	}

	// Air-gapped: the explicit limit is enforced, even interactively.
	setClock(t, updated.Add(8*24*time.Hour))
	r = exec(t, []string{"ANTGUARD_DB_MAX_AGE=7d"}, "db", "status", "--db-path", db, "--airgapped")
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "older than db.max_age allows") || !strings.Contains(r.stdout, "air-gapped, limit 7d") {
		t.Errorf("airgapped stale: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	setClock(t, updated.Add(6*24*time.Hour))
	r = exec(t, []string{"ANTGUARD_DB_MAX_AGE=7d", "ANTGUARD_DB_MODE=airgapped"}, "db", "status", "--db-path", db)
	if r.code != domain.ExitOK {
		t.Errorf("airgapped fresh: exit %d\n%s", r.code, r.stderr)
	}
	// Air-gapped without an explicit limit is a configuration error.
	r = exec(t, nil, "db", "status", "--db-path", db, "--airgapped")
	if r.code != domain.ExitUsage || !strings.Contains(r.stderr, "requires an explicit db.max_age") {
		t.Errorf("airgapped without limit: exit %d\n%s", r.code, r.stderr)
	}

	// A clock behind the fetch time cannot tell the age: stale.
	setClock(t, updated.Add(-time.Hour))
	r = exec(t, []string{"CI=true"}, "db", "status", "--db-path", db)
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stdout, "check the system clock") {
		t.Errorf("clock skew: exit %d\n%s", r.code, r.stdout)
	}
}

func TestDBStatusMissing(t *testing.T) {
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	for _, env := range [][]string{{"CI=true"}, nil} {
		r := exec(t, env, "db", "status", "--db-path", db)
		if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "there is no vulnerability database at "+db) {
			t.Errorf("missing database %v: exit %d, stderr %s", env, r.code, r.stderr)
		}
	}
	if _, err := os.Stat(db); err == nil {
		t.Error("db status created the database")
	}
}

func TestDBUpdateAirgappedMakesNoRequests(t *testing.T) {
	b := fakeOSV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	for name, inv := range map[string]struct {
		env  []string
		args []string
	}{
		"flag":   {[]string{"ANTGUARD_DB_MAX_AGE=7d"}, []string{"--airgapped"}},
		"env":    {[]string{"ANTGUARD_DB_MODE=airgapped", "ANTGUARD_DB_MAX_AGE=7d"}, nil},
		"CI too": {[]string{"CI=true", "ANTGUARD_DB_MODE=airgapped", "ANTGUARD_DB_MAX_AGE=7d"}, []string{"--fresh"}},
	} {
		r := exec(t, inv.env, append([]string{"db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db}, inv.args...)...)
		if r.code != domain.ExitUsage || !strings.Contains(r.stderr, "air-gapped mode is enabled") {
			t.Errorf("%s: exit %d, stderr %s", name, r.code, r.stderr)
		}
	}
	if n := b.Requests.Load(); n != 0 {
		t.Errorf("air-gapped mode made %d network requests", n)
	}
	if _, err := os.Stat(db); err == nil {
		t.Error("air-gapped update created the database")
	}
	// --airgapped=false overrides the configuration explicitly.
	r := exec(t, []string{"ANTGUARD_DB_MODE=airgapped", "ANTGUARD_DB_MAX_AGE=7d"}, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db, "--airgapped=false", "--quiet")
	if r.code != domain.ExitOK || b.Requests.Load() == 0 {
		t.Errorf("--airgapped=false: exit %d, stderr %s", r.code, r.stderr)
	}
}

func TestDBUpdateLocked(t *testing.T) {
	b := fakeOSV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	held, err := storage.TryLock(db)
	if err != nil {
		t.Fatal(err)
	}
	r := exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db)
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, `another "antguard db update" is updating `+db) {
		t.Errorf("exit %d, stderr %s", r.code, r.stderr)
	}
	if n := b.Requests.Load(); n != 0 {
		t.Errorf("a refused update made %d requests", n)
	}
	if _, err := os.Stat(db); err == nil {
		t.Error("a refused update created the database")
	}
	if err := held.Unlock(); err != nil {
		t.Fatal(err)
	}
	if r := exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db, "--quiet"); r.code != domain.ExitOK {
		t.Errorf("after unlock: exit %d, stderr %s", r.code, r.stderr)
	}
}
