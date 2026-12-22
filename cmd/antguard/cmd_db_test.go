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
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("files left in the database directory: %v", entries)
	}
}
