// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev/kevtest"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv/osvtest"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
)

// fakeKEV points the CLI at a local KEV feed with three synthetic entries,
// two of them with known ransomware use.
func fakeKEV(t *testing.T) *kevtest.Feed {
	t.Helper()
	f := kevtest.NewFeed(t, kevtest.Catalog("2026-01-02T03:04:05.678Z",
		kevtest.Entry(1, "Known"), kevtest.Entry(2, "Unknown"), kevtest.Entry(3, "Known")))
	oldURL, oldBackoff := kevURL, osvRetryBackoff
	kevURL, osvRetryBackoff = f.URL, time.Millisecond
	t.Cleanup(func() { kevURL, osvRetryBackoff = oldURL, oldBackoff })
	return f
}

// fakeOSVWithCVE serves one Go advisory that aliases CVE-0000-0001.
func fakeOSVWithCVE(t *testing.T) {
	t.Helper()
	rec := osvtest.Entry{Name: "TEST-0001.json", Data: []byte(`{"id":"TEST-0001","modified":"2026-01-01T00:00:00Z",` +
		`"aliases":["CVE-0000-0001"],"affected":[{"package":{"ecosystem":"Go","name":"example.invalid/mod"},` +
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]}]}`)}
	b := osvtest.NewBucket(t, map[string][]byte{"Go": osvtest.Zip(t, rec)})
	old := osvBaseURL
	osvBaseURL = b.URL
	t.Cleanup(func() { osvBaseURL = old })
}

func TestDBUpdateKEV(t *testing.T) {
	fakeOSVWithCVE(t)
	f := fakeKEV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	if r := exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db, "--quiet"); r.code != domain.ExitOK {
		t.Fatalf("osv update: exit %d: %s", r.code, r.stderr)
	}

	r := exec(t, nil, "db", "update", "--source", "cisa-kev", "--db-path", db)
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{
		"CISA KEV: catalog 2026-01-02 (released 2026-01-02T03:04:05Z) imported: 3 entries, 2 with known ransomware campaign use",
		"KEV coverage: 1 of 3 KEV CVEs (33.3%) map to at least one advisory in this database; 2 do not.",
		"Known ransomware campaign use: 1 of 2 mapped.",
		"Mapped KEV CVEs per ecosystem: Go 1",
		"(1 advisories,",
		"not open-source packages",
		"CISA publishes no checksum or signature",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	if !strings.HasSuffix(r.stdout, "\n\n"+attribution.Terminal()+"\n") {
		t.Errorf("stdout does not end with the attribution line:\n%s", r.stdout)
	}
	if !strings.Contains(r.stderr, "cisa-kev: downloading "+f.URL) {
		t.Errorf("no progress on stderr: %s", r.stderr)
	}
	if !strings.HasPrefix(f.UserAgent(), "antguard/") {
		t.Errorf("User-Agent %q", f.UserAgent())
	}

	// Unchanged feed, JSON output.
	r = exec(t, nil, "db", "update", "--source", "cisa-kev", "--db-path", db, "-o", "json", "--quiet")
	if r.code != domain.ExitOK || r.stderr != "" {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	var up kevUpdateJSON
	if err := json.Unmarshal([]byte(r.stdout), &up); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, r.stdout)
	}
	c := up.Coverage
	if up.Source != "cisa-kev" || !up.NotModified || up.Signed || up.Catalog.Entries != 3 || up.Catalog.Version != "2026-01-02" ||
		c.Entries != 3 || c.Mapped != 1 || c.Unmapped != 2 || c.Ransomware != (kevCountJSON{Entries: 2, Mapped: 1, Unmapped: 1}) ||
		len(c.ByEcosystem) != 1 || c.ByEcosystem[0] != (kevEcosystemJSON{Ecosystem: "Go", Mapped: 1}) ||
		c.Ratio < 0.333 || c.Ratio > 0.334 || !up.Attribution.Valid() || up.URL != f.URL {
		t.Errorf("update JSON = %+v", up)
	}
	if f.IfNoneMatch() == "" {
		t.Error("the second update was not conditional")
	}
	r = exec(t, nil, "db", "update", "--source", "cisa-kev", "--db-path", db)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "CISA KEV: unchanged since the last update (catalog 2026-01-02, 3 entries)") ||
		!strings.Contains(r.stdout, "KEV coverage: 1 of 3") {
		t.Errorf("not modified: exit %d\n%s", r.code, r.stdout)
	}

	// Status shows the catalog, its coverage, freshness and license.
	r = exec(t, nil, "db", "status", "--db-path", db)
	if r.code != domain.ExitOK {
		t.Fatalf("status exit %d: %s", r.code, r.stderr)
	}
	for _, want := range []string{
		"cisa-kev: fetched ",
		"upstream modified 2026-01-02T03:04:05Z",
		"limit 1d (CISA KEV): fresh",
		"CISA KEV:\n  catalog 2026-01-02, released 2026-01-02T03:04:05Z: 3 entries, 2 with known ransomware campaign use",
		"mapped to advisories in this database: 1 (33.3%), not mapped: 2; known ransomware campaign use mapped: 1 of 2",
		"CISA Known Exploited Vulnerabilities Catalog: CC0-1.0 (cisa-kev) https://www.cisa.gov/sites/default/files/licenses/kev/license.txt",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status lacks %q:\n%s", want, r.stdout)
		}
	}
	r = exec(t, nil, "db", "status", "--db-path", db, "-o", "json")
	var st statusJSON
	if err := json.Unmarshal([]byte(r.stdout), &st); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, r.stdout)
	}
	if st.KEV == nil || st.KEV.Catalog.Entries != 3 || st.KEV.Coverage.Mapped != 1 || len(st.Sources) != 2 {
		t.Errorf("status JSON = %+v", st)
	}
	var kevSource *sourceJSON
	for i := range st.Sources {
		if st.Sources[i].Source == "cisa-kev" {
			kevSource = &st.Sources[i]
		}
	}
	if kevSource == nil || kevSource.LimitFeed != "kev" || kevSource.MaxAgeSeconds != 24*3600 || kevSource.Origin != f.URL {
		t.Errorf("cisa-kev source = %+v", kevSource)
	}

	// Indonesian.
	r = exec(t, nil, "db", "update", "--source", "cisa-kev", "--db-path", db, "--lang", "id")
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "Cakupan KEV: 1 dari 3 CVE KEV") || !strings.Contains(r.stderr, "cisa-kev: mengunduh") {
		t.Errorf("not Indonesian:\n%s\n%s", r.stdout, r.stderr)
	}
	r = exec(t, nil, "db", "status", "--db-path", db, "--lang", "id")
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "terpetakan ke advisory di database ini: 1 (33.3%)") {
		t.Errorf("status not Indonesian:\n%s", r.stdout)
	}
}

func TestDBStatusWithoutKEV(t *testing.T) {
	fakeOSV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	if r := exec(t, nil, "db", "update", "--source", "osv-direct", "--ecosystem", "Go", "--db-path", db, "--quiet"); r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	r := exec(t, nil, "db", "status", "--db-path", db)
	if !strings.Contains(r.stdout, "CISA KEV:\n  not imported; run \"antguard db update --source cisa-kev\"") {
		t.Errorf("status:\n%s", r.stdout)
	}
	r = exec(t, nil, "db", "status", "--db-path", db, "-o", "json")
	if strings.Contains(r.stdout, `"kev"`) {
		t.Errorf("JSON has a kev object without a catalog:\n%s", r.stdout)
	}
}

func TestDBUpdateKEVOnly(t *testing.T) {
	// KEV into a new database: no advisories, zero coverage, the KEV feed
	// alone counts as a source.
	fakeKEV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	r := exec(t, nil, "db", "update", "--source", "cisa-kev", "--db-path", db, "-o", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	var up kevUpdateJSON
	if err := json.Unmarshal([]byte(r.stdout), &up); err != nil {
		t.Fatal(err)
	}
	if up.NotModified || up.Advisories != 0 || up.Coverage.Mapped != 0 || up.Coverage.Unmapped != 3 || up.Coverage.ByEcosystem == nil {
		t.Errorf("update JSON = %+v", up)
	}
}

func TestDBUpdateKEVUsage(t *testing.T) {
	f := fakeKEV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	for name, args := range map[string][]string{
		"ecosystem": {"--ecosystem", "Go"},
		"fresh":     {"--fresh"},
		"output":    {"-o", "xml"},
	} {
		r := exec(t, nil, append([]string{"db", "update", "--source", "cisa-kev", "--db-path", db}, args...)...)
		if r.code != domain.ExitUsage {
			t.Errorf("%s: exit %d, stderr %s", name, r.code, r.stderr)
		}
	}
	r := exec(t, nil, "db", "update", "--db-path", db)
	if r.code != domain.ExitUsage || !strings.Contains(r.stderr, "supported: osv-direct, ghsa, ghsa-malware, cisa-kev") {
		t.Errorf("no source: exit %d, stderr %s", r.code, r.stderr)
	}
	// Air-gapped mode refuses before any request.
	r = exec(t, []string{"ANTGUARD_DB_MAX_AGE=7d"}, "db", "update", "--source", "cisa-kev", "--db-path", db, "--airgapped")
	if r.code != domain.ExitUsage || !strings.Contains(r.stderr, "air-gapped mode is enabled") {
		t.Errorf("airgapped: exit %d, stderr %s", r.code, r.stderr)
	}
	if n := f.Requests.Load(); n != 0 {
		t.Errorf("refused updates made %d requests", n)
	}
	if _, err := os.Stat(db); err == nil {
		t.Error("a refused update created the database")
	}
}

func TestDBUpdateKEVFailClosed(t *testing.T) {
	f := fakeKEV(t)
	dir := t.TempDir()
	db := filepath.Join(dir, "vulndb.sqlite")
	if r := exec(t, nil, "db", "update", "--source", "cisa-kev", "--db-path", db, "--quiet"); r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	original, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}

	f.Fail.Store(1000)
	r := exec(t, nil, "db", "update", "--source", "cisa-kev", "--db-path", db)
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "HTTP 503") || !strings.Contains(r.stderr, "left unchanged") {
		t.Errorf("server error: exit %d, stderr %s", r.code, r.stderr)
	}
	f.Fail.Store(0)

	for name, body := range map[string][]byte{
		"invalid json":   []byte("<html>"),
		"count mismatch": kevtest.CatalogCount("2026-01-03T00:00:00Z", "5", kevtest.Entry(1, "Known")),
		"ransomware":     kevtest.Catalog("2026-01-03T00:00:00Z", kevtest.Entry(1, "Maybe")),
		"older catalog":  kevtest.Catalog("2025-12-31T00:00:00Z", kevtest.Entry(1, "Known")),
	} {
		f.Set(body)
		r := exec(t, nil, "db", "update", "--source", "cisa-kev", "--db-path", db)
		if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "could not update the vulnerability database") {
			t.Errorf("%s: exit %d, stderr %s", name, r.code, r.stderr)
		}
	}
	if now, _ := os.ReadFile(db); !bytes.Equal(now, original) {
		t.Error("failed updates changed the database")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("files left in the database directory: %v", entries)
	}
}

func TestDBStatusKEVStale(t *testing.T) {
	fakeKEV(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	if r := exec(t, nil, "db", "update", "--source", "cisa-kev", "--db-path", db, "--quiet"); r.code != domain.ExitOK {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	updated := time.Now()
	setClock(t, updated.Add(23*time.Hour))
	if r := exec(t, []string{"CI=true"}, "db", "status", "--db-path", db); r.code != domain.ExitOK {
		t.Errorf("23h in CI: exit %d: %s", r.code, r.stderr)
	}
	// The KEV feed has the 24 hour limit.
	setClock(t, updated.Add(25*time.Hour))
	r := exec(t, []string{"CI=true"}, "db", "status", "--db-path", db, "-o", "json")
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stdout, `"DB_STALE"`) || !strings.Contains(r.stdout, `"cisa-kev"`) {
		t.Errorf("25h in CI: exit %d\n%s", r.code, r.stdout)
	}
}
