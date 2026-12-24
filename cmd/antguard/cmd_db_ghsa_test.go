// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/ghsa/ghsatest"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// fakeGHSA points the CLI at a local copy of the two GitHub sources: a
// reviewed advisory for GitHub Actions, the real advisory of semver, and
// one malicious npm package.
func fakeGHSA(t *testing.T) *ghsatest.Server {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	s := ghsatest.NewServer(t, ghsatest.Archive(t, now.Add(-time.Hour),
		ghsatest.Reviewed(ghsatest.ID(0), "GitHub Actions", "example/action", "2", ""),
		ghsatest.Reviewed("GHSA-c2qf-rxjj-qqgw", "npm", "semver", "7.5.2", `"aliases":["CVE-2022-25883"],`),
	), ghsatest.Malware{ID: ghsatest.ID(1), Updated: now.Add(-2 * time.Hour), Ecosystem: "npm", Package: "antguard-evil", Range: ">= 0"},
		ghsatest.Malware{ID: ghsatest.ID(2), Updated: now.Add(-time.Hour), Ecosystem: "pip", Package: "antguard-evil", Range: ">= 0"},
		ghsatest.Malware{ID: ghsatest.ID(3), Updated: now, Ecosystem: "pip", Package: "antguard-evil-2", Range: ">= 0"})
	archive, api, backoff := ghsaArchiveURL, ghsaAPIURL, osvRetryBackoff
	ghsaArchiveURL, ghsaAPIURL, osvRetryBackoff = s.ArchiveURL(), s.APIURL(), time.Millisecond
	t.Cleanup(func() { ghsaArchiveURL, ghsaAPIURL, osvRetryBackoff = archive, api, backoff })
	return s
}

func updateFrom(t *testing.T, source, db string, args ...string) result {
	t.Helper()
	return exec(t, nil, append([]string{"db", "update", "--source", source, "--db-path", db}, args...)...)
}

func wantOutput(t *testing.T, r result, code domain.ExitCode, out string, wants ...string) {
	t.Helper()
	if r.code != code {
		t.Errorf("exit %d, want %d: %s", r.code, code, r.stderr)
	}
	for _, w := range wants {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
}

func TestDBUpdateGHSA(t *testing.T) {
	s := fakeGHSA(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	r := updateFrom(t, "ghsa", db)
	wantOutput(t, r, domain.ExitOK, r.stdout,
		"commit "+ghsatest.Commit[:12], "2 reviewed advisories imported (invalid records skipped: 0, withdrawn: 0)",
		"0 of 2", "Only from GitHub: 2", "--source ghsa-malware reads the recent ones",
		"still needs --source osv-direct", "no checksum or signature")

	r = updateFrom(t, "ghsa", db, "--output", "json")
	var rep ghsaUpdateJSON
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("%v: %s", err, r.stdout)
	}
	if !rep.NotModified || !rep.Complete || rep.SourceRecords != 2 || rep.MissingUpstream == nil || rep.Signed {
		t.Errorf("report = %+v", rep)
	}

	r = updateFrom(t, "ghsa-malware", db)
	wantOutput(t, r, domain.ExitOK, r.stdout, "3 imported", "2 API requests", "only adds the recent ones")

	r = exec(t, nil, "db", "status", "--db-path", db)
	wantOutput(t, r, domain.ExitOK, r.stdout, "ghsa: fetched", "ghsa-malware: fetched", "limit 1d",
		"GitHub Advisory Database: CC-BY-4.0 (ghsa)", "do not replace them")

	// A record that vanished is listed by the warning the summary names.
	s.SetArchive(ghsatest.Archive(t, time.Now(), ghsatest.Reviewed(ghsatest.ID(0), "GitHub Actions", "example/action", "2", "")))
	r = updateFrom(t, "ghsa", db)
	wantOutput(t, r, domain.ExitOK, r.stdout, "1 stored advisories are no longer in")
	if !strings.Contains(r.stderr, "GHSA-c2qf-rxjj-qqgw") {
		t.Errorf("the warning does not list the advisory: %s", r.stderr)
	}
	for _, req := range s.Requests() {
		if req.Header.Get("Authorization") != "" {
			t.Error("a request carried credentials")
		}
	}
}

// TestDBUpdateGHSAUsesNoToken checks that a token of the user, which other
// tools read from the environment, is never sent.
func TestDBUpdateGHSAUsesNoToken(t *testing.T) {
	s := fakeGHSA(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	const token = "synthetic-token"
	for _, k := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		t.Setenv(k, token)
	}
	for _, source := range []string{"ghsa", "ghsa-malware"} {
		r := exec(t, []string{"GITHUB_TOKEN=" + token, "GH_TOKEN=" + token}, "db", "update", "--source", source, "--db-path", db, "--quiet")
		wantOutput(t, r, domain.ExitOK, "")
	}
	reqs := s.Requests()
	if len(reqs) != 3 {
		t.Errorf("%d requests", len(reqs))
	}
	for _, req := range reqs {
		for k, v := range req.Header {
			if strings.Contains(strings.Join(v, " "), token) || k == "Authorization" || k == "Cookie" {
				t.Errorf("header %s = %v", k, v)
			}
		}
	}
}

func TestDBUpdateGHSAIndonesian(t *testing.T) {
	s := fakeGHSA(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	r := updateFrom(t, "ghsa", db, "--lang", "id")
	wantOutput(t, r, domain.ExitOK, r.stdout, "2 advisory yang sudah ditinjau diimpor", "Hanya dari GitHub: 2", "tidak menggantikannya")
	s.Quota.Store(1)
	r = updateFrom(t, "ghsa-malware", db, "--lang", "id")
	wantOutput(t, r, domain.ExitOK, r.stderr, "menghentikan pembaruan ini lebih awal")
}

func TestDBUpdateGHSARefused(t *testing.T) {
	s := fakeGHSA(t)
	db := filepath.Join(t.TempDir(), "vulndb.sqlite")
	for _, source := range []string{"ghsa", "ghsa-malware"} {
		for _, extra := range [][]string{{"--ecosystem", "npm"}, {"--fresh"}, {"--window", "7d"}} {
			r := updateFrom(t, source, db, extra...)
			wantOutput(t, r, domain.ExitUsage, r.stderr, "do not apply to --source "+source)
		}
		r := exec(t, []string{"ANTGUARD_DB_MAX_AGE=7d"}, "db", "update", "--source", source, "--db-path", db, "--airgapped")
		wantOutput(t, r, domain.ExitUsage, r.stderr, "air-gapped mode is enabled")
	}
	if n := len(s.Requests()); n != 0 {
		t.Errorf("%d requests were made", n)
	}

	s.Quota.Store(0)
	r := updateFrom(t, "ghsa-malware", db)
	wantOutput(t, r, domain.ExitIncomplete, r.stderr, "rate limit")
	if _, err := os.Stat(db); err == nil {
		t.Error("the failed update created the database")
	}
}

// TestScanWithGHSA checks how a scan uses the GitHub data next to OSV data.
func TestScanWithGHSA(t *testing.T) {
	s := fakeGHSA(t)
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	record := osvRecord(t, "GHSA-c2qf-rxjj-qqgw")
	record.Provenance.Source = "osv"

	// Both sources have the advisory: one finding, as with OSV alone.
	db := newTestDB(t, time.Now(), testEcosystems, record)
	before := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
	for _, source := range []string{"ghsa", "ghsa-malware"} {
		wantOutput(t, updateFrom(t, source, db), domain.ExitOK, "")
	}
	after := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
	if len(before.Findings) != 1 || len(after.Findings) != 1 || before.Findings[0].ID != after.Findings[0].ID {
		t.Errorf("findings before %+v, after %+v", before.Findings, after.Findings)
	}
	r := exec(t, nil, "explain", "GHSA-c2qf-rxjj-qqgw", "--db-path", db, "--output", "json")
	if !strings.Contains(r.stdout, `"osv"`) || !strings.Contains(r.stdout, `"ghsa"`) {
		t.Errorf("explain does not name both sources:\n%s", r.stdout)
	}

	// GitHub data does not stand in for a missing or stale OSV export.
	noNPM := newTestDB(t, time.Now(), []domain.Ecosystem{domain.EcosystemGo})
	stale := newTestDB(t, time.Now().Add(-48*time.Hour), testEcosystems)
	for path, want := range map[string]string{noNPM: "DB_MISSING npm", stale: "DB_STALE osv-direct/npm"} {
		wantOutput(t, updateFrom(t, "ghsa", path), domain.ExitOK, "")
		r := execIn(t, t.Context(), dir, []string{"CI=true"}, "scan", "--db-path", path, "--output", "json")
		if got := reasonCodes(decodeScan(t, r)); r.code != domain.ExitIncomplete || !slices.Contains(got, want) {
			t.Errorf("exit %d, reasons %v, want %s", r.code, got, want)
		}
	}

	// An update that the quota cut short leaves the source stale.
	s.SetMalware(ghsatest.Malware{ID: ghsatest.ID(1), Updated: time.Now().Add(-72 * time.Hour), Ecosystem: "npm", Package: "a", Range: ">= 0"},
		ghsatest.Malware{ID: ghsatest.ID(2), Updated: time.Now().Add(-48 * time.Hour), Ecosystem: "npm", Package: "b", Range: ">= 0"},
		ghsatest.Malware{ID: ghsatest.ID(3), Updated: time.Now(), Ecosystem: "npm", Package: "c", Range: ">= 0"})
	s.Quota.Store(1)
	partial := newTestDB(t, time.Now(), testEcosystems)
	r = updateFrom(t, "ghsa-malware", partial)
	wantOutput(t, r, domain.ExitOK, r.stderr, "ended this update early")
	r = execIn(t, t.Context(), dir, []string{"CI=true"}, "scan", "--db-path", partial, "--output", "json")
	if got := reasonCodes(decodeScan(t, r)); r.code != domain.ExitIncomplete || !slices.Contains(got, "DB_STALE ghsa-malware") {
		t.Errorf("exit %d, reasons %v", r.code, got)
	}
}
