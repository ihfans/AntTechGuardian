// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestOfflineBundle takes a database from a connected machine to one
// without network access: build, export, import, status and scan.
func TestOfflineBundle(t *testing.T) {
	osvServer, kevServer := fakeOSV(t), fakeKEV(t)
	connected, bundle := filepath.Join(t.TempDir(), storage.FileName), filepath.Join(t.TempDir(), "bundle.tar.gz")

	r := exec(t, nil, "db", "build", "--ecosystem", "go", "--db-path", connected)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "Database built: "+connected+" (2 advisories") ||
		!strings.Contains(r.stdout, "CISA KEV: catalog") || !strings.Contains(r.stderr, "cisa-kev: downloading") || !attribution.InTerminal(r.stdout) {
		t.Fatalf("build: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = exec(t, nil, "db", "export", "--offline-bundle", bundle, "--db-path", connected, "-o", "json")
	var exported exportReportJSON
	if err := json.Unmarshal([]byte(r.stdout), &exported); err != nil || r.code != domain.ExitOK {
		t.Fatalf("export: exit %d, %v\n%s", r.code, err, r.stderr)
	}
	if exported.Advisories != 2 || len(exported.Sources) != 2 || exported.Signed || !strings.Contains(r.stderr, "Writing the bundle") {
		t.Errorf("export = %+v\n%s", exported, r.stderr)
	}
	r = exec(t, nil, "db", "export", "--offline-bundle", bundle+"2", "--db-path", connected)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "SHA-256: "+exported.SHA256+"\n") || !strings.Contains(r.stdout, "not signed") || !attribution.InTerminal(r.stdout) {
		t.Errorf("text export: exit %d\n%s", r.code, r.stdout)
	}

	// From here on nothing may use the network.
	count := func() int32 {
		return osvServer.Requests.Load() + osvServer.ListRequests.Load() + kevServer.Requests.Load()
	}
	requests := count()
	offline := []string{"ANTGUARD_DB_MODE=airgapped", "ANTGUARD_DB_MAX_AGE=7d"}
	isolated := filepath.Join(t.TempDir(), storage.FileName)
	imported := func(args ...string) (result, importReportJSON) {
		t.Helper()
		r := exec(t, offline, append([]string{"db", "import", bundle, "--db-path", isolated, "-o", "json"}, args...)...)
		var rep importReportJSON
		if r.stdout != "" {
			if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
				t.Fatal(err)
			}
		}
		return r, rep
	}
	r, rep := imported("--sha256", strings.ToUpper(exported.SHA256))
	if r.code != domain.ExitOK || !rep.SHA256Compared || rep.Signed || rep.Replaced || rep.Freshness.State != "fresh" || rep.Advisories != 2 {
		t.Fatalf("import: exit %d, %+v\n%s", r.code, rep, r.stderr)
	}
	for i, s := range rep.Sources {
		if !s.FetchedAt.Equal(exported.Sources[i].FetchedAt) {
			t.Errorf("%s: fetched %v, was %v", s.Source, s.FetchedAt, exported.Sources[i].FetchedAt)
		}
	}
	r = exec(t, offline, "db", "status", "--db-path", isolated)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "Advisories     : 2") {
		t.Errorf("status: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	dir := temprepo.New(t, map[string]string{"go.mod": "module example.invalid/app\n\ngo 1.26\n\nrequire example.invalid/evil v0.9.0\n"}, temprepo.Options{})
	r = exec(t, offline, "scan", dir, "--db-path", isolated)
	if !strings.Contains(r.stdout, "MAL-0000-0001") {
		t.Errorf("scan: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}

	// Importing the bundle again days later does not refresh the data.
	setClock(t, time.Now().Add(8*24*time.Hour))
	r, rep = imported()
	if r.code != domain.ExitIncomplete || !rep.Replaced || rep.Freshness.State != "stale" || rep.Exit.Reasons[0].Code != domain.ReasonDBStale ||
		!strings.Contains(r.stderr, "older than db.max_age allows") {
		t.Errorf("import of old data: exit %d, %+v\n%s", r.code, rep, r.stderr)
	}
	if r = exec(t, offline, "scan", dir, "--db-path", isolated); r.code != domain.ExitIncomplete {
		t.Errorf("scan with old data: exit %d", r.code)
	}
	if got := count(); got != requests {
		t.Errorf("%d network requests", got-requests)
	}
}

func TestDBImportOlderBundle(t *testing.T) {
	now := time.Now()
	bundle := filepath.Join(t.TempDir(), "b")
	if r := exec(t, nil, "db", "export", "--offline-bundle", bundle, "--db-path", newTestDB(t, now.Add(-2*time.Hour), []domain.Ecosystem{"Go"})); r.code != domain.ExitOK {
		t.Fatalf("export: %s", r.stderr)
	}
	db := newTestDB(t, now.Add(-time.Hour), []domain.Ecosystem{"Go", "npm"})
	args := []string{"db", "import", bundle, "--db-path", db}
	r := exec(t, nil, args...)
	if r.code != domain.ExitIncomplete || r.stdout != "" || !strings.Contains(r.stderr, "osv-direct/Go was fetched") ||
		!strings.Contains(r.stderr, "osv-direct/npm (fetched") || !strings.Contains(r.stderr, "--allow-older") {
		t.Errorf("exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	r = exec(t, nil, append(args, "--allow-older", "-o", "json")...)
	var rep importReportJSON
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil || r.code != domain.ExitOK {
		t.Fatalf("exit %d, %v\n%s", r.code, err, r.stderr)
	}
	if len(rep.Older) != 2 || rep.Older[0].FetchedAt == nil || rep.Older[1].FetchedAt != nil || !strings.Contains(r.stderr, "newer data was replaced") {
		t.Errorf("older = %+v\n%s", rep.Older, r.stderr)
	}
	r = exec(t, nil, append(args, "--lang", "id")...)
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "Bundel diimpor") || !strings.Contains(r.stdout, "tidak ditandatangani") || !attribution.InTerminal(r.stdout) {
		t.Errorf("Indonesian: exit %d\n%s\n%s", r.code, r.stdout, r.stderr)
	}
	if err := os.WriteFile(db, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r = exec(t, nil, args...); r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "cannot be read") {
		t.Errorf("damaged database: exit %d\n%s", r.code, r.stderr)
	}
}

// TestDBExportStale: old data is exported with a warning, except in CI.
func TestDBExportStale(t *testing.T) {
	db := newTestDB(t, time.Now().Add(-48*time.Hour), []domain.Ecosystem{"Go"})
	out := filepath.Join(t.TempDir(), "b")
	if r := exec(t, []string{"CI=true"}, "db", "export", "--offline-bundle", out, "--db-path", db); r.code != domain.ExitIncomplete || r.stdout != "" {
		t.Errorf("CI: exit %d\n%s", r.code, r.stdout)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a bundle was written in CI (%v)", err)
	}
	if r := exec(t, nil, "db", "export", "--offline-bundle", out, "--db-path", db); r.code != domain.ExitOK || !strings.Contains(r.stderr, "older than allowed") {
		t.Errorf("interactive: exit %d\n%s", r.code, r.stderr)
	}
}

func TestDBBundleErrors(t *testing.T) {
	b := fakeOSV(t)
	db := newTestDB(t, time.Now(), []domain.Ecosystem{"Go"})
	dir := t.TempDir()
	text := filepath.Join(dir, "text")
	if err := os.WriteFile(text, []byte("not a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		env  []string
		args []string
		code domain.ExitCode
		want string
	}{
		"build without ecosystem":  {nil, []string{"build"}, domain.ExitUsage, "--ecosystem"},
		"build over a file":        {nil, []string{"build", "--ecosystem", "Go"}, domain.ExitUsage, "--replace"},
		"build when air-gapped":    {[]string{"ANTGUARD_DB_MODE=airgapped", "ANTGUARD_DB_MAX_AGE=7d"}, []string{"build", "--ecosystem", "Go", "--replace"}, domain.ExitUsage, "would use the network"},
		"export without file":      {nil, []string{"export"}, domain.ExitUsage, "--offline-bundle"},
		"export over a file":       {nil, []string{"export", "--offline-bundle", text}, domain.ExitUsage, "already exists"},
		"export into nothing":      {nil, []string{"export", "--offline-bundle", filepath.Join(dir, "none", "b")}, domain.ExitUsage, "does not exist"},
		"import without bundle":    {nil, []string{"import"}, domain.ExitUsage, "missing argument"},
		"import two bundles":       {nil, []string{"import", text, text}, domain.ExitUsage, "accepts one bundle"},
		"import a missing file":    {nil, []string{"import", text + ".none"}, domain.ExitUsage, "does not exist"},
		"import a directory":       {nil, []string{"import", dir}, domain.ExitUsage, "not a regular file"},
		"import with a bad sum":    {nil, []string{"import", text, "--sha256", "abc"}, domain.ExitUsage, "64 hexadecimal digits"},
		"import with an empty sum": {nil, []string{"import", text, "--sha256", ""}, domain.ExitUsage, "64 hexadecimal digits"},
		"import another sum":       {nil, []string{"import", text, "--sha256", strings.Repeat("0", 64)}, domain.ExitIncomplete, "SHA-256"},
		"import something else":    {nil, []string{"import", text}, domain.ExitIncomplete, "not a valid database bundle"},
		"invalid output":           {nil, []string{"import", text, "-o", "xml"}, domain.ExitUsage, "xml"},
	} {
		r := exec(t, tt.env, append(append([]string{"db"}, tt.args...), "--db-path", db)...)
		if r.code != tt.code || r.stdout != "" || !strings.Contains(r.stderr, tt.want) {
			t.Errorf("%s: exit %d, want %d and %q\n%s\n%s", name, r.code, tt.code, tt.want, r.stdout, r.stderr)
		}
	}
	if r := exec(t, nil, "db", "export", "--offline-bundle", filepath.Join(dir, "b"), "--db-path", db+".none"); r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "no vulnerability database") {
		t.Errorf("export without a database: exit %d\n%s", r.code, r.stderr)
	}
	if after, _ := os.ReadFile(db); string(after) != string(before) || b.Requests.Load() != 0 {
		t.Errorf("the database was changed or the network used (%d requests)", b.Requests.Load())
	}
}

func TestDBBuildSchema(t *testing.T) {
	fakeOSV(t)
	fakeKEV(t)
	db := filepath.Join(t.TempDir(), storage.FileName)
	r := exec(t, nil, "db", "build", "--ecosystem", "Go", "--db-path", db, "-o", "json", "--quiet")
	if r.code != domain.ExitOK || r.stderr != "" {
		t.Fatalf("exit %d\n%s", r.code, r.stderr)
	}
	validateOutput(t, dbBuildSchemaFile, r.stdout)
}
