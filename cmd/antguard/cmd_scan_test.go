// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// scanIn runs "antguard <args>" with dir as the working directory. Scans
// get a fresh test database without advisories (see withTestDB).
func scanIn(t *testing.T, dir string, args ...string) result {
	t.Helper()
	return execIn(t, context.Background(), dir, nil, withTestDB(t, args)...)
}

func decodeScan(t *testing.T, r result) scanReport {
	t.Helper()
	var rep scanReport
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("invalid JSON (%v):\n%s", err, r.stdout)
	}
	checkReport(t, r.stdout, &rep)
	return rep
}

func TestScanLockfileWithoutAdapterFailsClosed(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"Gemfile.lock": "GEM\n"}, temprepo.Options{})

	r := scanIn(t, dir, "scan", "--output", "json")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d, want 3; stderr: %s", r.code, r.stderr)
	}
	rep := decodeScan(t, r)
	if len(rep.Exit.Reasons) != 1 || rep.Exit.Reasons[0].Code != domain.ReasonCoverageUnsupported ||
		rep.Exit.Reasons[0].Message != "Gemfile.lock" || rep.Exit.Code != domain.ExitIncomplete {
		t.Errorf("exit = %+v, want one COVERAGE_UNSUPPORTED for Gemfile.lock", rep.Exit)
	}
	if rep.Coverage.Complete || len(rep.Coverage.Files) != 1 || rep.Coverage.Files[0].Status != "unsupported" ||
		rep.Coverage.Files[0].Ecosystem != "RubyGems" {
		t.Errorf("coverage = %+v", rep.Coverage)
	}
	if !rep.Attribution.Valid() {
		t.Errorf("attribution = %+v", rep.Attribution)
	}
	if !strings.Contains(r.stderr, "exit code 3") {
		t.Errorf("stderr does not explain the exit code: %q", r.stderr)
	}

	// The text form fails the same way and names the file.
	r = scanIn(t, dir, "scan", dir)
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stdout, "Gemfile.lock") ||
		!strings.Contains(r.stdout, "unsupported") || !attribution.InTerminal(r.stdout) {
		t.Errorf("text: exit %d\n%s", r.code, r.stdout)
	}
}

func TestScanAllowPartialIsRecorded(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"composer.lock": "{}", "Gemfile.lock": ""}, temprepo.Options{})

	r := scanIn(t, dir, "scan", "--allow-partial", "--output", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d, want 0; stderr: %s", r.code, r.stderr)
	}
	rep := decodeScan(t, r)
	if !rep.Coverage.AllowPartial || rep.Coverage.Complete || rep.Summary.Gaps != 2 || len(rep.Exit.Reasons) != 0 {
		t.Errorf("allow partial not recorded: coverage %+v summary %+v exit %+v", rep.Coverage, rep.Summary, rep.Exit)
	}

	r = scanIn(t, dir, "scan", "--allow-partial")
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "WARNING: --allow-partial") {
		t.Errorf("text: exit %d, no prominent warning:\n%s", r.code, r.stdout)
	}
}

// TestScanAllowPartialKeepsParseErrors: a broken lockfile fails the scan
// also with --allow-partial, while the unsupported file next to it is
// accepted.
func TestScanAllowPartialKeepsParseErrors(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"package-lock.json": "{broken", "Gemfile.lock": ""}, temprepo.Options{})

	rep := decodeScan(t, scanIn(t, dir, "scan", "--allow-partial", "--output", "json"))
	if rep.Exit.Code != domain.ExitIncomplete || len(rep.Exit.Reasons) != 1 ||
		rep.Exit.Reasons[0].Code != domain.ReasonParseError || !strings.Contains(rep.Exit.Reasons[0].Message, "package-lock.json") {
		t.Errorf("exit = %+v, want one PARSE_ERROR for package-lock.json", rep.Exit)
	}
	if rep.Summary.Gaps != 2 || rep.Summary.ParseErrors != 1 {
		t.Errorf("summary = %+v, want 2 gaps with 1 parse error", rep.Summary)
	}

	r := scanIn(t, dir, "scan", "--allow-partial")
	if r.code != domain.ExitIncomplete {
		t.Errorf("text: exit %d, want 3", r.code)
	}
	for _, want := range []string{"accepted the coverage gaps (1)", "Scan incomplete (exit code 3)"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	if !strings.Contains(r.stderr, "--allow-partial does not accept parse errors") {
		t.Errorf("stderr suggests the wrong way out: %q", r.stderr)
	}
}

// TestScanEmptyDirectory: nothing to scan is a successful scan (exit 0),
// and the summary says plainly that nothing was scanned instead of
// presenting it as a clean result.
func TestScanEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	r := scanIn(t, dir, "scan")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d; stderr: %s", r.code, r.stderr)
	}
	for _, want := range []string{"0 found", "nothing was scanned", "no vulnerability matching was needed"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	if !attribution.InTerminal(r.stdout) || r.stderr != "" {
		t.Errorf("attribution missing or unexpected stderr %q:\n%s", r.stderr, r.stdout)
	}
	rep := decodeScan(t, scanIn(t, dir, "scan", "-o", "json"))
	if !rep.Coverage.Complete || rep.Summary.Files != 0 || rep.Exit.Code != domain.ExitOK || rep.Exit.Reasons == nil {
		t.Errorf("JSON = %+v", rep)
	}
}

func TestScanQuietHidesAttribution(t *testing.T) {
	r := scanIn(t, t.TempDir(), "scan", "--quiet")
	if r.code != domain.ExitOK || attribution.InTerminal(r.stdout) || !strings.Contains(r.stdout, "nothing was scanned") {
		t.Errorf("exit %d:\n%s", r.code, r.stdout)
	}
	// JSON always carries the attribution metadata.
	rep := decodeScan(t, scanIn(t, t.TempDir(), "scan", "--quiet", "-o", "json"))
	if !rep.Attribution.Valid() {
		t.Error("JSON lost its attribution with --quiet")
	}
}

func TestScanUsageErrors(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"file.txt": "x"}, temprepo.Options{})
	for name, args := range map[string][]string{
		"missing path":   {"scan", "does-not-exist"},
		"file target":    {"scan", "file.txt"},
		"two paths":      {"scan", ".", "."},
		"bad output":     {"scan", "--output", "xml"},
		"unknown flag":   {"scan", "--deep-magic"},
		"partial typo":   {"scan", "--allow-partial=maybe"},
		"output no args": {"scan", "-o"},
	} {
		t.Run(name, func(t *testing.T) {
			r := scanIn(t, dir, args...)
			if r.code != domain.ExitUsage {
				t.Errorf("exit %d, want 2; stderr: %s", r.code, r.stderr)
			}
			if r.stdout != "" {
				t.Errorf("unexpected stdout: %s", r.stdout)
			}
		})
	}
}

func TestScanInterrupted(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"go.mod": "module x\n"}, temprepo.Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := execIn(t, ctx, dir, nil, "scan")
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stderr, "interrupted") {
		t.Errorf("exit %d, stderr %q; want 3 and an interrupted message", r.code, r.stderr)
	}
}

func TestScanIndonesian(t *testing.T) {
	dir := temprepo.New(t, map[string]string{"Gemfile.lock": "GEM\n"}, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--lang", "id")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d", r.code)
	}
	for _, want := range []string{"Cakupan", "tak didukung", "Scan tidak lengkap", "pencocokan kerentanan tidak diperlukan"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, r.stdout)
		}
	}
	if !attribution.InTerminal(r.stdout) {
		t.Error("attribution missing")
	}
}

// TestScanQuotesHostileFileNames checks that a file name holding terminal
// escape sequences is printed quoted, never raw.
func TestScanQuotesHostileFileNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("control characters are not allowed in Windows file names")
	}
	dir := t.TempDir()
	evil := filepath.Join(dir, "x\x1b[2Jy")
	if err := os.Mkdir(evil, 0o750); err != nil {
		t.Skipf("file system rejects the name: %v", err)
	}
	if err := os.WriteFile(filepath.Join(evil, "Gemfile.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := scanIn(t, dir, "scan")
	if strings.Contains(r.stdout, "\x1b") {
		t.Errorf("raw escape sequence in output:\n%q", r.stdout)
	}
	if !strings.Contains(r.stdout, `"x\x1b[2Jy/Gemfile.lock"`) {
		t.Errorf("file name not quoted:\n%s", r.stdout)
	}
}

// TestScanGoldenJSON locks the JSON report of a small repository with
// several well-known files, an ignored dependency tree and unrelated
// files.
func TestScanGoldenJSON(t *testing.T) {
	setClock(t, time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC))
	dir := temprepo.New(t, map[string]string{
		"go.mod":                          "module example.com/app\n",
		"go.sum":                          "",
		"web/package.json":                "{}",
		"web/package-lock.json":           "{}",
		"web/node_modules/a/package.json": "{}",
		".github/workflows/ci.yml":        "jobs: {a: {steps: [{uses: actions/checkout@v4}]}}\n",
		".gitlab-ci.yml":                  "a: {}\n",
		"Dockerfile":                      "FROM scratch\n",
		"README.md":                       "# app\n",
		"main.go":                         "package main\n",
	}, temprepo.Options{})
	db := newTestDB(t, textNow.Add(-9*time.Hour), testEcosystems)
	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d; stderr: %s", r.code, r.stderr)
	}
	out := strings.Replace(r.stdout, `"version": "`+buildinfo.Get().Version+`"`, `"version": "VERSION"`, 1)
	golden.AssertString(t, "scan.json", out)
}

// TestScanNPMLockfile runs the registered npm adapter end to end: the
// lockfile is parsed and the package.json next to it adds nothing.
func TestScanNPMLockfile(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"package.json": `{"dependencies":{"@acme/a":"^1.0.0"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{
			"":{"dependencies":{"@acme/a":"^1.0.0"}},
			"node_modules/@acme/a":{"version":"1.0.0","dependencies":{"b":"^2"},
				"resolved":"https://registry.npmjs.org/@acme/a/-/a-1.0.0.tgz","integrity":"` + testIntegrity + `"},
			"node_modules/b":{"version":"2.1.0",
				"resolved":"https://registry.npmjs.org/b/-/b-2.1.0.tgz","integrity":"` + testIntegrity + `"}}}`,
	}, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--output", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d; stderr: %s\n%s", r.code, r.stderr, r.stdout)
	}
	s := decodeScan(t, r).Summary
	if s.Files != 2 || s.Scanned != 2 || s.Packages != 2 || s.Direct != 1 || s.Transitive != 1 || s.Gaps != 0 {
		t.Errorf("summary = %+v", s)
	}
}

// TestScanPythonUnresolvedRequirements checks a Python project end to end:
// a pinned requirement is a package, an unpinned one is reported with low
// confidence instead of being given a version, and neither is a gap.
func TestScanPythonUnresolvedRequirements(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		"requirements.txt": "flask==3.0.0\nrequests>=2.31\n",
	}, temprepo.Options{})
	r := scanIn(t, dir, "scan", "--output", "json")
	if r.code != domain.ExitOK {
		t.Fatalf("exit %d; stderr: %s", r.code, r.stderr)
	}
	rep := decodeScan(t, r)
	if rep.Summary.Packages != 1 || rep.Summary.Direct != 1 || rep.Summary.Unresolved != 1 || !rep.Coverage.Complete {
		t.Errorf("summary = %+v coverage = %+v", rep.Summary, rep.Coverage)
	}
	if len(rep.Unresolved) != 1 || rep.Unresolved[0].Name != "requests" || rep.Unresolved[0].Specifier != ">=2.31" ||
		rep.Unresolved[0].Confidence != "low" || rep.Unresolved[0].Path != "requirements.txt" || rep.Unresolved[0].Line != 2 {
		t.Errorf("unresolved = %+v", rep.Unresolved)
	}

	r = scanIn(t, dir, "scan")
	if r.code != domain.ExitOK || !strings.Contains(r.stdout, "1 declared dependencies without a pinned version (low confidence)") ||
		!strings.Contains(r.stdout, "requests >=2.31 (requirements.txt:2)") {
		t.Errorf("text: exit %d\n%s", r.code, r.stdout)
	}
}
