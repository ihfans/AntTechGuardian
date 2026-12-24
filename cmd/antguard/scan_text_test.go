// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

var textNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// failingProject has a finding of every kind that a lockfile can cause: a
// vulnerable version that a synthetic KEV catalog lists, a missing hash and
// an internal package from the public registry.
func failingProject(t *testing.T) (dir, db string) {
	t.Helper()
	db = newTestDB(t, textNow.Add(-9*time.Hour), testEcosystems, osvRecord(t, "GHSA-c2qf-rxjj-qqgw"))
	addTestKEV(t, db, testKEVEntry("CVE-2022-25883", domain.RansomwareKnown))
	addTestReleases(t, db, domain.EcosystemNPM, textNow, textNow.Add(-time.Hour),
		storage.Release{Name: "acme-utils", Version: "1.0.0", Published: textNow.Add(-24 * time.Hour)})
	dir = temprepo.New(t, map[string]string{
		".antguard.yaml": "internal_packages:\n  npm: [acme-*]\n",
		"package.json":   `{"name":"app","dependencies":{"semver":"^7.0.0","acme-utils":"^1.0.0"}}`,
		"package-lock.json": `{
  "name": "app", "lockfileVersion": 3, "packages": {
    "": {"name": "app", "dependencies": {"semver": "^7.0.0", "acme-utils": "^1.0.0"}},
    "node_modules/semver": {"version": "7.5.1",
      "resolved": "https://registry.npmjs.org/semver/-/semver-7.5.1.tgz"},
    "node_modules/acme-utils": {"version": "1.0.0", "integrity": "` + testIntegrity + `",
      "resolved": "https://registry.npmjs.org/acme-utils/-/acme-utils-1.0.0.tgz"}
  }
}`,
	}, temprepo.Options{})
	return dir, db
}

// TestScanTextGolden fixes the whole report of the outcomes a reader must
// be able to tell apart: findings that fail, no finding, and an incomplete
// scan.
func TestScanTextGolden(t *testing.T) {
	setClock(t, textNow)
	failDir, failDB := failingProject(t)

	cleanDB := newTestDB(t, textNow.Add(-9*time.Hour), testEcosystems)
	cleanDir := temprepo.New(t, npmLock("7.5.2"), temprepo.Options{})

	// The database has no npm data, and Gemfile.lock is not supported.
	goDB := newTestDB(t, textNow.Add(-9*time.Hour), []domain.Ecosystem{domain.EcosystemGo})
	files := npmLock("7.5.1")
	files["Gemfile.lock"] = "GEM\n"
	incompleteDir := temprepo.New(t, files, temprepo.Options{})

	for _, tt := range []struct {
		name, dir, db string
		code          domain.ExitCode
	}{
		{"findings", failDir, failDB, domain.ExitPolicyFail},
		{"clean", cleanDir, cleanDB, domain.ExitOK},
		{"incomplete", incompleteDir, goDB, domain.ExitIncomplete},
	} {
		for _, lang := range []string{"en", "id"} {
			r := scanIn(t, tt.dir, "scan", "--db-path", tt.db, "--lang", lang)
			if r.code != tt.code {
				t.Errorf("%s: exit %d, want %d; stderr: %s", tt.name, r.code, tt.code, r.stderr)
			}
			if !attribution.InTerminal(r.stdout) || strings.Contains(r.stdout, "\x1b") {
				t.Errorf("%s: attribution missing or colors in piped output:\n%s", tt.name, r.stdout)
			}
			golden.AssertString(t, "scan_text_"+tt.name+"."+lang+".txt", r.stdout)
		}
	}
}

// TestScanTextNotCheckedIsNotZero: without a database the summary must not
// read as "0 vulnerabilities".
func TestScanTextNotCheckedIsNotZero(t *testing.T) {
	dir := temprepo.New(t, npmLock("7.5.1"), temprepo.Options{})
	r := scanIn(t, dir, "scan", "--db-path", t.TempDir()+"/none.sqlite")
	if r.code != domain.ExitIncomplete {
		t.Fatalf("exit %d, want 3", r.code)
	}
	for _, label := range []string{"Malicious packages", "Known vulnerabilities", "Exploited (CISA KEV)"} {
		if !regexp.MustCompile(regexp.QuoteMeta(label) + ` +: NOT CHECKED\n`).MatchString(r.stdout) {
			t.Errorf("%s is not shown as unchecked:\n%s", label, r.stdout)
		}
	}
}

// testApp is an English app with the default configuration.
func testApp(t *testing.T) *app {
	t.Helper()
	loc, err := i18n.New("en")
	if err != nil {
		t.Fatal(err)
	}
	return &app{loc: loc, cfg: config.Defaults()}
}

// TestScanTextColor: colors only decorate. Without them every character of
// the report is the same.
func TestScanTextColor(t *testing.T) {
	setClock(t, textNow)
	dir, db := failingProject(t)
	rep := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
	render := func(color bool) string {
		a := testApp(t)
		a.colorOut = color
		var b strings.Builder
		if err := a.writeScanText(&b, rep, &scanner.Result{}); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	plain, colored := render(false), render(true)
	if !strings.Contains(colored, "\x1b[31m✖ critical 1\x1b[0m") || !strings.Contains(colored, "\x1b[31m✖ Policy: FAILED") {
		t.Errorf("no colors:\n%q", colored)
	}
	if got := regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(colored, ""); got != plain {
		t.Errorf("colors change the text:\n%s\nplain:\n%s", got, plain)
	}
}

// TestTallyCountsEveryCheck: the total covers all checks, and a finding
// without a verdict counts as failing.
func TestTallyCountsEveryCheck(t *testing.T) {
	warn := &scanVerdict{Action: domain.PolicyWarn}
	ignore := &scanVerdict{Action: domain.PolicyIgnore}
	rep := scanReport{
		Findings: []scanFinding{
			{Kind: string(domain.FindingMalicious), Check: checkAdvisory, Risk: &scanRisk{Level: domain.RiskCritical}},
			{Kind: string(domain.FindingVulnerability), Check: checkAdvisory, Risk: &scanRisk{Level: domain.RiskLow, FixAvail: true}, Policy: warn},
			{Check: checkCooldown, Release: &scanRelease{Status: releaseViolation}, Policy: &scanVerdict{Action: domain.PolicyFail}},
			{Check: checkCooldown, Release: &scanRelease{Status: releaseExcepted}, Policy: ignore},
			{Check: checkCooldown, Release: &scanRelease{Status: releaseExempt}, Policy: warn},
			{Check: checkIntegrity, Risk: &scanRisk{Level: domain.RiskMedium}, Policy: warn},
			{Check: checkConfusion, Risk: &scanRisk{Level: domain.RiskHigh}},
		},
	}
	got := tallyFindings(&rep)
	if got.Total != 7 || got.Failing != 3 || got.Warning != 3 || got.Accepted != 1 {
		t.Errorf("actions = %+v", got)
	}
	if got.Malicious != 1 || got.Vulnerabilities != 1 || got.Fixable != 1 || got.TooNew != 1 || got.Cooldown != 3 || got.Unrated != 3 || got.Integrity != 1 || got.Confusion != 1 {
		t.Errorf("kinds = %+v", got)
	}
}
