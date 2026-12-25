// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

const testActionSHA = "0123456789abcdef0123456789abcdef01234567"

// actionsProject uses actions with published advisories in every form that
// matters: tags inside and outside the affected ranges, a commit whose
// comment names an affected version, and names that move.
func actionsProject(t *testing.T) (dir, db string) {
	t.Helper()
	var advs []*domain.Advisory
	for _, id := range []string{
		"GHSA-mrrh-fwg8-r2c3", "GHSA-mcph-m25j-8j63", "GHSA-p756-rfxh-x63h", "GHSA-r79c-pqj3-577x", "GHSA-hw6r-g8gj-2987",
		"GHSA-qmg3-hpqr-gqvc",
	} {
		adv := osvRecord(t, id)
		adv.Provenance.FetchedAt = textNow.Add(-9 * time.Hour)
		advs = append(advs, adv)
	}
	db = newTestDB(t, textNow.Add(-9*time.Hour), testEcosystems, advs...)
	dir = temprepo.New(t, map[string]string{
		".github/workflows/affected.yml": "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n" +
			"      - uses: TJ-Actions/changed-files@v45.0.7\n" +
			"      - uses: azure/setup-kubectl@refs/tags/v2.0.0\n" +
			"      - uses: super-linter/super-linter/slim@v8.0.0\n",
		".github/workflows/fixed.yml": "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n" +
			"      - uses: tj-actions/changed-files@v46.0.1\n" +
			"      - uses: azure/setup-kubectl@v3.0.0\n" +
			"      - uses: acme/other@v1.2.3\n",
		".github/workflows/unknown.yml": "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n" +
			"      - uses: tj-actions/changed-files@" + testActionSHA + " # v45.0.7\n" +
			"      - uses: tj-actions/changed-files@v45\n" +
			"      - uses: reviewdog/action-setup@v1\n" +
			"      - uses: pytorch/pytorch/.github/actions/filter-test-configs@main\n" +
			"      - uses: pytorch/pytorch/.github/actions/other@viable/strict\n" +
			"      - uses: acme/pinned@" + testActionSHA + "\n",
	}, temprepo.Options{})
	return dir, db
}

// TestScanActions: an action with an exact version is compared like any
// other package. A commit and a name that moves are shown as not checked:
// they are neither findings nor failed evaluations.
func TestScanActions(t *testing.T) {
	setClock(t, textNow)
	dir, db := actionsProject(t)

	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitPolicyFail || rep.Summary.Packages != 12 || rep.Summary.Compared != 6 || rep.Summary.NotMatched != 0 ||
		rep.Summary.Undetermined != 0 {
		t.Fatalf("exit %d summary %+v; stderr: %s", r.code, rep.Summary, r.stderr)
	}
	got := map[string]string{}
	for _, f := range rep.findingsOf(checkAdvisory) {
		got[f.AdvisoryID+" "+f.Package.PURL] = fmt.Sprintf("%s:%d %s", f.Location.Path, f.Location.Line, strings.Join(f.FixedVersions, ","))
		if f.Confidence.AffectedVersion != domain.ConfidenceMedium {
			t.Errorf("%s: confidence of a tag is %v", f.AdvisoryID, f.Confidence.AffectedVersion)
		}
	}
	want := map[string]string{
		"GHSA-mrrh-fwg8-r2c3 pkg:github/tj-actions/changed-files@v45.0.7":         ".github/workflows/affected.yml:6 46.0.1",
		"GHSA-p756-rfxh-x63h pkg:github/azure/setup-kubectl@refs%2Ftags%2Fv2.0.0": ".github/workflows/affected.yml:7 3",
		"GHSA-r79c-pqj3-577x pkg:github/super-linter/super-linter@v8.0.0":         ".github/workflows/affected.yml:8 8.3.1",
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("findings (-want +got):\n%s", d)
	}
	notChecked := map[string]string{}
	for _, n := range rep.NotChecked {
		notChecked[n.Name+"@"+n.Declared] = fmt.Sprintf("%d %s %s %d", n.Line, n.RefKind, n.VersionComment, len(n.Advisories))
	}
	if d := cmp.Diff(map[string]string{
		"tj-actions/changed-files@" + testActionSHA: "6 commit v45.0.7 2",
		"tj-actions/changed-files@v45":              "7 tag_or_branch  2",
		"reviewdog/action-setup@v1":                 "8 tag_or_branch  1",
		"pytorch/pytorch@main":                      "9 tag_or_branch  1",
	}, notChecked); d != "" {
		t.Errorf("not checked (-want +got):\n%s", d)
	}
	compared := 0
	for _, p := range rep.Packages {
		if p.Compared {
			compared++
		}
		if p.Compared && p.RefKind == "commit" {
			t.Errorf("%s has no version, but was compared", p.PURL)
		}
	}
	if compared != rep.Summary.Compared {
		t.Errorf("%d packages compared, summary says %d", compared, rep.Summary.Compared)
	}
	for _, lang := range []string{"en", "id"} {
		golden.AssertString(t, "scan_text_actions."+lang+".txt", scanIn(t, dir, "--lang", lang, "scan", "--db-path", db).stdout)
	}
}

// TestScanUncheckedActionsKeepExitCode: actions without a version never
// fail the scan, whatever advisories exist and also in CI.
func TestScanUncheckedActionsKeepExitCode(t *testing.T) {
	setClock(t, textNow)
	dir, db := actionsProject(t)
	for _, f := range []string{"affected.yml", "fixed.yml"} {
		if err := os.Remove(filepath.Join(dir, ".github", "workflows", f)); err != nil {
			t.Fatal(err)
		}
	}
	r := scanIn(t, dir, "--ci", "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitOK || len(rep.Exit.Reasons) != 0 || len(rep.findingsOf(checkAdvisory)) != 0 || len(rep.Undetermined) != 0 ||
		rep.Summary.Compared != 0 || rep.Summary.NotChecked != 4 || rep.Summary.Vulnerabilities != nil {
		t.Errorf("exit %d %+v summary %+v", r.code, rep.Exit, rep.Summary)
	}
	for lang, want := range map[string]string{"en": "No package was compared by version", "id": "Tidak ada paket yang dicocokkan menurut versi"} {
		if r := scanIn(t, dir, "--lang", lang, "scan", "--db-path", db); !strings.Contains(r.stdout, want) {
			t.Errorf("%s text:\n%s", lang, r.stdout)
		}
	}
}

// TestScanActionUndetermined: for an exact version, a range that cannot be
// evaluated fails closed like in every ecosystem.
func TestScanActionUndetermined(t *testing.T) {
	db := newTestDB(t, time.Now(), testEcosystems, osvRecord(t, "GHSA-5xjx-3w67-w9x9"), osvRecord(t, "GHSA-qmg3-hpqr-gqvc"))
	for ref, want := range map[string]struct {
		code         domain.ExitCode
		undetermined int
	}{
		"pypa/gh-action-pypi-publish@v1.14.2":          {domain.ExitPolicyFail, 0},
		"pypa/gh-action-pypi-publish@v1.14.3":          {domain.ExitIncomplete, 1}, // fixed, but there is a git range too
		"pypa/gh-action-pypi-publish@release/v1":       {domain.ExitOK, 0},
		"pypa/gh-action-pypi-publish@" + testActionSHA: {domain.ExitOK, 0},
		"reviewdog/action-setup@v1.3.0":                {domain.ExitIncomplete, 1}, // "1" can be the series
		"reviewdog/action-setup@v2.0.0":                {domain.ExitOK, 0},
	} {
		dir := temprepo.New(t, map[string]string{
			".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - uses: " + ref + "\n",
		}, temprepo.Options{})
		r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
		rep := decodeScan(t, r)
		if r.code != want.code || len(rep.Undetermined) != want.undetermined {
			t.Errorf("%s: exit %d, undetermined %+v; want %+v", ref, r.code, rep.Undetermined, want)
		}
	}
}

// TestScanActionsNeedData: a workflow cannot be judged without the
// advisories of GitHub Actions, and the message has the command to get them.
func TestScanActionsNeedData(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - uses: acme/tool@" + testActionSHA + "\n",
	}, temprepo.Options{})
	const command = `antguard db update --source osv-direct --ecosystem "GitHub Actions"`
	for name, db := range map[string]string{
		"no data":     newTestDB(t, time.Now(), []domain.Ecosystem{domain.EcosystemGo}),
		"no database": filepath.Join(t.TempDir(), "none.sqlite"),
	} {
		for _, lang := range []string{"en", "id"} {
			r := scanIn(t, dir, "--lang", lang, "scan", "--db-path", db)
			if r.code != domain.ExitIncomplete || !strings.Contains(r.stdout, command) ||
				strings.Contains(r.stdout, "No advisory in the database") || strings.Contains(r.stdout, "Tidak ada advisory di database") {
				t.Errorf("%s %s: exit %d\n%s", name, lang, r.code, r.stdout)
			}
		}
	}
}

// TestExplainActions: "explain" agrees with the scan and never calls an
// action unaffected whose version is not known.
func TestExplainActions(t *testing.T) {
	setClock(t, textNow)
	dir, db := actionsProject(t)

	r, ex := explainIn(t, dir, db, "CVE-2025-30066")
	if r.code != domain.ExitIncomplete || ex.Status != explainAffected || len(ex.Findings) != 1 || ex.Findings[0].MinimumFixed != "46.0.1" ||
		len(ex.NotChecked) != 2 || len(ex.NotAffected) != 1 || ex.NotAffected[0].Package.Version != "v46.0.1" {
		t.Errorf("exit %d status %s findings %d not checked %+v not affected %+v", r.code, ex.Status, len(ex.Findings), ex.NotChecked, ex.NotAffected)
	}
	r, ex = explainIn(t, dir, db, "GHSA-hw6r-g8gj-2987")
	if r.code != domain.ExitIncomplete || ex.Status != explainNotChecked || len(ex.NotChecked) != 1 || ex.NotChecked[0].Line != 9 || len(ex.NotAffected) != 0 {
		t.Errorf("exit %d status %s not checked %+v not affected %+v", r.code, ex.Status, ex.NotChecked, ex.NotAffected)
	}
	for _, lang := range []string{"en", "id"} {
		golden.AssertString(t, "explain_actions."+lang+".txt", explainText(t, dir, db, "--lang", lang, "GHSA-mrrh-fwg8-r2c3").stdout)
	}

	if r := execIn(t, t.Context(), dir, nil, "why", "TJ-ACTIONS/Changed-Files"); r.code != domain.ExitOK || strings.Count(r.stdout, "pkg:github/tj-actions/changed-files@") < 4 {
		t.Errorf("why: exit %d\n%s", r.code, r.stdout)
	}
}

// TestScanBrokenWorkflow: a workflow that cannot be read completely fails
// the scan, also with --allow-partial.
func TestScanBrokenWorkflow(t *testing.T) {
	dir := temprepo.New(t, map[string]string{
		".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - uses: acme/tool\n",
	}, temprepo.Options{})
	for _, args := range [][]string{{"scan"}, {"scan", "--allow-partial"}} {
		r := scanIn(t, dir, args...)
		if r.code != domain.ExitIncomplete || !strings.Contains(r.stdout, "line 4: uses") {
			t.Errorf("%v: exit %d\n%s", args, r.code, r.stdout)
		}
	}
}

// TestUpperBoundOutsideOfRange: GHSA-vqf5-2xx6-9wfm affects
// github/codeql-action from 2.26.11 without an end, and says "< 3.0.0" next to
// the range. "scan" applies that bound and "explain" says so.
func TestUpperBoundOutsideOfRange(t *testing.T) {
	setClock(t, textNow)
	adv := osvRecord(t, "GHSA-vqf5-2xx6-9wfm")
	adv.Provenance.FetchedAt = textNow.Add(-time.Hour)
	db := newTestDB(t, textNow.Add(-time.Hour), testEcosystems, adv)
	project := func(version string) string {
		return temprepo.New(t, map[string]string{
			".github/workflows/ci.yml": "jobs:\n  a:\n    steps:\n      - uses: github/codeql-action/init@" + version + "\n",
		}, temprepo.Options{})
	}
	fixed, affected := project("v4.39.7"), project("v2.28.1")
	for _, tt := range []struct {
		dir      string
		code     domain.ExitCode
		findings int
	}{{fixed, domain.ExitOK, 0}, {affected, domain.ExitPolicyFail, 1}} {
		r := scanIn(t, tt.dir, "scan", "--db-path", db, "--output", "json")
		rep := decodeScan(t, r)
		if r.code != tt.code || len(rep.findingsOf(checkAdvisory)) != tt.findings {
			t.Errorf("want %d findings, got exit %d\n%s", tt.findings, r.code, r.stdout)
		}
	}

	r, rep := explainIn(t, fixed, db, "CVE-2025-24362")
	if r.code != domain.ExitOK || rep.Status != explainNotAffected || len(rep.NotAffected) != 1 {
		t.Fatalf("exit %d status %s", r.code, rep.Status)
	}
	if d := cmp.Diff([]explainUpperBound{{
		AdvisoryID: "GHSA-vqf5-2xx6-9wfm", Source: "osv-direct/test", Range: "introduced 2.26.11", UpperBound: "< 3.0.0",
		Field: "database_specific.last_known_affected_version_range",
	}}, rep.NotAffected[0].UpperBounds); d != "" {
		t.Errorf("upper bounds (-want +got):\n%s", d)
	}
	if _, rep := explainIn(t, affected, db, "CVE-2025-24362"); rep.Status != explainAffected || rep.Findings[0].MinimumFixed != "3.28.3" {
		t.Errorf("v2.28.1: status %s", rep.Status)
	}
	for _, lang := range []string{"en", "id"} {
		golden.AssertString(t, "explain_bound_not_affected."+lang+".txt", explainText(t, fixed, db, "--lang", lang, "CVE-2025-24362").stdout)
		golden.AssertString(t, "explain_bound_affected."+lang+".txt", explainText(t, affected, db, "--lang", lang, "CVE-2025-24362").stdout)
	}
}
