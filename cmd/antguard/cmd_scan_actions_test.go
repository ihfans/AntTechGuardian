// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

const testActionSHA = "0123456789abcdef0123456789abcdef01234567"

// TestScanActionsAreNotMatched: the actions of a workflow are packages, but
// a git ref is not compared with advisories yet. They must be listed as not
// matched, also when the database happens to have advisories for them, and
// "explain" must not call them unaffected.
func TestScanActionsAreNotMatched(t *testing.T) {
	adv := osvRecord(t, "GHSA-c2qf-rxjj-qqgw")
	adv.ID, adv.Aliases = "GHSA-2222-2222-2222", nil // synthetic
	adv.Affected = []domain.Affected{{Ecosystem: domain.EcosystemGitHubActions, Name: "acme/Tool/setup", Versions: []string{"1.0.0"}}}
	db := newTestDB(t, time.Now(), append([]domain.Ecosystem{domain.EcosystemGitHubActions}, testEcosystems...), adv)
	dir := temprepo.New(t, map[string]string{
		".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n" +
			"      - uses: Acme/tool/setup@" + testActionSHA + " # v1.0.0\n      - uses: acme/other@v4\n      - uses: ./missing\n",
		"requirements.txt": "flask==3.0.0\n",
	}, temprepo.Options{})

	r := scanIn(t, dir, "scan", "--db-path", db, "--output", "json")
	rep := decodeScan(t, r)
	if r.code != domain.ExitOK || rep.Summary.Packages != 3 || rep.Summary.Compared != 1 || rep.Summary.NotMatched != 2 || len(rep.Findings) != 0 {
		t.Fatalf("exit %d summary %+v; stderr: %s", r.code, rep.Summary, r.stderr)
	}
	kinds := map[string]string{}
	for _, p := range rep.Packages {
		kinds[p.PURL] = p.RefKind
	}
	if kinds["pkg:github/acme/tool@"+testActionSHA] != "commit" || kinds["pkg:github/acme/other@v4"] != "tag_or_branch" || kinds["pkg:pypi/flask@3.0.0"] != "" {
		t.Errorf("ref kinds: %v", kinds)
	}
	if len(rep.Unresolved) != 1 || rep.Unresolved[0].Source != "./missing" || rep.Unresolved[0].Line != 8 {
		t.Errorf("unresolved: %+v", rep.Unresolved)
	}
	for lang, want := range map[string]string{"en": "Not matched (these ecosystems", "id": "Tidak dicocokkan (ekosistem"} {
		r = scanIn(t, dir, "--lang", lang, "scan", "--db-path", db)
		if !strings.Contains(r.stdout, want) || !strings.Contains(r.stdout, "acme/other v4 (GitHub Actions)") {
			t.Errorf("%s text:\n%s", lang, r.stdout)
		}
	}

	r, ex := explainIn(t, dir, db, "GHSA-2222-2222-2222")
	if r.code != domain.ExitIncomplete || ex.Status != explainNotChecked || len(ex.NotAffected) != 0 || len(ex.NotChecked) != 1 ||
		ex.NotChecked[0].Name != "Acme/tool" || ex.NotChecked[0].Line != 6 {
		t.Errorf("explain: exit %d status %s not checked %+v not affected %+v", r.code, ex.Status, ex.NotChecked, ex.NotAffected)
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
