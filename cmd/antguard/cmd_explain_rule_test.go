// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// aliasRepo is a project whose lockfile installs another package as "foo",
// and "bar" under a name that only the lockfile knows.
func aliasRepo(t *testing.T) string {
	name, lock := aliasLocks["pnpm 9.0"](aliasLock{foo: "evil", fooSpec: "npm:evil@1.0.0", bar: "real-bar", barSpec: "npm:real-bar@1.0.0"})
	return temprepo.New(t, map[string]string{
		"package.json": `{"dependencies": {"foo": "^1.0.0", "parent": "^1.0.0"}}`, name: lock,
		"web/package-lock.json": `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}, ` +
			`"node_modules/b": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/b/-/b-1.0.0.tgz"}}}`,
		"web/package.json": "{}",
	}, temprepo.Options{})
}

// TestExplainRule: a rule is explained without a database, with the findings
// of a scan under the same identifiers.
func TestExplainRule(t *testing.T) {
	dir := aliasRepo(t)
	none := filepath.Join(t.TempDir(), "none.sqlite")
	scan := decodeScan(t, scanIn(t, dir, "scan", "--db-path", none, "--output", "json"))
	for rule, want := range map[string]struct {
		status   string
		findings int
		gaps     int
	}{
		"AG-LOCK-006": {explainRuleFindings, 1, 1},
		"ag-lock-004": {explainRuleFindings, 1, 0},
		"AG-LOCK-003": {explainRuleClear, 0, 1},
	} {
		r, rep := explainIn(t, dir, none, rule)
		if r.code != domain.ExitOK || rep.Query.Kind != queryRule || rep.Query.ID != strings.ToUpper(rule) || rep.Status != want.status ||
			len(rep.Findings) != want.findings || len(rep.Integrity.NotChecked) != want.gaps {
			t.Errorf("%s: exit %d, %+v", rule, r.code, rep)
		}
		var ids []string
		for _, f := range scan.Findings {
			if f.RuleID == rep.Query.ID {
				ids = append(ids, f.ID)
			}
		}
		if len(ids) != len(rep.Findings) || len(ids) > 0 && ids[0] != rep.Findings[0].ID {
			t.Errorf("%s: a scan has %v, explain %+v", rule, ids, rep.Findings)
		}
	}
}

func TestExplainRuleGolden(t *testing.T) {
	dir := aliasRepo(t)
	for _, lang := range []string{"en", "id"} {
		var b strings.Builder
		for _, rule := range []string{"AG-LOCK-004", "AG-LOCK-006", "AG-LOCK-002"} {
			r := explainText(t, dir, filepath.Join(t.TempDir(), "none.sqlite"), "--lang", lang, rule)
			if r.code != domain.ExitOK {
				t.Errorf("%s: exit %d; stderr: %s", rule, r.code, r.stderr)
			}
			b.WriteString(r.stdout)
		}
		golden.AssertString(t, "explain_rule."+lang+".txt", b.String())
	}
}

func TestExplainRuleProblems(t *testing.T) {
	dir := aliasRepo(t)
	for _, bad := range []string{"AG-LOCK-007", "AG-LOCK-", "AG-LOCK-0061", "AG-CI-006", "AG-DEPCONF-", "AG-REL-002"} {
		r := scanIn(t, dir, "explain", bad)
		if r.code != domain.ExitUsage || r.stdout != "" || !strings.Contains(r.stderr, "AG-LOCK-001") {
			t.Errorf("%s: exit %d; stderr: %s", bad, r.code, r.stderr)
		}
	}
	// A file that cannot be read makes the answer incomplete.
	broken := temprepo.New(t, map[string]string{"package-lock.json": "{ not json"}, temprepo.Options{})
	r := scanIn(t, broken, "explain", "AG-LOCK-006", "--output", "json")
	if r.code != domain.ExitIncomplete || !strings.Contains(r.stdout, explainRuleClear) {
		t.Errorf("broken lockfile: exit %d\n%s", r.code, r.stdout)
	}
}

// TestExplainRulesComplete: every rule identifier in the code of the engine
// has an explanation, and there are no others.
func TestExplainRulesComplete(t *testing.T) {
	id := regexp.MustCompile(`"(AG-[A-Z]+-[0-9]{3})"`)
	found := map[string]bool{}
	err := filepath.WalkDir(filepath.Join("..", "..", "internal", "engine"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		data, err := os.ReadFile(p)
		for _, m := range id.FindAllStringSubmatch(string(data), -1) {
			found[m[1]] = true
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := slices.Sorted(maps.Keys(explainRules)), slices.Sorted(maps.Keys(found)); !slices.Equal(got, want) {
		t.Errorf("explained rules = %q, rules in the code = %q", got, want)
	}
	a := testApp(t)
	for rule, r := range explainRules {
		if r.text == "" || a.loc.T(r.text) == r.text || r.check == "" || !isRuleID(rule) {
			t.Errorf("%s has no explanation: %+v", rule, r)
		}
	}
}

// TestExplainOtherRules: the findings are those of a scan, and what a rule
// did not examine is visible.
func TestExplainOtherRules(t *testing.T) {
	files := hardeningFiles(t, "pinning", "checkout", "permissions", "injection")
	files["package-lock.json"] = `{"lockfileVersion": 3, "packages": {"": {}, "node_modules/acme-a": {"version": "1.0.0", ` +
		`"resolved": "https://registry.npmjs.org/acme-a/-/acme-a-1.0.0.tgz"}}}`
	files["package.json"] = "{}"
	files[".antguard.yaml"] = "internal_packages:\n  npm: [acme-a]\n"
	dir := temprepo.New(t, files, temprepo.Options{})
	now := time.Now()
	db := newTestDB(t, now, testEcosystems)
	addTestReleases(t, db, domain.EcosystemNPM, now, now, storage.Release{Name: "acme-a", Version: "1.0.0", Published: now.Add(-time.Hour)})
	scan := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--allow-partial", "--output", "json"))
	for rule, r := range explainRules {
		if r.check == checkIntegrity {
			continue
		}
		res, rep := explainIn(t, dir, db, rule)
		var want, got []string
		for _, f := range scan.Findings {
			if f.RuleID == rule {
				want = append(want, f.ID)
			}
		}
		for _, f := range rep.Findings {
			got = append(got, f.ID)
		}
		if !slices.Equal(got, want) || (rep.Status == explainRuleFindings) != (len(want) > 0) {
			t.Errorf("%s: exit %d, status %s, findings %q, a scan has %q", rule, res.code, rep.Status, got, want)
		}
		if len(want) == 0 && rule != "AG-CI-002" && rule != "AG-DEPCONF-002" {
			t.Errorf("%s: the project has no finding to compare", rule)
		}
	}

	empty := temprepo.New(t, map[string]string{"package.json": "{}", "package-lock.json": files["package-lock.json"]}, temprepo.Options{})
	none := filepath.Join(t.TempDir(), "none.sqlite")
	for rule, want := range map[string]struct {
		code domain.ExitCode
		text string
	}{
		"AG-CI-005":      {domain.ExitOK, "nothing to check"},
		"AG-CI-002":      {domain.ExitOK, "nothing to check"},
		"AG-DEPCONF-001": {domain.ExitOK, "nothing to compare"},
		"AG-REL-001":     {domain.ExitIncomplete, "The database that this rule needs"},
	} {
		if r := explainText(t, empty, none, rule); r.code != want.code || !strings.Contains(r.stdout, want.text) {
			t.Errorf("%s: exit %d\n%s%s", rule, r.code, r.stdout, r.stderr)
		}
	}
	if r := explainText(t, dir, none, "AG-CI-002"); r.code != domain.ExitIncomplete {
		t.Errorf("AG-CI-002 without a database: exit %d\n%s", r.code, r.stdout)
	}
}
