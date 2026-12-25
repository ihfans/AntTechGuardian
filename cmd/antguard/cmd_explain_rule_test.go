// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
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
	for _, bad := range []string{"AG-LOCK-007", "AG-LOCK-", "AG-LOCK-0061"} {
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
