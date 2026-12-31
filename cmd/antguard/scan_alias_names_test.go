// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
)

// TestOpenAliasNames: aliases that only a lockfile declares are named, in a
// list with a limit, and text of the lockfile is escaped.
func TestOpenAliasNames(t *testing.T) {
	const file = "package-lock.json"
	res := &lockintegrity.Result{
		Records: 200, Aliases: map[string][]lockintegrity.OpenAlias{file: {{Name: "a\x1b[31m", Package: "b\u202e", Version: "1.0.0", Line: 3}}},
		Gaps: []lockintegrity.Gap{{Path: file, Check: lockintegrity.CheckIdentity, Reason: lockintegrity.GapAlias, Packages: 150}},
	}
	for i := range 149 {
		res.Aliases[file] = append(res.Aliases[file], lockintegrity.OpenAlias{Name: fmt.Sprint("n", i), Package: "p", Version: "1.0.0"})
	}
	rep := scanReport{Integrity: newIntegrityReport(res)}
	gap := rep.Integrity.NotChecked[0]
	if len(gap.Aliases) != maxReportedAliases || gap.AliasesTotal != 150 || gap.Aliases[0].Line != 3 {
		t.Errorf("aliases: %d of %d, first %+v", len(gap.Aliases), gap.AliasesTotal, gap.Aliases[0])
	}
	var b strings.Builder
	testApp(t).writeIntegrityText(&b, &rep)
	out := b.String()
	if !strings.Contains(out, `"a\x1b[31m" is "b\u202e" 1.0.0`) || strings.ContainsAny(out, "\x1b\u202e") ||
		strings.Count(out, " is p 1.0.0") != maxListedAliases-1 || !strings.Contains(out, "145") {
		t.Errorf("text:\n%s", out)
	}
}

// TestExplainNamesOpenAliases: the names come from the lockfile of a project.
func TestExplainNamesOpenAliases(t *testing.T) {
	r, rep := explainIn(t, aliasRepo(t), t.TempDir()+"/none.sqlite", "AG-LOCK-006")
	if n := rep.Integrity.NotChecked; len(n) != 1 || n[0].AliasesTotal != 1 || n[0].Aliases[0].InstalledAs != "bar" || n[0].Aliases[0].Name != "real-bar" {
		t.Errorf("not checked = %+v\n%s", n, r.stdout)
	}
}
