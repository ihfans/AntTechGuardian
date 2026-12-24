// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// TestFixCommits: a fixing commit of a real record is shown apart from the
// fixed versions, in scan and explain, and is called a commit.
func TestFixCommits(t *testing.T) {
	db := newTestDB(t, clock(), testEcosystems, osvRecord(t, "PYSEC-2023-74"))
	dir := temprepo.New(t, map[string]string{"requirements.txt": "requests==2.30.0\n"}, temprepo.Options{})
	want := scanFixCommit{Repo: "https://github.com/psf/requests", Commit: "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"}

	rep := decodeScan(t, scanIn(t, dir, "scan", "--db-path", db, "--output", "json"))
	f := rep.Findings[0]
	if len(f.FixCommits) != 1 || f.FixCommits[0] != want || len(f.FixedVersions) != 1 || f.FixedVersions[0] != "2.31.0" || !f.Risk.FixAvail {
		t.Errorf("finding: commits %v versions %v available %v", f.FixCommits, f.FixedVersions, f.Risk.FixAvail)
	}
	for _, lang := range []string{"en", "id"} {
		var lines []string
		for _, args := range [][]string{{"scan"}, {"explain", "PYSEC-2023-74"}} {
			r := scanIn(t, dir, append(args, "--db-path", db, "--lang", lang)...)
			for l := range strings.SplitSeq(r.stdout, "\n") {
				if strings.Contains(l, "2.31.0") || strings.Contains(l, want.Commit) {
					lines = append(lines, args[0]+": "+strings.TrimSpace(l))
				}
			}
		}
		golden.AssertString(t, "fix_commits."+lang+".txt", strings.Join(lines, "\n")+"\n")
	}

	// A project that does not use the package still sees the commit.
	other := temprepo.New(t, map[string]string{"requirements.txt": "idna==3.7\n"}, temprepo.Options{})
	if r := scanIn(t, other, "explain", "PYSEC-2023-74", "--db-path", db); !strings.Contains(r.stdout, "not a released version): "+want.Repo+" "+want.Commit) {
		t.Errorf("explain without the package:\n%s", r.stdout)
	}
}

// TestFixCommitsText: long lists are cut with a count, and control
// characters of an advisory cannot reach the terminal.
func TestFixCommitsText(t *testing.T) {
	a := testApp(t)
	cs := fixCommitsJSON([]domain.FixCommit{{Repo: "https://a.example/\x1b[2J", Commit: "1"}, {Repo: "r", Commit: "2"}, {Repo: "r", Commit: "3"}, {Repo: "r", Commit: "4"}, {Repo: "r", Commit: "5"}})
	text := a.fixCommitsText(cs)
	if strings.Contains(text, "\x1b") || !strings.Contains(text, "and 2 more") || strings.Contains(text, "r 4") {
		t.Errorf("text = %q", text)
	}
	if a.fixCommitsText(nil) != "" {
		t.Error("text without commits")
	}
}
