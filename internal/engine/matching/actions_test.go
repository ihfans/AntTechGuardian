// SPDX-License-Identifier: AGPL-3.0-or-later

package matching

import (
	"slices"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

const actionSHA = "0123456789abcdef0123456789abcdef01234567"

// actionUse is one "uses:" line: the reference, its file and its line.
type actionUse struct {
	ref, file string
	line      int
	comment   string
}

func actionGraph(t *testing.T, uses ...actionUse) *graph.Graph {
	t.Helper()
	dg := domain.NewDependencyGraph()
	for _, u := range uses {
		name, ref, _ := strings.Cut(u.ref, "@")
		parts := strings.SplitN(name, "/", 3)
		repo := parts[0] + "/" + parts[1]
		loc := domain.Location{Path: u.file, Line: u.line}
		p, err := domain.NewPackage("pkg:github/"+repo+"@"+strings.ReplaceAll(ref, "/", "%2F"), repo, domain.ScopeUnknown, domain.RelationshipDirect, loc)
		if err != nil {
			t.Fatal(err)
		}
		p.Resolved = u.ref
		p.Unresolved = domain.ClassifyGitRef(ref) != domain.GitRefCommit && strings.Count(ref, ".") < 2
		p.Origins = []domain.Origin{{Location: loc, Resolved: u.ref, VCS: true, VersionComment: u.comment}}
		if _, err := dg.AddPackage(p); err != nil {
			t.Fatal(err)
		}
	}
	g, err := graph.Build(&domain.ParseResult{Graph: dg})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func actionAdvisory(id, name string, events ...domain.RangeEvent) *domain.Advisory {
	return synthetic(id, domain.EcosystemGitHubActions, name, domain.RangeEcosystem, events...)
}

// TestActionPaths: an advisory about one action of a repository is reported
// where that action is used, and nowhere else.
func TestActionPaths(t *testing.T) {
	all := []domain.RangeEvent{{Introduced: "0"}, {Fixed: "2"}}
	src := &memSource{advs: []*domain.Advisory{
		actionAdvisory("TEST-REPO", "Acme/Tools", all...),
		actionAdvisory("TEST-SETUP", "acme/tools/Setup", all...),
		actionAdvisory("TEST-URL", "https://github.com/acme/tools/build", all...),
		actionAdvisory("TEST-UNUSED", "acme/tools/unused", all...),
		actionAdvisory("TEST-NESTED", "acme/tools/setup/nested", all...),
		actionAdvisory("TEST-OTHER", "acme/tools-extra", all...),
	}}
	res := match(t, src, actionGraph(t,
		actionUse{ref: "acme/tools/build@v1.0.0", file: "a.yml", line: 4},
		actionUse{ref: "acme/tools/setup@v1.0.0", file: "a.yml", line: 9},
		actionUse{ref: "ACME/tools/setup@v1.0.0", file: "b.yml", line: 5},
	))
	var got []string
	for _, f := range res.Findings {
		got = append(got, string(f.AdvisoryID)+" "+f.Location.Path+":"+string(rune('0'+f.Location.Line)))
	}
	slices.Sort(got)
	want := []string{"TEST-REPO a.yml:4", "TEST-REPO b.yml:5", "TEST-SETUP a.yml:9", "TEST-SETUP b.yml:5", "TEST-URL a.yml:4"}
	if !slices.Equal(got, want) || res.Packages != 1 || len(res.Undetermined) != 0 {
		t.Errorf("findings %v, want %v; packages %d undetermined %+v", got, want, res.Packages, res.Undetermined)
	}
}

// TestActionsWithoutVersion: a commit and a name that moves are not
// compared, not even when a range covers every version or cannot be
// evaluated, and the comment next to a commit decides nothing.
func TestActionsWithoutVersion(t *testing.T) {
	git := actionAdvisory("TEST-GIT", "acme/tool", domain.RangeEvent{Introduced: "0"})
	git.Affected[0].Ranges = append(git.Affected[0].Ranges, domain.Range{
		Type: domain.RangeGit, Repo: "https://example.invalid/repo", Events: []domain.RangeEvent{{Introduced: "0"}},
	})
	withdrawn := actionAdvisory("TEST-WITHDRAWN", "acme/tool", domain.RangeEvent{Introduced: "0"})
	withdrawn.Withdrawn = withdrawn.Provenance.FetchedAt
	src := &memSource{advs: []*domain.Advisory{git, withdrawn, actionAdvisory("TEST-PATH", "acme/tool/sub", domain.RangeEvent{Introduced: "0"})}}

	res := match(t, src, actionGraph(t,
		actionUse{ref: "acme/tool@" + actionSHA, file: "a.yml", line: 1, comment: "v1.0.0"},
		actionUse{ref: "acme/tool@v1", file: "a.yml", line: 2},
		actionUse{ref: "acme/tool@main", file: "a.yml", line: 3},
		actionUse{ref: "acme/tool/other@v2", file: "a.yml", line: 4},
		actionUse{ref: "acme/tool/sub@v2", file: "a.yml", line: 5},
		actionUse{ref: "acme/none@" + actionSHA, file: "a.yml", line: 6, comment: "v3"},
	))
	if len(res.Findings) != 0 || len(res.Undetermined) != 0 || len(res.ExitReasons()) != 0 || res.Packages != 0 {
		t.Fatalf("findings %d undetermined %+v packages %d", len(res.Findings), res.Undetermined, res.Packages)
	}
	type row struct {
		declared, comment string
		line, advisories  int
	}
	var got []row
	for _, n := range res.NotChecked {
		got = append(got, row{n.Declared, n.VersionComment, n.Location.Line, len(n.Advisories)})
	}
	want := []row{{actionSHA, "v1.0.0", 1, 1}, {"v1", "", 2, 1}, {"main", "", 3, 1}, {"v2", "", 4, 2}, {actionSHA, "v3", 6, 0}}
	if !slices.Equal(got, want) {
		t.Errorf("not checked %+v, want %+v", got, want)
	}
}

func TestComparable(t *testing.T) {
	for _, tt := range []struct {
		eco        domain.Ecosystem
		version    string
		unresolved bool
		want       bool
	}{
		{domain.EcosystemGitHubActions, "v1.2.3", false, true},
		{domain.EcosystemGitHubActions, actionSHA, false, false},
		{domain.EcosystemGitHubActions, "abcdef0", false, false},
		{domain.EcosystemGitHubActions, "v1", true, false},
		{domain.EcosystemNPM, "1.2.3", false, true},
		{domain.EcosystemNPM, actionSHA, false, true}, // the evaluator rejects it, visibly
		{domain.EcosystemNPM, "^1.2.3", true, false},
	} {
		if got := Comparable(&domain.Package{Ecosystem: tt.eco, Version: tt.version, Unresolved: tt.unresolved}); got != tt.want {
			t.Errorf("%s %s unresolved=%v: %v, want %v", tt.eco, tt.version, tt.unresolved, got, tt.want)
		}
	}
}
