// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"strings"
	"testing"
)

// TestCommentConditions: which "if" limits who can start a build of a pull
// request with a comment. None makes it safe, because the code can change
// after the comment.
func TestCommentConditions(t *testing.T) {
	const (
		high    = "high"
		limited = "medium " + ReasonComment
		never   = ""
		comment = "github.event.comment.author_association"
	)
	for _, tc := range []struct{ cond, want string }{
		{"", high},
		{"github.event.issue.pull_request", high},
		{"github.event.issue.pull_request != null", high},
		{"github.event.issue.pull_request.url != ''", high},
		{"contains(github.event.comment.body, '/test')", high},
		{"github.event.comment.body == '/test' && github.event.issue.state == 'open'", high},
		{"github.event_name == 'issue_comment'", high},

		// These only keep somebody else out.
		{"github.actor != 'dependabot[bot]'", high},
		{"'bot' != github.event.comment.user.login", high},
		{"github.event.comment.user.type != 'Bot'", high},
		{"github.event.sender.type == 'User' && github.event.comment.body == '/test'", high},
		{"github.event.comment.user.login == github.event.issue.user.login", high},
		{comment + " != 'NONE' && startsWith(github.event.comment.body, '/test')", high},
		{comment + " == 'CONTRIBUTOR'", high},
		{"contains(fromJSON('[\"MEMBER\", \"contributor\"]'), " + comment + ")", high},
		{comment + " == 'MEMBER' || github.event.comment.user.login == github.event.issue.user.login", high},

		{comment + " == 'MEMBER'", limited},
		{comment + " == 'OWNER' || " + comment + " == 'COLLABORATOR'", limited},
		{"${{ contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), " + comment + ") && contains(github.event.comment.body, '/test') }}", limited},
		{"contains('OWNER,MEMBER,COLLABORATOR', " + comment + ")", limited},
		{"github.event.issue.author_association == 'MEMBER'", limited},
		{"contains(fromJSON(vars.ROLES), " + comment + ")", limited},
		{"github.actor == 'maintainer'", limited},
		{"github.event.comment.user.type == 'Bot'", limited},
		{"github.event.comment.user.login == github.repository_owner", limited},
		{"!(github.actor == 'x' || github.actor == 'y')", limited},
		{"contains(github.event.issue.labels.*.name, 'safe')", limited},
		{"needs.check.outputs.ok == 'true'", limited},
		{"not valid ((", limited},

		{"!github.event.issue.pull_request", never},
		{"github.event.issue.pull_request == null", never},
		{"github.event_name == 'push' && " + comment + " == 'MEMBER'", never},
		{"false", never},
	} {
		for name, at := range map[string][2]string{"job": {tc.cond, ""}, "step": {"", tc.cond}} {
			quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
			res := checkOne(t, "on: issue_comment\npermissions: {contents: write}\njobs:\n  a:\n    if: "+quote(at[0])+
				"\n    steps:\n      - if: "+quote(at[1])+"\n        run: gh pr checkout 1 && make\n")
			got := ""
			if s := summary(res, false); len(s) == 1 {
				got = strings.TrimPrefix(s[0], testFile+":8 want 003 ")
			} else if len(s) > 1 {
				t.Errorf("%s %q: %v", name, tc.cond, s)
			}
			if got != tc.want {
				t.Errorf("%s condition %q: got %q, want %q", name, tc.cond, got, tc.want)
			}
		}
	}
}

// TestCheckoutConditions: which "if" counts as a check for a pull request,
// wherever it stands: at the job, at the checkout or only at the build.
func TestCheckoutConditions(t *testing.T) {
	const (
		high    = "high"
		guarded = "medium " + ReasonGuarded
		never   = ""
		author  = "github.event.pull_request.author_association"
	)
	for _, tc := range []struct{ cond, want string }{
		{"", high},
		{"always()", high},
		{"github.event.action == 'opened'", high},
		{"github.event.action != 'labeled'", high},
		{"github.event.action == 'opened' || github.event.action == 'labeled'", high},
		{"github.actor != 'dependabot[bot]'", high},
		{"github.event.pull_request.user.type != 'Bot'", high},
		{"github.actor == github.event.pull_request.user.login", high},
		{"!contains(github.event.pull_request.labels.*.name, 'skip ci')", high},
		{author + " != 'FIRST_TIME_CONTRIBUTOR'", high},
		{"contains('MEMBER CONTRIBUTOR', " + author + ")", high},

		{"github.event.action == 'labeled'", guarded},
		{"github.event.label.name == 'ok'", guarded},
		{"contains(github.event.pull_request.labels.*.name, 'ok')", guarded},
		{"github.actor == 'dependabot[bot]'", guarded},
		{author + " == 'MEMBER'", guarded},
		{"contains(fromJSON('[\"OWNER\", \"MEMBER\"]'), " + author + ")", guarded},
		{"steps.who.outputs.ok == 'true'", guarded},
		{"needs.check.outputs.ok == 'true'", guarded},
		// This association belongs to another event.
		{"github.event.comment.author_association == 'MEMBER'", guarded},
		{"not valid ((", guarded},

		{"github.event.pull_request.head.repo.full_name == github.repository", never},
		{"!github.event.pull_request.head.repo.fork && " + author + " == 'MEMBER'", never},
		{"false", never},
	} {
		quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
		for i, name := range []string{"job", "checkout", "build"} {
			var at [3]string
			at[i] = tc.cond
			res := checkOne(t, "on: pull_request_target\npermissions: {contents: write}\njobs:\n  a:\n    if: "+quote(at[0])+
				"\n    steps:\n      - if: "+quote(at[1])+"\n        run: gh pr checkout 1\n      - if: "+quote(at[2])+"\n        run: make\n")
			got := ""
			if s := summary(res, false); len(s) == 2 {
				got = strings.TrimPrefix(s[0], testFile+":8 want 003 ")
			} else if len(s) != 0 {
				t.Errorf("%s %q: %v", name, tc.cond, s)
			}
			if got != tc.want {
				t.Errorf("%s condition %q: got %q, want %q", name, tc.cond, got, tc.want)
			}
		}
	}
}

// TestCommentOnIssue: the rule about scripts still sees that a comment can
// also be on an issue.
func TestCommentOnIssue(t *testing.T) {
	res := checkOne(t, "on: issue_comment\npermissions: {contents: write}\njobs:\n  a:\n    if: '!github.event.issue.pull_request'\n"+
		"    steps:\n      - run: echo ${{ github.event.comment.body }}\n")
	if len(res.Findings) != 1 || res.Findings[0].RuleID != RuleInjection {
		t.Errorf("got %v", summary(res, false))
	}
}

// TestStrongestEvidenceFirst: the first evidence explains the level.
func TestStrongestEvidenceFirst(t *testing.T) {
	files, _ := readProject(t, "testdata/comment")
	for name := range files {
		if !strings.HasSuffix(name, "both-events.yml") {
			delete(files, name)
		}
	}
	for _, f := range check(t, files).Findings {
		if f.RuleID == RuleUntrustedCheckout && (f.Evidence[0].Facts["trigger"] != "issue_comment" || len(f.Evidence) != 4) {
			t.Errorf("evidence %+v", f.Evidence)
		}
	}
}
