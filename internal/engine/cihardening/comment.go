// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"regexp"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// Anybody can open a pull request in a public repository or comment on one,
// and some workflows then run with the token and the secrets of the
// repository. This file holds what the checkout rule needs to know about who
// did it.

// Values of author_association. Nobody without a role in the repository or
// its organization has one of insiders. The reverse does not hold: a
// collaborator or member may have no write access.
var (
	outsiders = []string{"NONE", "FIRST_TIMER", "FIRST_TIME_CONTRIBUTOR", "CONTRIBUTOR"}
	insiders  = []string{"OWNER", "MEMBER", "COLLABORATOR"}
)

// reach says whether an outsider gets past the condition.
func (c condition) reach(s scope) reach {
	if !s.checkout {
		return reach{never: c.eval(s) == no, guarded: c.mayExclude(s)}
	}
	if c.expr == nil {
		return reach{guarded: c.open}
	}
	never := true
	for _, a := range slices.Concat(outsiders, insiders) {
		s.association = a
		if slices.Contains(outsiders, a) && s.passes(c.expr) {
			return reach{}
		}
		never = never && s.eval(c.expr) == no
	}
	return reach{never: never, guarded: !never}
}

// always reports whether a step with the condition certainly runs, whoever
// the outsider is.
func (c condition) always(s scope) bool {
	return !slices.ContainsFunc(outsiders, func(a string) bool {
		s.association = a
		return c.eval(s) != yes
	})
}

// passes reports whether some outsider with the association of the scope
// gets past e: no part that depends on who caused the event is in the way.
// Other unknown parts, such as the text of the comment, are assumed to hold.
func (s scope) passes(e *expr) bool {
	switch s.eval(e) {
	case yes:
		return true
	case no:
		return false
	}
	switch e.kind {
	case exprAnd:
		return !slices.ContainsFunc(e.args, func(a *expr) bool { return !s.passes(a) })
	case exprOr:
		return slices.ContainsFunc(e.args, s.passes)
	case exprNot:
		// Setting a label needs a role in the repository, so the pull request
		// of an outsider has none that would stop it.
		if a := e.args[0]; a.kind == exprCall && a.text == "contains" && len(a.args) == 2 && a.args[0].kind == exprRef && slices.Contains(a.args[0].path, "labels") {
			return true
		}
	case exprCompare:
		a, b := e.args[0], e.args[1]
		if e.text == "!=" && (isAction(a) && b.kind == exprString || isAction(b) && a.kind == exprString) {
			return true // a pull request causes several actions, such as "opened"
		}
		if identityOf(a) == notIdentity {
			a, b = b, a
		}
		switch x, y := identityOf(a), identityOf(b); {
		case x == identityLogin && y == identityLogin:
			// An outsider can comment on a pull request of their own or
			// of somebody else.
			return true
		case x == identityLogin && b.kind == exprString && e.text == "!=":
			return true // it only keeps one account out
		case x == identityType && b.kind == exprString && strings.EqualFold(b.text, "User") == (e.text == "=="):
			return true // it only keeps bots out
		}
	}
	return !s.guards(e)
}

// isAction reports whether e is what happened to the pull request.
func isAction(e *expr) bool { return e.kind == exprRef && refText(e.path) == "github.event.action" }

type identity int

const (
	notIdentity identity = iota
	identityLogin
	identityType
)

// identityOf says whether e names the account that commented or that opened
// the pull request.
func identityOf(e *expr) identity {
	if e.kind != exprRef {
		return notIdentity
	}
	switch refText(e.path) {
	case "github.actor", "github.triggering_actor", "github.event.sender.login",
		"github.event.comment.user.login", "github.event.issue.user.login", "github.event.pull_request.user.login",
		"github.event.workflow_run.actor.login", "github.event.workflow_run.triggering_actor.login":
		return identityLogin
	case "github.event.sender.type", "github.event.comment.user.type", "github.event.issue.user.type",
		"github.event.pull_request.user.type", "github.event.workflow_run.actor.type":
		return identityType
	}
	return notIdentity
}

// output is what an output of a step seems to hold.
type output int

const (
	outputOther output = iota
	// outputCommit: a commit or a ref of a pull request.
	outputCommit
	// outputBranch: the name of the branch of a pull request.
	outputBranch
)

// lookupText says which values of a pull request a step names.
type lookupText struct{ commit, branch bool }

var (
	pullCommitRe = regexp.MustCompile(`\bheadRefOid\b|\bhead\.sha\b|\bhead_sha\b|\bmerge_commit_sha\b|` + pullRefRe.String())
	pullBranchRe = regexp.MustCompile(`\bheadRefName\b|\bhead\.ref\b|\bhead_ref\b`)
)

// maxOutputDepth bounds how many jobs an output is followed through.
const maxOutputDepth = 4

// outputOf says what steps.ID.outputs.NAME or needs.JOB.outputs.NAME seems
// to hold. The steps are not followed: this goes by the names in them, so
// the answer is a guess and never makes a finding certain.
func (w *workflow) outputOf(j *githubactions.Job, path []string, depth int) output {
	if len(path) != 4 || path[2] != "outputs" || depth > maxOutputDepth || !w.meter.spend(partCost+len(j.Steps)+len(w.file.Jobs)) {
		return outputOther
	}
	if path[0] == "needs" {
		for _, need := range w.file.Jobs {
			if !strings.EqualFold(need.ID, path[1]) || !w.meter.spend(len(need.Outputs)) {
				continue
			}
			sc := scope{event: "issue_comment", envs: []map[string]githubactions.Value{need.Env, w.file.Env}, checkout: true, meter: w.meter}
			for name, v := range need.Outputs {
				if !strings.EqualFold(name, path[3]) {
					continue
				}
				for _, f := range sc.textFlows(v.Text, 0) {
					if o := w.outputOf(need, f.path, depth+1); o != outputOther {
						return o
					}
				}
			}
		}
		return outputOther
	}
	if path[0] != "steps" {
		return outputOther
	}
	name := strings.NewReplacer("_", "", "-", "").Replace(path[3])
	if strings.Contains(name, "base") {
		return outputOther
	}
	for _, s := range j.Steps {
		if s.ID == "" || !strings.EqualFold(s.ID, path[1]) {
			continue
		}
		text, ok := w.lookup[s]
		if !ok {
			text = lookupText{
				commit: slices.ContainsFunc(s.Strings, pullCommitRe.MatchString),
				branch: slices.ContainsFunc(s.Strings, pullBranchRe.MatchString),
			}
			w.lookup[s] = text
		}
		// Actions that look up the pull request of a comment name their
		// outputs after the values.
		action := s.Uses.Text != "" && !strings.HasPrefix(s.Uses.Text, "./")
		switch {
		case action && strings.HasSuffix(name, "headsha"):
			return outputCommit
		case action && strings.HasSuffix(name, "headref"):
			return outputBranch
		case text.branch && (!text.commit || strings.Contains(name, "ref") || strings.Contains(name, "branch")):
			return outputBranch
		case text.commit:
			return outputCommit
		}
	}
	return outputOther
}
