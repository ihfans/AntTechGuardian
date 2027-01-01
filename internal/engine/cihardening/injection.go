// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// Events that give outsiders a run without secrets and with a read-only
// token.
var unprivileged = []string{"pull_request", "pull_request_review", "pull_request_review_comment"}

// untrustedText lists the contexts that hold free text of whoever caused
// the event, with the events that set them. Only values that can hold shell
// syntax are listed: a number, a SHA, a login or a repository name cannot.
// Values that need write access to set (labels, milestones, releases, the
// inputs of a manual run) are not listed either.
var untrustedText = func() map[string][]string {
	pull := []string{"pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment"}
	out := map[string][]string{
		"github.head_ref":                                       {"pull_request", "pull_request_target"},
		"github.event.issue.title":                              {"issues", "issue_comment"},
		"github.event.issue.body":                               {"issues", "issue_comment"},
		"github.event.comment.body":                             {"issue_comment", "commit_comment", "discussion_comment", "pull_request_review_comment"},
		"github.event.review.body":                              {"pull_request_review"},
		"github.event.discussion.title":                         {"discussion", "discussion_comment"},
		"github.event.discussion.body":                          {"discussion", "discussion_comment"},
		"github.event.pages.*.page_name":                        {"gollum"},
		"github.event.pages.*.title":                            {"gollum"},
		"github.event.workflow_run.head_branch":                 {"workflow_run"},
		"github.event.workflow_run.display_title":               {"workflow_run"},
		"github.event.workflow_run.head_repository.description": {"workflow_run"},
		"github.event.pull_request.title":                       pull,
		"github.event.pull_request.body":                        pull,
		"github.event.pull_request.head.ref":                    pull,
		"github.event.pull_request.head.label":                  pull,
		"github.event.pull_request.head.repo.default_branch":    pull,
		"github.event.pull_request.head.repo.description":       pull,
		"github.event.pull_request.head.repo.homepage":          pull,
	}
	out["github.event.changes.title.from"] = append([]string{"issues"}, pull...)
	out["github.event.changes.body.from"] = append([]string{"issues", "issue_comment"}, pull...)
	for prefix, event := range map[string]string{
		"github.event.head_commit.": "push", "github.event.commits.*.": "push", "github.event.workflow_run.head_commit.": "workflow_run",
	} {
		for _, field := range []string{"message", "author.name", "author.email", "committer.name", "committer.email"} {
			out[prefix+field] = []string{event}
		}
	}
	return out
}()

// setBy returns the events for which a source holds text of an outsider.
func setBy(f flow) []string {
	if f.path == nil {
		return nil
	}
	name := refText(f.path)
	if events, ok := untrustedText[name]; ok || !f.json {
		return events
	}
	// JSON of an object contains everything below it, and JSON escapes
	// nothing that a shell interprets.
	var out []string
	for path, events := range untrustedText {
		if strings.HasPrefix(path, name+".") {
			out = append(out, events...)
		}
	}
	return out
}

// verdict is how certain an injection is for one event.
type verdict struct {
	level  domain.RiskLevel
	reason string // empty when certain
	event  string
}

// injections applies [RuleInjection].
func (w *workflow) injections() {
	for _, j := range w.file.Jobs {
		var access *bool
		unnamed := false
		// The situations after each earlier step that may have stopped the
		// job for outsiders.
		var failed []*stopped
		for _, s := range j.Steps {
			script := s.Run
			if script.Text == "" && usesAction(s, "actions/github-script") {
				for name, v := range s.With {
					if strings.EqualFold(name, "script") {
						script = v
					}
				}
			}
			if strings.Contains(script.Text, "${{") {
				if access == nil {
					a := w.access(j)
					access = &a
				}
				w.script(j, s, script, *access, failed)
			}
			// Steps without an ID cannot be told apart by a condition.
			if w.isCheck(s, false) && (s.ID != "" || !unnamed) {
				failed = append(failed, failedStep(s))
				unnamed = unnamed || s.ID == ""
			}
		}
	}
}

// script checks the expressions of one script. They are replaced by their
// value before the shell or the interpreter reads the script. failed holds the
// situations after the checks in earlier steps of the job.
func (w *workflow) script(j *githubactions.Job, s *githubactions.Step, script githubactions.Value, access bool, failed []*stopped) {
	cond := parseCondition(s.If.Text)
	envs := []map[string]githubactions.Value{s.Env, j.Env, w.file.Env}
	if !w.meter.spend(len(script.Text)) {
		return
	}
	// The events with which an outsider may reach the step.
	type view struct {
		scope
		guarded bool
	}
	var views []view
	for _, event := range w.events {
		if !w.meter.spend(len(s.If.Text) * len(failed)) {
			return
		}
		sc := scope{event: event, envs: envs, meter: w.meter}
		r := w.reachable(j, event, false)
		if r.never || cond.eval(sc) == no {
			continue
		}
		guarded := cond.mayExclude(sc)
		if len(failed) > 0 {
			guarded = !cond.runsAfterCheck(sc, failed)
		}
		views = append(views, view{sc, r.guarded || guarded})
	}
	for _, p := range split(script.Text) {
		if p.expr == nil && !p.bad {
			continue
		}
		if !w.meter.spend(p.offset / 64) { // counting lines is fast
			return
		}
		loc := w.at(script.LineAt(p.offset))
		if p.bad {
			w.c.gap(RuleInjection, GapExpression, loc)
			continue
		}
		// The strongest verdict per context over all events.
		found := map[string]verdict{}
		for _, at := range views {
			if !w.meter.spend(partCost + len(p.text)) {
				return
			}
			event := at.event
			for _, f := range at.flows(p.expr) {
				if f.path != nil && followable(f.path, event) {
					w.c.gap(RuleInjection, GapValue, loc)
				}
				events := setBy(f)
				if len(events) == 0 || event != "" && !slices.Contains(events, event) {
					continue
				}
				v := w.judge(event, access, at.guarded)
				if name := refText(f.path); v.level > found[name].level {
					found[name] = v
				}
			}
		}
		for name, v := range found {
			certainty := CertaintyCertain
			if v.reason != "" {
				certainty = CertaintyPossible
			}
			w.c.add(report{
				rule: RuleInjection, level: v.level, loc: loc, what: []string{j.ID, label(s), name},
				facts: map[string]string{
					"issue": IssueInjection, "certainty": certainty, "reason": v.reason, "context": name,
					"trigger": v.event, "job": j.ID, "step": label(s),
				},
			})
		}
	}
}

// followable reports whether a context passes on a value from elsewhere in
// the workflow, which can be text of an outsider.
//
// The inputs of a manual run are not such values: starting it needs write
// access.
func followable(path []string, event string) bool {
	switch path[0] {
	case "steps", "needs":
		return slices.Contains(path, "outputs")
	case "inputs":
		return event == ""
	case "env":
		return len(path) == 2 // set by an earlier step
	}
	return slices.Contains(path, "?")
}

// judge rates text of an outsider in a script.
func (w *workflow) judge(event string, access, guarded bool) verdict {
	reason := ""
	switch {
	case event == "":
		reason = ReasonTrigger
	case slices.Contains(unprivileged, event):
		reason = ReasonUnprivileged
	case event == "push" || event == "gollum":
		reason = ReasonMerge
	case !access:
		reason = ReasonNoAccess
	case guarded:
		reason = ReasonGuarded
	case event == "workflow_run" && !w.upstream():
		reason = ReasonUpstream
	}
	if reason != "" {
		return verdict{domain.RiskMedium, reason, event}
	}
	return verdict{domain.RiskHigh, "", event}
}
