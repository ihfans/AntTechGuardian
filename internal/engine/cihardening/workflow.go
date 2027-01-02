// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// workflow holds what the rules derive from one file.
type workflow struct {
	c    *checker
	file *githubactions.File
	// events are the triggers; one empty name when they are not known, as
	// for a composite action or a workflow that others call.
	events []string
	jobs   map[string]*githubactions.Job
	reach  map[reachKey]reach
	// fileSecret is true when the env of the workflow names a secret.
	fileSecret bool
	// facts of steps, which jobs can share through aliases.
	guard  map[guardKey]bool
	secret map[*githubactions.Step]bool
	lookup map[*githubactions.Step]lookupText
	// started is the result of [workflow.upstream], once known.
	started *bool
	meter   *meter
}

type reachKey struct {
	job      *githubactions.Job
	event    string
	checkout bool
}

type guardKey struct {
	step     *githubactions.Step
	checkout bool
}

// reach says whether an outsider gets a job to run.
type reach struct {
	// never is true when a condition excludes it.
	never bool
	// guarded is true when a condition, an environment or an earlier check
	// may exclude it.
	guarded bool
	// end is how the job ends when the checks keep an outsider out.
	end ending
}

func newWorkflow(c *checker, f *githubactions.File) *workflow {
	w := &workflow{
		c: c, file: f, meter: &meter{}, jobs: map[string]*githubactions.Job{}, reach: map[reachKey]reach{},
		guard: map[guardKey]bool{}, secret: map[*githubactions.Step]bool{},
		lookup: map[*githubactions.Step]lookupText{},
	}
	for _, t := range f.Triggers {
		event := t.Event
		if event == "workflow_call" {
			event = ""
		}
		if !slices.Contains(w.events, event) {
			w.events = append(w.events, event)
		}
	}
	if len(w.events) == 0 {
		w.events = []string{""}
	}
	for _, j := range f.Jobs {
		w.jobs[j.ID] = j
	}
	for _, v := range f.Env {
		w.fileSecret = w.fileSecret || namesSecret(v.Text)
	}
	return w
}

func (w *workflow) at(line int) domain.Location {
	return domain.Location{Path: w.file.Path, Line: line}
}

// namesSecret reports whether a text uses a secret other than the token
// every job has, whose power "permissions" decides.
func namesSecret(text string) bool {
	if !strings.Contains(text, "${{") {
		return false
	}
	found := false
	for _, p := range split(text) {
		if p.expr == nil {
			continue
		}
		p.expr.walk(func(e *expr) {
			if e.kind == exprRef && e.path[0] == "secrets" && (len(e.path) < 2 || e.path[1] != "github_token") {
				found = true
			}
		})
	}
	return found
}

// access reports whether a job has something worth stealing: a secret, or a
// token that can write. A token whose permissions are not set can write.
func (w *workflow) access(j *githubactions.Job) bool {
	p := j.Permissions
	if p == nil {
		p = w.file.Permissions
	}
	if p == nil || p.All == "write-all" || w.fileSecret {
		return true
	}
	for _, v := range p.Scopes {
		if v == "write" {
			return true
		}
	}
	if slices.ContainsFunc(j.Strings, namesSecret) {
		return true
	}
	return slices.ContainsFunc(j.Steps, func(s *githubactions.Step) bool {
		found, ok := w.secret[s]
		if !ok {
			found = slices.ContainsFunc(s.Strings, namesSecret)
			w.secret[s] = found
		}
		return found
	})
}

// checkRe matches words of steps that look up who caused an event.
var checkRe = regexp.MustCompile(`(?i)\bpermissions?\b|\bcollaborators?\b|author_association|\bmemberships?\b|safe.to.test|\bis[-_]?(?:org[-_]?|team[-_]?)?member`)

var (
	// permissionRe matches the one of these words that is also used for files.
	permissionRe = regexp.MustCompile(`(?i)\bpermissions?\b`)
	// fileModeRe matches commands that change the permissions of files.
	fileModeRe = regexp.MustCompile(`(?i)\b(?:chmod|chown|chgrp|setfacl|icacls)\b`)
)

// isCheck reports whether a step may stop the job for outsiders. With
// checkout, the view of [scope.checkout], the condition of the step itself
// does not count as one: it only skips this step. A step whose failure the
// job certainly ignores stops nobody.
func (w *workflow) isCheck(s *githubactions.Step, checkout bool) bool {
	k := guardKey{s, checkout}
	found, ok := w.guard[k]
	if !ok {
		files := checkout && fileModeRe.MatchString(s.Run.Text) && !strings.Contains(s.Run.Text, "exit")
		found = slices.ContainsFunc(s.Strings, func(t string) bool {
			if checkout && t == s.If.Text {
				return false
			}
			if files {
				t = permissionRe.ReplaceAllString(t, "")
			}
			return checkRe.MatchString(t)
		}) || (strings.Contains(s.Run.Text, "exit") || checkout && strings.Contains(with(s, "script"), "setFailed")) &&
			parseCondition(s.If.Text).guards(scope{})
		if parseCondition(s.ContinueOnError.Text).eval(scope{}) == yes {
			found = false
		}
		w.guard[k] = found
	}
	return found
}

// reachable returns whether an outsider gets the job to run with an event.
// checkout selects the view of [scope.checkout].
func (w *workflow) reachable(j *githubactions.Job, event string, checkout bool) reach {
	k := reachKey{j, event, checkout}
	if r, ok := w.reach[k]; ok {
		return r
	}
	// For jobs that need each other.
	w.reach[k] = reach{guarded: true, end: ending{skips: true, chain: true}}
	if !w.meter.spend(partCost + len(j.If.Text) + len(j.ContinueOnError.Text) + len(w.file.Triggers) + len(j.Needs) + len(j.Steps)) {
		return w.reach[k]
	}
	cond := parseCondition(j.If.Text)
	sc := scope{event: event, checkout: checkout}
	end := ending{fails: w.hasCheck(j, checkout)}
	if end.fails && parseCondition(j.ContinueOnError.Text).eval(sc) == yes {
		end.fails, end.ignored = false, true
	}
	// Nothing says that it also holds for a refused deployment.
	end.fails = end.fails || j.Environment
	end.chainFails = end.fails
	never := false // a job that it waits for never runs
	for _, id := range j.Needs {
		need := w.jobs[id]
		if need == nil || !w.meter.spend(len(need.Steps)) {
			continue
		}
		n := w.reachable(need, event, checkout)
		never = never || n.never && !cond.ignoresFailure()
		end.chain = end.chain || n.end.chain
		end.chainFails = end.chainFails || n.end.chainFails
	}
	r := cond.reachAfter(sc, w.afterChecks(j, event, checkout))
	r.never = r.never || never
	end.skips = r.never || r.guarded
	end.chain = end.chain || end.stops()
	r.end = end
	r.guarded = r.guarded || j.Environment || w.onlyLabeled(event)
	w.reach[k] = r
	return r
}

// hasCheck reports whether a step of the job may stop it for outsiders.
func (w *workflow) hasCheck(j *githubactions.Job, checkout bool) bool {
	return slices.ContainsFunc(j.Steps, func(s *githubactions.Step) bool { return w.isCheck(s, checkout) })
}

// onlyLabeled reports whether an event only starts the workflow when
// somebody with the right to do so sets a label.
func (w *workflow) onlyLabeled(event string) bool {
	for _, t := range w.file.Triggers {
		if t.Event == event && len(t.Types) > 0 {
			return !slices.ContainsFunc(t.Types, func(s string) bool { return s != "labeled" && s != "unlabeled" })
		}
	}
	return false
}

// upstream reports whether a scanned workflow that starts this one with
// "workflow_run" runs for pull requests. Without one it may still happen:
// the workflow can be missing in the scan, and a pull request can change
// the events of the workflows it brings along.
func (w *workflow) upstream() bool {
	if w.started == nil {
		found := w.findUpstream()
		w.started = &found
	}
	return *w.started
}

func (w *workflow) findUpstream() bool {
	for _, t := range w.file.Triggers {
		if t.Event != "workflow_run" {
			continue
		}
		for _, f := range w.c.files {
			if !w.meter.spend(len(t.Workflows)) {
				return false
			}
			name := cmp.Or(f.Name, ".github/workflows/"+path.Base(f.Path))
			if f.Workflow && path.Dir(f.Path) == path.Dir(w.file.Path) && slices.Contains(t.Workflows, name) &&
				slices.ContainsFunc(f.Triggers, func(t githubactions.Trigger) bool { return strings.HasPrefix(t.Event, "pull_request") }) {
				return true
			}
		}
	}
	return false
}

// changesOnly are actions of others that report which files a pull request
// changes. Its author chooses them.
var changesOnly = []string{"dorny/paths-filter", "tj-actions/changed-files"}

// noCheck returns the lower-case IDs of the steps whose results do not
// depend on who caused the event: those of actions that restore caches, set
// up tools or list changed files.
func noCheck(steps []*githubactions.Step) map[string]bool {
	out := map[string]bool{}
	for _, s := range steps {
		if s.ID == "" {
			continue
		}
		ref := strings.ToLower(s.Uses.Text)
		name, _, _ := strings.Cut(ref, "@")
		id := strings.ToLower(s.ID)
		harmless := strings.HasPrefix(name, "actions/") && name != "actions/github-script" || slices.Contains(changesOnly, name)
		if known, ok := out[id]; ok {
			harmless = harmless && known
		}
		out[id] = harmless
	}
	return out
}

// label identifies a step without its position, which changes when steps
// are added.
func label(s *githubactions.Step) string { return cmp.Or(s.ID, s.Name) }

// usesAction reports whether a step uses the action owner/repo.
func usesAction(s *githubactions.Step, name string) bool {
	ref, _, _ := strings.Cut(s.Uses.Text, "@")
	return strings.EqualFold(ref, name)
}
