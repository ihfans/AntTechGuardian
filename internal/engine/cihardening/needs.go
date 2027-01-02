// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// A job waits for the jobs it needs, and a step for the steps before it, but
// whether it also runs after one of them failed or was skipped is decided by
// its condition. This file holds what the rules need to know about that.

// ending says how a job can end for an outsider whom a check keeps out.
type ending struct {
	// fails: a step, or a refused deployment, ends the job.
	fails bool
	// skips: the job does not start.
	skips bool
	// ignored: a step ends the job, but "continue-on-error" of the job makes
	// its result "success" for the jobs that need it.
	ignored bool
	// chain is true when that holds for the job or for one it waits for,
	// directly or not. GitHub skips a job without a condition of its own on
	// the status after any of them.
	chain bool
	// chainFails is true when one of these jobs fails, not only is skipped.
	chainFails bool
}

// stops reports whether the job itself does not succeed.
func (e ending) stops() bool { return e.fails || e.skips }

// stopped is the situation of a job when the checks among the jobs it needs
// keep the outsider out, or of a step after a check in the same job did.
type stopped struct {
	// results holds needs.ID.result, by lower-case ID, of the direct needs
	// with a check.
	results map[string]string
	// all is true when results holds every direct need.
	all bool
	// failed is true when one of the jobs or steps before failed.
	failed bool
	// passed is true when the checks end their jobs without an effect on
	// this one.
	passed bool
	// step is the check that failed in the same job; nil for a job.
	step *githubactions.Step
}

// failedStep returns the situation of the later steps of a job after a check
// in one of its steps failed.
func failedStep(s *githubactions.Step) *stopped { return &stopped{failed: true, step: s} }

// addCheck adds the situation after the step to those after the checks before
// it, when the step may stop the job for outsiders.
func (w *workflow) addCheck(failed []*stopped, s *githubactions.Step, checkout bool) []*stopped {
	if !w.isCheck(s, checkout) {
		return failed
	}
	// Steps without an ID cannot be told apart by a condition.
	if s.ID == "" && slices.ContainsFunc(failed, func(x *stopped) bool { return x.step.ID == "" }) {
		return failed
	}
	return append(failed, failedStep(s))
}

// afterChecks returns the situations in which a job can start when the
// checks among its needs keep an outsider out; none without such a check. A
// check that can both fail and be skipped is looked at both ways. checkout
// selects what counts as a check, as in [scope.checkout].
func (w *workflow) afterChecks(j *githubactions.Job, event string, checkout bool) []*stopped {
	chain, failed := false, false
	ends := map[string]ending{}
	for _, id := range j.Needs {
		need := w.jobs[id]
		if need == nil {
			continue
		}
		e := w.reachable(need, event, checkout).end
		chain, failed = chain || e.chain, failed || e.chainFails
		if e.stops() || e.ignored {
			ends[strings.ToLower(id)] = e
		}
	}
	if !chain && len(ends) == 0 {
		return nil
	}
	var out []*stopped
	for _, prefer := range []string{"failure", "skipped"} {
		s := &stopped{results: map[string]string{}, all: len(ends) == len(j.Needs), failed: failed, passed: !chain}
		for id, e := range ends {
			switch {
			case !e.stops():
				s.results[id] = "success"
			case !e.fails:
				s.results[id] = "skipped"
			case !e.skips:
				s.results[id] = "failure"
			default:
				s.results[id] = prefer
			}
		}
		out = append(out, s)
	}
	return out
}

// runsAfterCheck reports whether an outsider gets a job or a step with the
// condition to run although a check before it keeps them out.
func (c condition) runsAfterCheck(s scope, situations []*stopped) bool {
	waits := !c.hasStatus() // GitHub adds "success() &&"
	return slices.ContainsFunc(situations, func(x *stopped) bool {
		if waits && !x.passed {
			return false
		}
		s.after = x
		return c.reach(s) == reach{}
	})
}

// reachAfter says whether an outsider gets past the condition of a job or a
// step, given the situations after the checks before it.
func (c condition) reachAfter(s scope, situations []*stopped) reach {
	r := c.reach(s)
	if len(situations) > 0 {
		r.guarded = !c.runsAfterCheck(s, situations)
	}
	return r
}

// hasStatus reports whether the condition calls a status function. GitHub
// adds "success() &&" to every other one.
func (c condition) hasStatus() bool {
	if c.expr == nil {
		return false
	}
	found := false
	c.expr.walk(func(e *expr) {
		found = found || e.kind == exprCall && slices.Contains([]string{"success", "always", "failure", "cancelled"}, e.text)
	})
	return found
}

// result returns needs.ID.result, or how the failed step and with it the job
// ended, when it is known.
func (s *stopped) result(path []string) (string, bool) {
	if s == nil {
		return "", false
	}
	if s.step != nil {
		failed := refText(path) == "job.status" || len(path) == 3 && path[0] == "steps" &&
			strings.EqualFold(path[1], s.step.ID) && (path[2] == "outcome" || path[2] == "conclusion")
		return "failure", failed
	}
	if len(path) != 3 || path[0] != "needs" || path[2] != "result" {
		return "", false
	}
	r, ok := s.results[path[1]]
	return r, ok
}

// call evaluates the functions about the status, and contains() with the
// results of all needs.
func (s *stopped) call(e *expr) tri {
	switch {
	case s == nil:
	case e.text == "always":
		return yes
	case e.text == "success" && !s.passed:
		return no
	case e.text == "success" && s.all:
		return yes
	case e.text == "failure" && s.failed:
		return yes
	case e.text == "failure" && s.all:
		return no // skipped is not failed
	case e.text == "contains" && len(e.args) == 2 && e.args[1].kind == exprString &&
		e.args[0].kind == exprRef && refText(e.args[0].path) == "needs.*.result":
		for _, r := range s.results {
			if strings.EqualFold(r, e.args[1].text) {
				return yes
			}
		}
		if s.all {
			return no
		}
	}
	return unknown
}
