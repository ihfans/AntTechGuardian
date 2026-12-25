// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// tri is the value of a condition as far as the file shows it.
type tri int

const (
	unknown tri = iota
	no
	yes
)

func triOf(b bool) tri {
	if b {
		return yes
	}
	return no
}

func (t tri) not() tri {
	switch t {
	case yes:
		return no
	case no:
		return yes
	}
	return unknown
}

// scope is what an expression is evaluated for: one event, caused by
// somebody without write access to the repository, for example with a pull
// request from a fork.
type scope struct {
	// event is empty when it is not known.
	event string
	// envs are the env mappings in effect, the innermost first.
	envs []map[string]githubactions.Value
	// checkout selects the view of the rule about checkouts: a condition only
	// counts as a check when it keeps every outsider out, and "issue_comment"
	// is a comment on a pull request. For other rules it can also be a
	// comment on an issue.
	checkout bool
	// association is the author_association of the outsider, for that view.
	association string
	// noCheck holds the lower-case IDs of the steps whose results do not
	// depend on who caused the event.
	noCheck map[string]bool
	// after is set to see whether a job runs although a job it needs did not
	// succeed.
	after *stopped
	// lookup says what an output of a step or a job holds; nil when outputs
	// are not followed.
	lookup func(path []string) output
	// meter bounds the work; nil for a scope that only evaluates conditions.
	meter *meter
}

// maxWork bounds the work on one file, in about the number of bytes read.
// Env values that use each other, or many checkouts followed by many steps,
// can multiply it. The largest of about 1000 real workflows needs 120 kB.
const maxWork = 8 << 20

// partCost is the work for one step or expression besides its text.
const partCost = 64

// meter counts the work on one file.
type meter struct{ used int }

// spend records work. It returns false when the limit is reached, and then
// the result for the file is incomplete and must not be used.
func (m *meter) spend(n int) bool {
	if m == nil {
		return true
	}
	if m.used <= maxWork {
		m.used += n
	}
	return m.used <= maxWork
}

// isHeadRepo reports whether a context names the repository or the owner a
// pull request comes from.
func isHeadRepo(path []string) bool {
	switch refText(path) {
	case "github.event.pull_request.head.repo.full_name", "github.event.pull_request.head.repo.owner.login",
		"github.event.pull_request.head.repo.id", "github.event.pull_request.head.repo.html_url",
		"github.event.pull_request.head.user.login", "github.event.pull_request.head.repo.owner.id",
		"github.event.workflow_run.head_repository.full_name", "github.event.workflow_run.head_repository.owner.login",
		"github.event.workflow_run.head_repository.id":
		return true
	}
	return false
}

// has reports whether the event sets the context. A context of another
// event is empty, so a comparison with it proves nothing.
func (s scope) has(path []string) bool {
	if len(path) < 3 {
		return false
	}
	if path[2] == "workflow_run" {
		return s.event == "workflow_run"
	}
	return path[2] == "pull_request" && strings.HasPrefix(s.event, "pull_request")
}

// constant returns the text of e when the scope determines it.
func (s scope) constant(e *expr) (string, bool) {
	switch e.kind {
	case exprString, exprLiteral:
		return e.text, true
	case exprRef:
		if r, ok := s.after.result(e.path); ok {
			return r, true
		}
		switch refText(e.path) {
		case "github.event_name":
			return s.event, s.event != ""
		case "github.event.workflow_run.event":
			return "pull_request", s.has(e.path)
		case "github.event.pull_request.head.repo.fork", "github.event.workflow_run.head_repository.fork":
			return "true", s.has(e.path)
		case "github.event.pull_request.merged":
			// Merged code was accepted by somebody with write access.
			return "false", s.has(e.path)
		case "github.event.comment.author_association", "github.event.issue.author_association":
			return s.association, s.association != ""
		case "github.event.pull_request.author_association":
			return s.association, s.association != "" && s.has(e.path)
		}
	}
	return "", false
}

// eval evaluates e as a condition.
func (s scope) eval(e *expr) tri {
	switch e.kind {
	case exprNot:
		return s.eval(e.args[0]).not()
	case exprAnd, exprOr:
		// One "no" decides an "and", one "yes" an "or".
		decides := no
		if e.kind == exprOr {
			decides = yes
		}
		out := decides.not()
		for _, a := range e.args {
			switch s.eval(a) {
			case decides:
				return decides
			case unknown:
				out = unknown
			}
		}
		return out
	case exprCompare:
		if e.text != "==" && e.text != "!=" {
			return unknown
		}
		equal := unknown
		a, b := e.args[0], e.args[1]
		x, okX := s.constant(a)
		y, okY := s.constant(b)
		headA := a.kind == exprRef && isHeadRepo(a.path) && s.has(a.path)
		headB := b.kind == exprRef && isHeadRepo(b.path) && s.has(b.path)
		switch {
		case s.isPull(a) && okY, s.isPull(b) && okX:
			equal = no // an object is not equal to any text, number or null
		case okX && okY:
			equal = triOf(strings.EqualFold(x, y))
		case headA != headB:
			equal = no // the repository of an outsider is another one
		}
		if e.text == "!=" {
			return equal.not()
		}
		return equal
	case exprCall:
		if v := s.after.call(e); v != unknown {
			return v
		}
		return s.contains(e)
	}
	if s.isPull(e) {
		return yes
	}
	if v, ok := s.constant(e); ok {
		switch strings.ToLower(v) {
		case "", "false", "0", "-0", "null", "nan":
			return no
		}
		return yes
	}
	return unknown
}

// isPull reports whether e is the object that only a comment on a pull
// request has.
func (s scope) isPull(e *expr) bool {
	return s.checkout && s.event == "issue_comment" && e.kind == exprRef && refText(e.path) == "github.event.issue.pull_request"
}

// contains evaluates a call of contains() with a fixed text or a fixed list,
// such as contains(fromJSON('["OWNER", "MEMBER"]'), value).
func (s scope) contains(e *expr) tri {
	if e.text != "contains" || len(e.args) != 2 {
		return unknown
	}
	item, ok := s.constant(e.args[1])
	if !ok {
		return unknown
	}
	list := e.args[0]
	text, known := list.text, list.kind == exprString
	if list.kind == exprRef {
		text, known = s.after.result(list.path)
	}
	if known {
		return triOf(strings.Contains(strings.ToLower(text), strings.ToLower(item)))
	}
	if list.kind != exprCall || list.text != "fromjson" || len(list.args) != 1 || list.args[0].kind != exprString {
		return unknown
	}
	var values []string
	if json.Unmarshal([]byte(list.args[0].text), &values) != nil {
		return unknown
	}
	return triOf(slices.ContainsFunc(values, func(v string) bool { return strings.EqualFold(v, item) }))
}

// flow is a source whose text can become the value of an expression.
type flow struct {
	// path is the context; nil for a string literal.
	path []string
	// text is the string literal.
	text string
	// json is true when a whole object is written as JSON.
	json bool
}

// maxEnvDepth bounds how many env values are followed one after another.
const maxEnvDepth = 4

// flows returns the sources of e. Conditions have none: the result of a
// comparison is true or false, whatever is compared.
func (s scope) flows(e *expr) []flow { return s.flowsAt(e, false, 0) }

func (s scope) flowsAt(e *expr, json bool, depth int) []flow {
	switch e.kind {
	case exprString:
		return []flow{{text: e.text}}
	case exprRef:
		if e.path[0] == "env" && len(e.path) == 2 && depth < maxEnvDepth {
			for i, env := range s.envs {
				if !s.meter.spend(len(env)) {
					return nil
				}
				for name, v := range env {
					if strings.EqualFold(name, e.path[1]) {
						// A value can use env values of the levels above.
						outer := s
						outer.envs = s.envs[i+1:]
						return outer.textFlows(v.Text, depth+1)
					}
				}
			}
		}
		return []flow{{path: e.path, json: json}}
	case exprCall:
		switch e.text {
		case "contains", "startswith", "endswith", "hashfiles", "success", "always", "failure", "cancelled":
			return nil
		case "tojson":
			json = true
		}
		var out []flow
		for _, a := range e.args {
			out = append(out, s.flowsAt(a, json, depth)...)
		}
		return out
	case exprAnd, exprOr:
		// "a && b || c" is the usual way to write a choice. The value of
		// "&&" is its last operand, or an earlier one that is empty.
		decides := no
		if e.kind == exprOr {
			decides = yes
		}
		var out []flow
		for i, a := range e.args {
			if i == len(e.args)-1 {
				out = append(out, s.flowsAt(a, json, depth)...)
				break
			}
			v := s.eval(a)
			if e.kind == exprOr && v != no {
				out = append(out, s.flowsAt(a, json, depth)...)
			}
			if v == decides {
				if e.kind == exprAnd {
					return nil
				}
				break
			}
		}
		return out
	}
	return nil
}

// textFlows returns the sources of the expressions in a text.
func (s scope) textFlows(text string, depth int) []flow {
	if !s.meter.spend(len(text)) {
		return nil
	}
	var out []flow
	for _, p := range split(text) {
		if p.expr == nil {
			continue
		}
		if !s.meter.spend(partCost) {
			return nil
		}
		out = append(out, s.flowsAt(p.expr, false, depth)...)
	}
	return out
}

// condition is a parsed "if".
type condition struct {
	expr *expr // nil when there is none or it is not understood
	// open is true when it is not understood.
	open bool
}

func parseCondition(text string) condition {
	text = strings.TrimSpace(text)
	if text == "" {
		return condition{}
	}
	if strings.Contains(text, "${{") {
		// Anything around the expression makes the condition a text,
		// which is always true.
		parts := split(text)
		if len(parts) != 1 || parts[0].expr == nil {
			return condition{open: true}
		}
		return condition{expr: parts[0].expr}
	}
	e, err := parseExpr(text)
	return condition{expr: e, open: err != nil}
}

func (c condition) eval(s scope) tri {
	if c.expr == nil {
		return unknown
	}
	return s.eval(c.expr)
}

// ignoresFailure reports whether the condition lets a job run although a
// job it needs was skipped.
func (c condition) ignoresFailure() bool {
	found := c.open
	if c.expr != nil {
		c.expr.walk(func(e *expr) {
			if e.kind == exprCall && slices.Contains([]string{"always", "failure", "cancelled"}, e.text) {
				found = true
			}
		})
	}
	return found
}

// mayExclude reports whether the condition may keep an outsider out: it
// depends on who caused the event and does not certainly hold for one.
func (c condition) mayExclude(s scope) bool { return c.guards(s) && c.eval(s) != yes }

// guards reports whether the condition can depend on who caused the event,
// or on the result of an earlier check. The file does not show whether that
// is enough, so findings behind it are not certain.
func (c condition) guards(s scope) bool { return c.open || c.expr != nil && s.guards(c.expr) }

func (s scope) guards(e *expr) bool {
	found := false
	e.walk(func(e *expr) {
		switch e.kind {
		case exprString:
			found = found || e.text == "labeled"
		case exprRef:
			switch e.path[0] {
			case "needs":
				found = true
			case "steps":
				found = found || len(e.path) < 2 || !s.noCheck[e.path[1]]
				return // the names of outputs are free
			}
			for _, p := range e.path[1:] {
				switch p {
				case "actor", "actor_id", "triggering_actor", "sender", "author_association", "user", "labels", "label", "repo", "head_repository":
					found = true
				}
			}
		}
	})
	return found
}
