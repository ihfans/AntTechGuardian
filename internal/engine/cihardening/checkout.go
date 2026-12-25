// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// origin is whose code a checkout gets.
type origin int

const (
	originTrusted origin = iota
	originPull
	// originLookup: an output of a step that seems to look up the pull
	// request.
	originLookup
	// originUnknown: it depends on a value that is not followed.
	originUnknown
)

// checkout is a directory with the code of a pull request.
type checkout struct {
	step *githubactions.Step
	line int
	// what is the expression or command that selects the code.
	what    string
	guarded bool
	// possible is true when the command may do something else.
	possible bool
	// lookup is true when an earlier step selects the code.
	lookup bool
	// refuses says whether the action does not check out forks at all.
	refuses tri
	// run and later are the first step that runs the code, and the first
	// one that might. guardedRun is the first one that runs it, but only
	// behind a check that comes after the checkout.
	run, guardedRun, later *githubactions.Step
}

// checkouts applies [RuleUntrustedCheckout].
func (w *workflow) checkouts() {
	var reports []report
	for _, event := range w.events {
		if event == "" {
			w.calledCheckouts()
		}
		comment := event == "issue_comment"
		if event != "pull_request_target" && event != "workflow_run" && !comment {
			continue
		}
		for _, j := range w.file.Jobs {
			r := w.reachable(j, event, true)
			if r.never || !w.access(j) {
				continue
			}
			sc := scope{event: event, envs: []map[string]githubactions.Value{w.file.Env}, checkout: true, meter: w.meter}
			if comment {
				sc.lookup = func(path []string) output { return w.outputOf(j, path, 0) }
			}
			if j.Uses.Text != "" {
				w.passed(sc, j.With, j.Uses.Line)
				continue
			}
			reports = append(reports, w.checkoutsOf(j, sc, r)...)
		}
	}
	// The first evidence explains the level of the finding.
	slices.SortStableFunc(reports, func(a, b report) int { return cmp.Compare(b.level, a.level) })
	for _, r := range reports {
		w.c.add(r)
	}
}

// calledCheckouts records a gap for a file that others call and that checks
// out a pull request: the caller decides with which access.
func (w *workflow) calledCheckouts() {
	for _, j := range w.file.Jobs {
		git := newGitState()
		for _, s := range j.Steps {
			if !w.meter.spend(partCost + len(s.Run.Text)) {
				return
			}
			sc := scope{envs: []map[string]githubactions.Value{s.Env, j.Env, w.file.Env}, meter: w.meter}
			line := 0
			later := git.follow(sc, s, w.directory(j, s), s.If.Text == "")
			if usesAction(s, "actions/checkout") {
				if o, _ := codeOf(sc, with(s, "ref"), with(s, "repository")); o == originPull {
					line = s.Uses.Line
				}
				if target := path.Clean(firstNonEmpty(with(s, "path"), ".")); s.If.Text == "" {
					git.replaced(target)
				} else {
					git.add(target)
				}
			} else if i, _ := w.scriptCheckout(sc, s); i != nil {
				line = s.Run.LineAt(i[0])
			} else if later != nil {
				line = s.Run.LineAt(later.start)
			}
			if line > 0 {
				w.c.gap(RuleUntrustedCheckout, GapCallerAccess, w.at(line))
			}
		}
	}
}

// passed records a gap when a value given to another file selects the code
// of a pull request.
func (w *workflow) passed(sc scope, with map[string]githubactions.Value, line int) {
	for _, v := range with {
		if o, _ := codeOf(sc, v.Text, ""); o == originPull || o == originLookup {
			w.c.gap(RuleUntrustedCheckout, GapCalled, w.at(line))
			return
		}
	}
}

func (w *workflow) checkoutsOf(j *githubactions.Job, base scope, r reach) []report {
	// The directories of the workspace that hold a checkout. One can hold
	// the code of several, when it is not certain that the last one ran.
	pulls := map[string][]*checkout{}
	trusted := map[string]bool{}
	var all []*checkout
	base.noCheck = noCheck(j.Steps)
	git := newGitState()
	stopped := false // an earlier step may have stopped the job for outsiders
	for _, s := range j.Steps {
		cond := parseCondition(s.If.Text)
		sc := base
		sc.envs = []map[string]githubactions.Value{s.Env, j.Env, w.file.Env}
		if !w.meter.spend((partCost+len(s.Run.Text))*(1+len(all))*(1+len(trusted)) + len(s.If.Text)) {
			return nil
		}
		here := cond.reach(sc)
		if here.never {
			continue
		}
		always := s.If.Text == "" || cond.always(sc)
		// A check may keep outsiders from this step. An earlier step that
		// fails does not, when this one runs anyway.
		checked := r.guarded || here.guarded || stopped && !cond.ignoresFailure()
		found := func(dir string, co *checkout) {
			co.step, co.guarded = s, checked
			if always && !co.possible {
				pulls[dir] = nil
			}
			pulls[dir] = append(pulls[dir], co)
			delete(trusted, dir)
			all = append(all, co)
		}
		dir := w.directory(j, s)
		switch {
		case usesAction(s, "actions/checkout"):
			target := path.Clean(firstNonEmpty(with(s, "path"), "."))
			if always {
				git.replaced(target)
			} else {
				git.add(target)
			}
			o, what := codeOf(sc, with(s, "ref"), with(s, "repository"))
			switch o {
			case originPull, originLookup:
				co := &checkout{line: s.Uses.Line, what: what, lookup: o == originLookup, refuses: no}
				if sc.event != "issue_comment" { // the action does not look at other events
					co.refuses = w.refusesForks(s)
				}
				found(target, co)
			case originUnknown:
				w.c.gap(RuleUntrustedCheckout, GapCheckoutRef, w.at(s.Uses.Line))
			case originTrusted:
				// One that may be skipped can leave the other code there.
				if always {
					delete(pulls, target)
					trusted[target] = true
				}
			}
		case strings.HasPrefix(s.Uses.Text, "./"):
			w.passed(sc, s.With, s.Uses.Line)
			local := path.Clean(s.Uses.Text)
			for d, cos := range pulls {
				runs(cos, s, within(local, d) && !inTrusted(local, d, trusted), checked)
			}
		case usesAction(s, "actions/github-script"):
			script := with(s, "script")
			for d, cos := range pulls {
				if requireRe.MatchString(script) {
					runs(cos, s, d == ".", checked)
				} else if strings.Contains(script, "exec") {
					runs(cos, s, false, checked)
				}
			}
		case s.Uses.Text != "":
			// The actions of GitHub under "actions/" move files and set up
			// tools; they do not build a project.
			if !strings.HasPrefix(strings.ToLower(s.Uses.Text), "actions/") {
				for _, cos := range pulls {
					runs(cos, s, false, checked)
				}
			}
		case s.Run.Text != "":
			script, from := s.Run.Text, dir
			later := git.follow(sc, s, dir, always)
			if i, what := w.scriptCheckout(sc, s); i != nil {
				found(dir, &checkout{line: s.Run.LineAt(i[0]), what: what, possible: what != ghCheckout, refuses: no})
				script = script[i[1]:]
			} else if later != nil {
				found(later.repo, &checkout{line: s.Run.LineAt(later.start), what: later.what, possible: true, refuses: no})
				script, from = script[later.end:], later.dir
			}
			for d, cos := range pulls {
				runs(cos, s, executes(script, from, d, trusted), checked)
			}
		}
		stopped = stopped || w.isCheck(s, true)
	}
	var out []report
	for _, co := range all {
		out = append(out, w.reportCheckout(j, base.event, co)...)
	}
	return out
}

// directory returns the directory in which the script of a step starts.
func (w *workflow) directory(j *githubactions.Job, s *githubactions.Step) string {
	return path.Clean(firstNonEmpty(s.WorkingDirectory, j.WorkingDirectory, w.file.WorkingDirectory, "."))
}

// runs records a step after the checkouts of one directory. checked is true
// when a check may keep outsiders from reaching the step.
func runs(cos []*checkout, s *githubactions.Step, certain, checked bool) {
	for _, co := range cos {
		switch {
		case s == co.step && !certain:
		case certain && checked && !co.guarded:
			if co.guardedRun == nil {
				co.guardedRun = s
			}
		case certain && co.run == nil:
			co.run = s
		case co.later == nil:
			co.later = s
		}
	}
}

func (w *workflow) reportCheckout(j *githubactions.Job, event string, co *checkout) []report {
	if co.run == nil && co.guardedRun != nil {
		co.run, co.guarded = co.guardedRun, true
	}
	if co.run == nil && co.later == nil {
		return nil // nothing uses the files
	}
	reason := ""
	switch {
	case co.refuses == yes:
		reason = ReasonRefuses
	case co.run == nil || co.possible:
		reason = ReasonExecution
	case co.guarded && event == "issue_comment":
		reason = ReasonComment
	case co.guarded:
		reason = ReasonGuarded
	case co.lookup:
		reason = ReasonLookup
	case event == "workflow_run" && !w.upstream():
		reason = ReasonUpstream
	case co.refuses == unknown:
		reason = ReasonCheckoutVersion
	}
	level, certainty := domain.RiskHigh, CertaintyCertain
	if reason != "" {
		level, certainty = domain.RiskMedium, CertaintyPossible
	}
	if reason == ReasonRefuses {
		level = domain.RiskLow
	}
	what := []string{j.ID, label(co.step)}
	out := []report{{rule: RuleUntrustedCheckout, level: level, loc: w.at(co.line), what: what, facts: map[string]string{
		"issue": IssueCheckout, "certainty": certainty, "reason": reason, "trigger": event, "job": j.ID,
		"step": label(co.step), "context": co.what,
	}}}
	issue, next := IssueExecution, co.run
	if next == nil {
		issue, next = IssueLaterStep, co.later
	}
	if next == co.step {
		return out
	}
	return append(out, report{rule: RuleUntrustedCheckout, level: level, loc: w.at(next.Line), what: what, facts: map[string]string{
		"issue": issue, "certainty": certainty, "reason": reason, "trigger": event, "job": j.ID, "step": label(next),
	}})
}

// refusingSince holds the first minor release per major release of
// actions/checkout that refuses to check out a pull request from a fork for
// "pull_request_target" and "workflow_run". Older major releases never do,
// and newer ones always do.
var refusingSince = map[int]int{2: 8, 3: 7, 4: 4, 5: 1, 6: 1, 7: 0}

var checkoutTagRe = regexp.MustCompile(`^v(\d{1,3})(?:\.(\d{1,3})\.\d{1,3})?$`)

// refusesForks reports whether a step with actions/checkout fails for pull
// requests from forks instead of checking them out.
func (w *workflow) refusesForks(s *githubactions.Step) tri {
	allow := with(s, "allow-unsafe-pr-checkout")
	if strings.EqualFold(allow, "true") {
		return no
	}
	if strings.Contains(allow, "${{") {
		return unknown
	}
	_, ref, _ := strings.Cut(s.Uses.Text, "@")
	m := checkoutTagRe.FindStringSubmatch(strings.TrimPrefix(ref, "refs/tags/"))
	if lock, name := w.c.lockOf(w.file.Path); (m == nil || m[2] == "") && lock.Lists(name) {
		return unknown // the locked commit can be older than the name says
	}
	if m == nil {
		if ref == "main" {
			return yes
		}
		return unknown
	}
	major, _ := strconv.Atoi(m[1])
	since, ok := refusingSince[major]
	if !ok {
		return triOf(major > 7)
	}
	if m[2] == "" {
		return yes // "v4" names the latest release of the series
	}
	minor, _ := strconv.Atoi(m[2])
	return triOf(minor >= since)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// with returns an input of a step. The names of inputs ignore case.
func with(s *githubactions.Step, name string) string {
	for k, v := range s.With {
		if strings.EqualFold(k, name) {
			return strings.TrimSpace(v.Text)
		}
	}
	return ""
}

// passesOn reports whether a context holds a value from elsewhere that is
// not followed.
func passesOn(path []string) bool {
	return slices.Contains([]string{"steps", "needs", "env", "inputs", "matrix"}, path[0]) || slices.Contains(path, "?")
}

// codeOf returns whose code the inputs "ref" and "repository" of a checkout
// select, and the text that selects it.
func codeOf(sc scope, ref, repository string) (origin, string) {
	const (
		headSHA  = "github.event.pull_request.head.sha"
		mergeSHA = "github.event.pull_request.merge_commit_sha"
		runSHA   = "github.event.workflow_run.head_sha"
		runID    = "github.event.workflow_run.head_commit.id"
	)
	head, other, open := false, false, false
	lookup := ""
	for _, f := range sc.textFlows(repository, 0) {
		switch {
		case f.path != nil && isHeadRepo(f.path):
			head = true
		case f.path != nil && passesOn(f.path):
			open = true
		}
	}
	if repository != "" && !head && !open {
		// Another repository, unless it is this one by another name.
		other = !strings.Contains(repository, "github.repository")
	}
	if other {
		return originTrusted, ""
	}
	// "workflow_run.pull_requests" is empty for forks, so a number from
	// there is a pull request of somebody with write access.
	if strings.Contains(ref, "refs/pull/") && !strings.Contains(ref, "workflow_run.pull_requests") {
		literal := !strings.Contains(ref, "${{")
		for _, p := range split(ref) {
			literal = literal || p.expr == nil && strings.Contains(p.text, "refs/pull/")
		}
		for _, f := range sc.textFlows(ref, 0) {
			literal = literal || f.path == nil && strings.Contains(f.text, "refs/pull/")
		}
		if literal {
			return originPull, "refs/pull/"
		}
	}
	opened := false
	for _, f := range sc.textFlows(ref, 0) {
		if f.path == nil {
			continue
		}
		switch name := refText(f.path); name {
		case headSHA, mergeSHA, runSHA, runID:
			// GitHub serves the commits of forks from the repository too.
			return originPull, name
		case "github.head_ref", "github.event.pull_request.head.ref", "github.event.workflow_run.head_branch":
			// A name is looked up in the repository of the checkout. An
			// outsider does not control the branches of this one.
			if head {
				return originPull, name
			}
		default:
			if !passesOn(f.path) {
				continue
			}
			if sc.lookup != nil {
				// The name of a branch only selects the code of a fork
				// together with the repository.
				if o := sc.lookup(f.path); o == outputCommit || o == outputBranch && open {
					lookup = name
				}
			}
			opened = true
		}
	}
	if head {
		return originPull, "github.event.pull_request.head.repo"
	}
	if lookup != "" {
		return originLookup, lookup
	}
	if open || opened {
		return originUnknown, ""
	}
	return originTrusted, ""
}

var (
	prCheckoutRe = regexp.MustCompile(`(?m)^[^#\n]*?\bgh\s+pr\s+checkout\b[^\n;&|]*`)
	gitSwitchRe  = regexp.MustCompile(`(?m)^[^#\n]*?\bgit\s+(checkout|switch|reset|merge|pull)(?:[ \t][^\n;&|]*|[;&|)]|$)`)
	// prefixRe matches what stands before the command.
	prefixRe = regexp.MustCompile(`^(.*?)\bgh\s+pr\s+checkout\b`)
	// requireRe matches a script that loads a file of the workspace.
	requireRe = regexp.MustCompile(`\b(?:require|import)\(\s*['"\x60]\.\.?/`)
	// The number can be an expression, which may contain spaces.
	pullRefRe = regexp.MustCompile(`\bpull/(?:\$\{\{[^{}]*\}\}|[^\s/])+/(?:head|merge)\b`)
)

// find returns where re and its groups match in a script. Every match contains word,
// which is much faster to look for.
func find(re *regexp.Regexp, word, script string) []int {
	if !strings.Contains(script, word) {
		return nil
	}
	return re.FindStringSubmatchIndex(script)
}

// findPRCheckout returns where a script runs "gh pr checkout". Commands that
// only print or send a text about it do not count.
func findPRCheckout(script string) []int {
	for from := 0; ; {
		i := find(prCheckoutRe, "gh", script[from:])
		if i == nil {
			return nil
		}
		before := ""
		if m := prefixRe.FindStringSubmatch(script[from+i[0] : from+i[1]]); m != nil {
			before = m[1]
		}
		commands := separatorRe.Split(before, -1)
		words := strings.Fields(commands[len(commands)-1])
		if len(words) == 0 || words[0] != "echo" && words[0] != "printf" && words[0] != "gh" {
			return []int{from + i[0], from + i[1]}
		}
		from += i[1]
	}
}

const ghCheckout = "gh pr checkout"

// scriptCheckout returns where the script of a step checks out a pull
// request, and the command. For a git command it is only likely.
func (w *workflow) scriptCheckout(sc scope, s *githubactions.Step) ([]int, string) {
	script := s.Run.Text
	if i := findPRCheckout(script); i != nil {
		return i, ghCheckout
	}
	if i := find(gitSwitchRe, "git", script); i != nil && w.namesPull(sc, s) {
		return i, "git " + script[i[2]:i[3]]
	}
	return nil, ""
}

// namesPull reports whether a script or its env names the commit of a pull
// request.
func (w *workflow) namesPull(sc scope, s *githubactions.Step) bool {
	if pullRefRe.MatchString(s.Run.Text) {
		return true
	}
	if o, _ := codeOf(sc, s.Run.Text, ""); o == originPull || o == originLookup {
		return true
	}
	for _, v := range s.Env {
		if o, _ := codeOf(sc, v.Text, ""); o == originPull || o == originLookup {
			return true
		}
	}
	return false
}

// within reports whether the cleaned relative path p is dir or below it.
func within(p, dir string) bool {
	return dir == "." && !strings.HasPrefix(p, "../") && !path.IsAbs(p) || p == dir || strings.HasPrefix(p, dir+"/")
}

// inTrusted reports whether p is in a trusted checkout inside dir.
func inTrusted(p, dir string, trusted map[string]bool) bool {
	for t := range trusted {
		if t != dir && within(t, dir) && within(p, t) {
			return true
		}
	}
	return false
}

// Commands that run code of the project in the current directory. A nil
// list means any arguments; otherwise one of them must be the first
// argument that is not a flag.
var projectCommands = map[string][]string{
	"npm":  {"install", "i", "ci", "run", "run-script", "test", "t", "start", "build", "rebuild", "publish", "pack"},
	"pnpm": {"install", "i", "run", "test", "start", "build", "rebuild", "publish", "pack", "exec"},
	"yarn": {"", "install", "run", "test", "start", "build", "pack", "publish", "workspaces", "workspace"},
	"bun":  {"install", "i", "run", "test", "build"},
	"make": nil, "gmake": nil, "just": nil, "task": nil, "rake": nil, "tox": nil, "nox": nil, "pytest": nil,
	"gradle": nil, "mvn": nil, "ant": nil, "sbt": nil, "cmake": nil, "ninja": nil,
	"bundle":    {"install", "exec", ""},
	"cargo":     {"build", "test", "run", "check", "clippy", "bench", "nextest"},
	"go":        {"test", "run", "generate"},
	"composer":  {"install", "update", "test", "run", "run-script"},
	"dotnet":    {"build", "test", "run", "publish", "restore", "pack"},
	"swift":     {"build", "test", "run"},
	"poetry":    {"install", "build", "run"},
	"uv":        {"sync", "run", "build"},
	"pdm":       {"install", "sync", "build", "run"},
	"hatch":     {"build", "run", "test"},
	"terraform": {"init", "plan", "apply"},
}

var (
	separatorRe = regexp.MustCompile(`\|\||&&|[;|\n]`)
	assignRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=\S*$`)
	interpreter = map[string]bool{
		"bash": true, "sh": true, "zsh": true, "source": true, ".": true, "python": true, "python3": true,
		"node": true, "ruby": true, "perl": true, "php": true, "pwsh": true,
	}
	wrapper = map[string]bool{"sudo": true, "exec": true, "time": true, "command": true, "nice": true, "xvfb-run": true, "then": true, "do": true, "if": true, "!": true, "{": true, "(": true}
)

// executes reports whether a script that starts in the directory dir runs a
// program of the checkout in the directory pull. It only recognizes common
// commands: false means not known.
func executes(script, dir, pull string, trusted map[string]bool) bool {
	script = strings.ReplaceAll(script, "\\\n", " ")
	ours := func(p string) bool {
		p = path.Join(dir, p)
		return within(p, pull) && !inTrusted(p, pull, trusted)
	}
	for _, command := range separatorRe.Split(script, -1) {
		words := strings.Fields(command)
		for len(words) > 0 && (wrapper[words[0]] || assignRe.MatchString(words[0])) {
			words = words[1:]
		}
		if len(words) == 0 || strings.HasPrefix(words[0], "#") {
			continue
		}
		name, args := strings.Trim(words[0], `"'`), words[1:]
		if name == "cd" && len(args) > 0 {
			target := strings.Trim(args[0], `"'`)
			if strings.ContainsAny(target, "$~") || path.IsAbs(target) {
				return false // some other place
			}
			dir = path.Join(dir, target)
			continue
		}
		if runsProject(name, args) && ours(".") {
			return true
		}
		file := name
		if interpreter[name] {
			file = ""
			if len(args) > 0 {
				file = strings.Trim(args[0], `"'`)
			}
			if strings.HasPrefix(name, "python") && len(args) > 1 && args[0] == "-m" && slices.Contains([]string{"pytest", "build", "tox", "nox"}, args[1]) && ours(".") {
				return true
			}
			if file == "" || strings.HasPrefix(file, "-") || strings.HasPrefix(file, "<") {
				continue
			}
		} else if !strings.Contains(name, "/") {
			continue
		}
		if !strings.ContainsAny(file, "$~`*(){}<>=:") && !path.IsAbs(file) && ours(file) {
			return true
		}
	}
	return false
}

// runsProject reports whether a command runs or installs the project of the
// current directory.
func runsProject(name string, args []string) bool {
	if name == "pip" || name == "pip3" || strings.HasPrefix(name, "python") && len(args) > 1 && args[0] == "-m" && args[1] == "pip" {
		// The project, or packages it chooses.
		if !slices.Contains(args, "install") {
			return false
		}
		return slices.ContainsFunc(args, func(a string) bool {
			a = strings.Trim(a, `"'`)
			return a == "-r" || a == "--requirement" || a == "-e" || a == "--editable" || a == "." || strings.HasPrefix(a, ".[") || strings.HasPrefix(a, "./")
		})
	}
	first, ok := projectCommands[name]
	if !ok {
		return false
	}
	if first == nil {
		return !slices.Contains(args, "--version")
	}
	sub := ""
	for _, a := range args {
		switch {
		case a == "--ignore-scripts", a == "-g", a == "--global", a == "--version", a == "-v":
			return false
		case strings.HasPrefix(a, "-"):
		case sub == "":
			sub = a
		}
	}
	return slices.Contains(first, sub)
}
