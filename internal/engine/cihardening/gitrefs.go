// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// A job can fetch the commit of a pull request in one step and check it out
// in a later one. This file follows the names under which git keeps such a
// commit between the steps of one job.

// refs says which names of one repository stand for code of a pull request.
type refs struct {
	// pulls holds full names such as "refs/heads/pr", the name FETCH_HEAD,
	// and commits as they are written in the file.
	pulls map[string]bool
	// below holds the start of names, from a refspec with "*".
	below map[string]bool
	// forks are the remotes that are the repository of the pull request.
	forks map[string]bool
}

// gitState is what the steps of a job have fetched so far.
type gitState struct {
	// repos holds the repositories by their directory in the workspace.
	repos map[string]*refs
}

func newGitState() *gitState { return &gitState{repos: map[string]*refs{".": newRefs()}} }

func newRefs() *refs {
	return &refs{pulls: map[string]bool{}, below: map[string]bool{}, forks: map[string]bool{}}
}

// at returns the repository that holds dir, and its directory.
func (g *gitState) at(dir string) (*refs, string) {
	if len(dir) > 2*maxShellValue {
		dir = "."
	}
	for d := dir; ; d = path.Dir(d) {
		if r := g.repos[d]; r != nil {
			return r, d
		}
		if d == "." || d == "/" || d == ".." {
			return g.repos["."], "."
		}
	}
}

// add records a repository in a directory of the workspace.
func (g *gitState) add(dir string) {
	if g.repos[dir] == nil && len(dir) <= 2*maxShellValue {
		g.repos[dir] = newRefs()
	}
}

// replaced records that actions/checkout ran for dir. It fetches, and it
// deletes the local branches of a repository that is already there.
func (g *gitState) replaced(dir string) {
	g.add(dir)
	r, _ := g.at(dir)
	for name := range r.pulls {
		if name == fetchHead || strings.HasPrefix(name, "refs/heads/") {
			delete(r.pulls, name)
		}
	}
}

const fetchHead = "FETCH_HEAD"

// switched is a git command that puts code of a pull request, fetched
// before, into the workspace.
type switched struct {
	start, end int
	what       string
	// dir is where the script is then, and repo the repository.
	dir, repo string
}

// valueFlags are the flags of git commands whose value is the next word.
var valueFlags = map[string][]string{
	"":         {"-C", "-c", "--git-dir", "--work-tree", "--namespace"},
	"fetch":    {"--depth", "--deepen", "--shallow-since", "--shallow-exclude", "--refmap", "-o", "--server-option", "--upload-pack", "--negotiation-tip", "-j", "--jobs", "--filter"},
	"checkout": {"-b", "-B", "--orphan", "--conflict"},
	"switch":   {"-c", "-C", "--create", "--force-create", "--orphan", "--conflict"},
	"merge":    {"-m", "-F", "--file", "-s", "--strategy", "-X", "--strategy-option", "--into-name"},
	"pull":     {"--depth", "--deepen", "--shallow-since", "--shallow-exclude", "-o", "--server-option", "--upload-pack", "-j", "--jobs", "-s", "--strategy", "-X", "--strategy-option"},
	"remote":   {"-t", "-m"},
	"clone":    {"-b", "--branch", "--depth", "-c", "--config", "-o", "--origin", "-j", "--jobs", "--filter", "--reference", "--template", "-u", "--upload-pack", "--separate-git-dir"},
	"tag":      {"-m", "-F", "-u"},
}

// gitArgs separates the arguments of a git command from its flags. Those
// after "--" are paths and are left out. flags holds the value of a flag, or
// an empty text.
func gitArgs(sub string, words []string) (args []string, flags map[string]string) {
	flags = map[string]string{}
	for i := 0; i < len(words); i++ {
		word := words[i]
		switch {
		case word == "--":
			return args, flags
		case len(word) > 1 && word[0] == '-':
			name, v, _ := strings.Cut(word, "=")
			if name == word && slices.Contains(valueFlags[sub], word) && i+1 < len(words) {
				i++
				v = words[i]
			}
			flags[name] = v
		default:
			args = append(args, word)
		}
	}
	return args, flags
}

// follow reads the git commands of a step and returns the first one that
// checks out what this or an earlier step fetched from a pull request. dir
// is the directory the script starts in, and always says that the step
// certainly runs. Only what is certainly replaced is forgotten.
func (g *gitState) follow(sc scope, s *githubactions.Step, dir string, always bool) *switched {
	if !strings.Contains(s.Run.Text, "git") {
		return nil
	}
	var first *switched
	known := true // the directory is in the workspace
	for _, c := range commands(s.Run.Text) {
		words := c.words
		for len(words) > 0 && (wrapper[words[0]] || words[0] == "else" || assignRe.MatchString(words[0])) {
			words = words[1:]
		}
		if len(words) < 2 {
			continue
		}
		if words[0] == "cd" {
			dir, known = enter(dir, known, words[1])
			continue
		}
		if words[0] != "git" {
			continue
		}
		at, here := dir, known
		i := 1
		for ; i < len(words) && strings.HasPrefix(words[i], "-"); i++ {
			if slices.Contains(valueFlags[""], words[i]) && i+1 < len(words) {
				if words[i] == "-C" {
					at, here = enter(at, here, words[i+1])
				}
				i++
			}
		}
		if i >= len(words) || !here {
			continue
		}
		r, root := g.at(at)
		if !sc.meter.spend(partCost + len(r.pulls) + len(r.below) + len(r.forks)) {
			return nil
		}
		sub := words[i]
		if g.command(sc, r, at, sub, words[i+1:], always && !c.maybe) && first == nil {
			first = &switched{start: c.start, end: c.end, what: "git " + sub, dir: at, repo: root}
		}
	}
	return first
}

// enter returns the directory after "cd to", and whether it is known.
func enter(dir string, known bool, to string) (string, bool) {
	for _, root := range []string{"$GITHUB_WORKSPACE", "${GITHUB_WORKSPACE}", "${{ github.workspace }}"} {
		if rest, ok := strings.CutPrefix(to, root); ok && (rest == "" || rest[0] == '/') {
			dir, known, to = ".", true, "."+rest
		}
	}
	if !known || strings.ContainsAny(to, "$~*") || path.IsAbs(to) || to == "-" {
		return dir, false
	}
	if len(dir)+len(to) > maxShellValue {
		return dir, false
	}
	dir = path.Join(dir, to)
	return dir, dir != ".." && !strings.HasPrefix(dir, "../")
}

// command applies one git command. It reports whether the command checks out
// code of a pull request by a name known from a fetch.
func (g *gitState) command(sc scope, r *refs, dir, sub string, words []string, certain bool) bool {
	args, flags := gitArgs(sub, words)
	for i := range args {
		args[i] = sc.shellText(args[i])
	}
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool { _, ok := flags[n]; return ok })
	}
	switch sub {
	case "clone":
		if to := arg(1); to != "" {
			g.add(path.Join(dir, to))
		} else if from := arg(0); from != "" {
			g.add(path.Join(dir, strings.TrimSuffix(path.Base(from), ".git")))
		}
	case "init":
		g.add(path.Join(dir, arg(0)))
	case "remote":
		if (arg(0) == "add" || arg(0) == "set-url") && arg(2) != "" {
			set(r.forks, arg(1), sc.forkURL(arg(2)), certain)
		}
	case "config":
		if i := slices.IndexFunc(args, func(a string) bool {
			return strings.HasPrefix(a, "remote.") && strings.HasSuffix(a, ".fetch")
		}); i >= 0 {
			r.fetched(sc, arg(i+1), false, false)
		}
	case "fetch":
		r.fetch(sc, args, certain)
	case "pull":
		return r.fetch(sc, args, certain)
	case "branch", "tag":
		if len(args) == 2 && !has("-d", "-D", "--delete", "-m", "-M", "--move") {
			kind := map[string]string{"branch": "refs/heads/", "tag": "refs/tags/"}[sub]
			set(r.pulls, kind+arg(0), r.isPull(sc, arg(1), false), certain)
		}
	case "checkout", "switch":
		if len(args) == 0 {
			return false
		}
		pull := r.isPull(sc, args[0], true)
		for _, f := range []string{"-b", "-B", "-c", "-C", "--create", "--force-create"} {
			if v := flags[f]; v != "" {
				set(r.pulls, "refs/heads/"+sc.shellText(v), pull, certain)
			}
		}
		return pull
	case "reset":
		return r.isPull(sc, arg(0), false)
	case "merge":
		return slices.ContainsFunc(args, func(a string) bool { return r.isPull(sc, a, false) })
	}
	return false
}

// set records whether a name stands for code of a pull request. One that
// may not have been replaced keeps doing so.
func set(m map[string]bool, name string, pull, certain bool) {
	if pull {
		m[name] = true
	} else if certain {
		delete(m, name)
	}
}

// fetch applies the arguments of "git fetch" or "git pull", and reports
// whether FETCH_HEAD, which "git pull" merges, is code of a pull request.
func (r *refs) fetch(sc scope, args []string, certain bool) bool {
	fork, head := false, false
	if len(args) > 0 {
		fork = r.forks[args[0]] || sc.forkURL(args[0])
		head = fork
		for i, spec := range args[1:] {
			pull := r.fetched(sc, spec, fork, certain)
			if i == 0 {
				head = pull // FETCH_HEAD stands for the first one
			}
		}
	}
	set(r.pulls, fetchHead, head, certain)
	return head
}

// fetched applies a refspec, and reports whether its source is code of a
// pull request.
func (r *refs) fetched(sc scope, spec string, fork, certain bool) bool {
	src, dst, _ := strings.Cut(strings.TrimPrefix(spec, "+"), ":")
	pull := fork || sc.pullSource(src)
	if pull && src != "" && !strings.Contains(src, "/") {
		r.pulls[src] = true // a commit is also found by its hash
	}
	if dst == "" {
		return pull
	}
	switch {
	case strings.HasPrefix(dst, "refs/"):
	case strings.HasPrefix(dst, "heads/"), strings.HasPrefix(dst, "remotes/"), strings.HasPrefix(dst, "tags/"):
		dst = "refs/" + dst
	default:
		dst = "refs/heads/" + dst
	}
	if start, _, ok := strings.Cut(dst, "*"); ok {
		set(r.below, start, pull, certain)
	} else {
		set(r.pulls, dst, pull, certain)
	}
	return pull
}

// pullSource reports whether the source of a refspec is code of a pull
// request. The name of its branch is not: git looks it up in the remote.
func (s scope) pullSource(src string) bool {
	if strings.Contains(src, "workflow_run.pull_requests") {
		return false // these are never from a fork
	}
	if pullRefRe.MatchString(src) || strings.HasPrefix(src, "refs/pull/") {
		return true
	}
	o, _ := codeOf(s, src, "")
	return o == originPull || o == originLookup
}

// forkURL reports whether the URL of a remote is the repository of a pull
// request.
func (s scope) forkURL(url string) bool {
	return slices.ContainsFunc(s.textFlows(url, 0), func(f flow) bool {
		if f.path == nil {
			return false
		}
		name := refText(f.path)
		return isHeadRepo(f.path) || strings.HasPrefix(name, "github.event.pull_request.head.repo.") ||
			strings.HasPrefix(name, "github.event.workflow_run.head_repository.")
	})
}

// isPull reports whether a revision stands for fetched code of a pull
// request. With guess, a branch that only exists in a remote counts too, as
// for "git checkout".
func (r *refs) isPull(sc scope, rev string, guess bool) bool {
	if i := strings.IndexAny(rev, "~^"); i > 0 {
		rev = rev[:i]
	}
	if rev == "" {
		return false
	}
	names := []string{rev, "refs/" + rev, "refs/tags/" + rev, "refs/heads/" + rev, "refs/remotes/" + rev}
	for _, name := range names {
		if r.pulls[name] {
			return true
		}
		for start := range r.below {
			if strings.HasPrefix(name, start) {
				return true
			}
		}
	}
	for remote := range r.forks {
		if strings.HasPrefix(strings.TrimPrefix(strings.TrimPrefix(rev, "refs/"), "remotes/"), remote+"/") {
			return true
		}
	}
	if !guess {
		return false
	}
	for name := range r.pulls {
		if rest, ok := strings.CutPrefix(name, "refs/remotes/"); ok {
			if _, branch, _ := strings.Cut(rest, "/"); branch == rev {
				return true
			}
		}
	}
	if len(r.forks) > 0 {
		o, _ := codeOf(sc, rev, "${{ github.event.pull_request.head.repo.full_name }}")
		return o == originPull && strings.Contains(rev, "${{")
	}
	return false
}

var (
	shellVarRe = regexp.MustCompile(`\$(?:([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)\})`)
	exprTextRe = regexp.MustCompile(`\$\{\{[^{}]*\}\}`)
)

// maxShellValue bounds the env values that are written into a word, and the
// name of a directory.
const maxShellValue = 1 << 10

// shellText returns a word with the variables that "env" sets replaced by
// their text, and with expressions written in one way, so that two words
// for the same name are equal.
func (s scope) shellText(word string) string {
	if !strings.Contains(word, "$") {
		return word
	}
	word = shellVarRe.ReplaceAllStringFunc(word, func(m string) string {
		name := strings.Trim(m, "${}")
		for _, env := range s.envs {
			if v, ok := env[name]; ok {
				if len(v.Text) > maxShellValue || !s.meter.spend(len(v.Text)) {
					return m
				}
				return v.Text
			}
		}
		return "${" + name + "}"
	})
	return exprTextRe.ReplaceAllStringFunc(word, func(m string) string {
		return "${{ " + strings.Join(strings.Fields(m[3:len(m)-2]), " ") + " }}"
	})
}
