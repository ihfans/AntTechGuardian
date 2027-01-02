// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pipinstall finds the requirements files that shell commands hand to
// pip, uv and pip-sync, such as "pip install -r deps/base.lst" in a Dockerfile
// or a workflow. These tools take a file of any name, so the commands can be
// the only place that says what a file is.
//
// The reader is no shell. It runs nothing, follows no conditions or loops, and
// only knows variables with a plain value. A path that depends on anything
// else is reported as not known instead of being guessed.
package pipinstall

import (
	"path"
	"regexp"
	"strings"
)

// Unknown stands for a part of a text that the files do not determine. A
// script that contains the byte is not read.
const Unknown = "\x00"

const (
	// maxScript bounds the text that is read of one script.
	maxScript = 1 << 20
	// maxNesting bounds "sh -c" inside "sh -c".
	maxNesting = 4
	// maxRefs bounds the files named by one script.
	maxRefs = 256
	// maxValue bounds the value of a word or variable.
	maxValue = 4 << 10
	// maxDirs bounds the directories remembered by "(" and pushd.
	maxDirs = 64
)

// Install is a command that names requirements files or constraints files.
type Install struct {
	// Files are what the command installs.
	Files []Ref
	// Constraints limit the versions of what it installs.
	Constraints []Ref
}

// Ref is a file that a command names.
type Ref struct {
	// Option is the option or command in front of the name, such as "-r".
	Option string
	// Raw is the name as written.
	Raw string
	// Paths are the readings of the name, joined with the working directory.
	// There are two when a backslash can be a path separator. A path with
	// [Unknown] is not determined.
	Paths []string
	// Offset is where the name starts in the script.
	Offset int
}

// Env is what is known when a script starts.
type Env struct {
	// Dir is the absolute working directory.
	Dir string
	// Var returns the value of a variable, which can contain [Unknown], and
	// whether the files give it one; nil when there are none.
	Var func(name string) (string, bool)
	// Expr returns the value of a "${{ }}" expression, given its trimmed
	// text; nil when the format has none.
	Expr func(string) string
}

// Installs returns the commands of a script that name files. Together they
// have at most one file more than a [Collector] takes, so that it can report
// that there are too many.
func Installs(script string, env Env) []Install {
	if len(script) > maxScript || !strings.Contains(strings.ToLower(script), "pip") || strings.Contains(script, Unknown) {
		return nil
	}
	s := newShell(env)
	s.script(script, 0, -1)
	return s.installs
}

// ArgsInstalls is like [Installs] for a command that runs without a shell.
func ArgsInstalls(args []string, env Env) []Install {
	s := newShell(env)
	cmd := make([]word, len(args))
	size := 0
	for i, a := range args {
		if size += len(a); size > maxScript || strings.Contains(a, Unknown) {
			return nil
		}
		cmd[i] = word{raw: a, val: a}
	}
	s.command(cmd, 0, 0)
	return s.installs
}

// word is a word of a command.
type word struct {
	raw string
	val string // after quotes and variables
	off int
}

type shell struct {
	dir, prev string
	saved     []string          // by "("
	pushed    []string          // by pushd
	vars      map[string]string // set by the script
	outer     func(string) (string, bool)
	expr      func(string) string
	installs  []Install
	named     int // files in installs
}

func newShell(env Env) *shell {
	return &shell{dir: env.Dir, prev: Unknown, vars: map[string]string{}, outer: env.Var, expr: env.Expr}
}

func (s *shell) value(name string) (string, bool) {
	v, ok := s.vars[name]
	if !ok && s.outer != nil {
		v, ok = s.outer(name)
	}
	return v, ok
}

// lookup returns the value of a variable. One that is not set in the files can
// be set outside of them.
func (s *shell) lookup(name string) string {
	if v, ok := s.value(name); ok {
		return v
	}
	return Unknown
}

// set records an assignment. Conditions are not followed, so a variable with
// two values has none that is known.
func (s *shell) set(name, value string) {
	if old, ok := s.value(name); ok && old != value || len(value) > maxValue {
		value = Unknown
	}
	s.vars[name] = value
}

// scanner splits a script into words and commands.
type scanner struct {
	*shell
	text  string
	depth int
	base  int // offset to report for every word, or -1 for their own

	cmd      []word
	val      strings.Builder
	start    int // of the current word, or -1
	drop     bool
	heredocs []heredoc
}

type heredoc struct {
	name string
	tabs bool
}

func (s *shell) script(text string, depth, base int) {
	sc := &scanner{shell: s, text: text, depth: depth, base: base, start: -1}
	for i := 0; i < len(text) && !s.full(); {
		i = sc.next(i)
	}
	sc.endCommand(len(text))
}

func (sc *scanner) begin(i int) {
	if sc.start < 0 {
		sc.start = i
	}
}

// add appends to the current word, which starts at i when there is none.
func (sc *scanner) add(i int, text string) {
	sc.begin(i)
	if sc.val.Len()+len(text) > maxValue {
		text = Unknown
		if strings.HasSuffix(sc.val.String(), Unknown) {
			return
		}
	}
	sc.val.WriteString(text)
}

func (sc *scanner) endWord(i int) {
	if sc.start < 0 {
		return
	}
	if !sc.drop {
		off := sc.base
		if off < 0 {
			off = sc.start
		}
		sc.cmd = append(sc.cmd, word{raw: sc.text[sc.start:i], val: sc.val.String(), off: off})
	}
	sc.drop, sc.start = false, -1
	sc.val.Reset()
}

func (sc *scanner) endCommand(i int) {
	sc.endWord(i)
	sc.drop = false
	if len(sc.cmd) > 0 {
		sc.command(sc.cmd, sc.depth, 0)
		sc.cmd = nil
	}
}

// next reads what is at i and returns the offset after it.
func (sc *scanner) next(i int) int {
	c := sc.text[i]
	rest := sc.text[i+1:]
	switch c {
	case ' ', '\t', '\r':
		sc.endWord(i)
	case '\n':
		sc.endCommand(i)
		return sc.skipHeredocs(i + 1)
	case ';', '|', '&':
		sc.endCommand(i)
	case '(':
		sc.endCommand(i)
		if len(sc.saved) < maxDirs {
			sc.saved = append(sc.saved, sc.dir)
		}
	case ')':
		sc.endCommand(i)
		if n := len(sc.saved); n > 0 {
			sc.dir, sc.saved = sc.saved[n-1], sc.saved[:n-1]
		}
	case '<', '>':
		return sc.redirect(i)
	case '#':
		if sc.start < 0 {
			if n := strings.IndexByte(rest, '\n'); n >= 0 {
				return i + 1 + n
			}
			return len(sc.text)
		}
		sc.add(i, "#")
	case '\'':
		n := strings.IndexByte(rest, '\'')
		if n < 0 {
			sc.add(i, Unknown)
			return len(sc.text)
		}
		sc.add(i, rest[:n])
		return i + n + 2
	case '"':
		sc.begin(i)
		return sc.doubleQuoted(i + 1)
	case '\\':
		if n := lineEnd(rest); n > 0 {
			return i + 1 + n
		}
		if rest == "" {
			return i + 1
		}
		sc.add(i, rest[:1])
		return i + 2
	case '`':
		// PowerShell continues a line with it.
		if n := lineEnd(rest); n > 0 {
			return i + 1 + n
		}
		return sc.backquoted(i)
	case '$':
		return sc.dollar(i)
	case '*', '?', '[':
		// The names it matches depend on the files at that time.
		sc.add(i, Unknown)
	case '~':
		if sc.start < 0 {
			sc.add(i, Unknown) // a home directory
		} else {
			sc.add(i, "~")
		}
	default:
		n := strings.IndexAny(rest, " \t\r\n;|&()<>#'\"\\`$*?[~")
		if n < 0 {
			n = len(rest)
		}
		sc.add(i, sc.text[i:i+1+n])
		return i + 1 + n
	}
	return i + 1
}

// lineEnd returns the length of the line ending at the start of s, or 0.
func lineEnd(s string) int {
	switch {
	case strings.HasPrefix(s, "\n"):
		return 1
	case strings.HasPrefix(s, "\r\n"):
		return 2
	}
	return 0
}

func (sc *scanner) backquoted(i int) int {
	sc.add(i, Unknown)
	n := strings.IndexByte(sc.text[i+1:], '`')
	if n < 0 {
		return len(sc.text)
	}
	return i + n + 2
}

func (sc *scanner) doubleQuoted(i int) int {
	for i < len(sc.text) {
		switch c := sc.text[i]; c {
		case '"':
			return i + 1
		case '\\':
			switch {
			case i+1 == len(sc.text):
				return i + 1
			case strings.IndexByte("$`\"\\", sc.text[i+1]) >= 0:
				sc.add(i, sc.text[i+1:i+2])
				i += 2
			case lineEnd(sc.text[i+1:]) > 0:
				i += 1 + lineEnd(sc.text[i+1:])
			default:
				sc.add(i, `\`)
				i++
			}
		case '`':
			i = sc.backquoted(i)
		case '$':
			i = sc.dollar(i)
		default:
			n := strings.IndexAny(sc.text[i:], "\"\\`$")
			if n < 0 {
				n = len(sc.text) - i
			}
			sc.add(i, sc.text[i:i+n])
			i += n
		}
	}
	return i
}

var (
	varRe = regexp.MustCompile(`^(?:env:)?([A-Za-z_][A-Za-z0-9_]*)`)
	// braceRe matches the inside of "${NAME}" with an optional default.
	braceRe = regexp.MustCompile(`^(?:env:)?([A-Za-z_][A-Za-z0-9_]*)$`)
)

// dollar reads the substitution at i.
func (sc *scanner) dollar(i int) int {
	rest := sc.text[i+1:]
	switch {
	case strings.HasPrefix(rest, "{{") && sc.expr != nil:
		n := strings.Index(rest, "}}")
		if n < 0 {
			sc.add(i, Unknown)
			return len(sc.text)
		}
		sc.add(i, sc.expr(strings.TrimSpace(rest[2:n])))
		return i + n + 3
	case strings.HasPrefix(rest, "{"):
		n := strings.IndexByte(rest, '}')
		if n < 0 {
			sc.add(i, Unknown)
			return len(sc.text)
		}
		v := Unknown
		if m := braceRe.FindStringSubmatch(rest[1:n]); m != nil {
			v = sc.lookup(m[1])
		}
		sc.add(i, v)
		return i + n + 2
	case strings.HasPrefix(rest, "("):
		sc.add(i, Unknown)
		return skipParens(sc.text, i+1)
	}
	if m := varRe.FindStringSubmatch(rest); m != nil {
		sc.add(i, sc.lookup(m[1]))
		return i + 1 + len(m[0])
	}
	if rest != "" && strings.IndexByte("0123456789@*#?$!-", rest[0]) >= 0 {
		sc.add(i, Unknown)
		return i + 2
	}
	sc.add(i, "$")
	return i + 1
}

// skipParens returns the offset after the ")" that closes the "(" at i.
func skipParens(s string, i int) int {
	depth := 0
	for ; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\'':
			n := strings.IndexByte(s[i+1:], '\'')
			if n < 0 {
				return len(s)
			}
			i += n + 1
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

var heredocRe = regexp.MustCompile(`^<<(-?)[ \t]*['"\\]?([A-Za-z0-9_.-]+)['"]?`)

// redirect skips a redirection, whose file is no argument of the command.
func (sc *scanner) redirect(i int) int {
	if sc.start >= 0 && strings.Trim(sc.val.String(), "0123456789") == "" {
		// "2>": the number of a stream.
		sc.start = -1
		sc.val.Reset()
	}
	sc.endWord(i)
	if m := heredocRe.FindStringSubmatch(sc.text[i:]); m != nil && !strings.HasPrefix(sc.text[i:], "<<<") {
		sc.heredocs = append(sc.heredocs, heredoc{name: m[2], tabs: m[1] != ""})
		return i + len(m[0])
	}
	if strings.HasPrefix(sc.text[i+1:], "(") {
		sc.add(i, Unknown) // the output of a command
		return skipParens(sc.text, i+1)
	}
	for i < len(sc.text) && strings.IndexByte("<>&|", sc.text[i]) >= 0 {
		i++
	}
	sc.drop = true
	return i
}

// skipHeredocs skips the here-documents that start at i.
func (sc *scanner) skipHeredocs(i int) int {
	for _, h := range sc.heredocs {
		for i < len(sc.text) {
			line, _, _ := strings.Cut(sc.text[i:], "\n")
			i = min(i+len(line)+1, len(sc.text))
			line = strings.TrimSuffix(line, "\r")
			if h.tabs {
				line = strings.TrimLeft(line, "\t")
			}
			if line == h.name {
				break
			}
		}
	}
	sc.heredocs = nil
	return i
}

var (
	assignRe = regexp.MustCompile(`^(?:\$env:)?([A-Za-z_][A-Za-z0-9_]*)=`)
	pipRe    = regexp.MustCompile(`(?i)^pip[0-9.]*(?:\.exe)?$`)
	shellRe  = regexp.MustCompile(`^(?:ba|da|a|z|k)?sh$`)
	// syncRe matches the command of pip-tools.
	syncRe   = regexp.MustCompile(`(?i)^pip-sync(?:\.exe)?$`)
	shellCRe = regexp.MustCompile(`^-[a-z]*c$`)
	// fileOptionRe matches "-r" and "-c" with the options without a value that
	// can be in front of them, and a name that follows directly.
	fileOptionRe = regexp.MustCompile(`^-[qvUI]*([rc])(.*)$`)
	cmdVarRe     = regexp.MustCompile(`%[A-Za-z_][A-Za-z0-9_]*%`)
	driveRe      = regexp.MustCompile(`^[A-Za-z]:`)
)

// base returns the name of the program that a word stands for.
func base(w word) string {
	f := strings.Fields(w.val)
	if len(f) == 0 {
		return ""
	}
	v := f[len(f)-1] // PIP="python -m pip"
	return v[strings.LastIndexAny(v, `/\`)+1:]
}

// command handles one simple command.
func (s *shell) command(cmd []word, depth, nested int) {
	n := 0
	for n < len(cmd) && assignRe.MatchString(cmd[n].raw) {
		n++
	}
	if n == len(cmd) {
		s.assign(cmd)
		return
	}
	cmd = cmd[n:]
	for len(cmd) > 1 && isKeyword(cmd[0].val) {
		cmd = cmd[1:]
	}
	args := cmd[1:]
	switch name := base(cmd[0]); strings.ToLower(name) {
	case "echo", "printf", "write-host", "write-output":
		return
	case "export", "declare", "local", "readonly", "typeset":
		s.assign(args)
		return
	case "for", "select":
		if len(args) > 0 {
			s.vars[args[0].val] = Unknown
		}
		return
	case "read", "unset":
		for _, w := range args {
			s.vars[w.val] = Unknown
		}
		return
	case "cd", "chdir", "pushd", "set-location":
		if name == "pushd" && len(s.pushed) < maxDirs {
			s.pushed = append(s.pushed, s.dir)
		}
		s.chdir(args)
		return
	case "popd":
		s.prev = s.dir
		s.dir = Unknown
		if k := len(s.pushed); k > 0 {
			s.dir, s.pushed = s.pushed[k-1], s.pushed[:k-1]
		}
		return
	}
	for i, w := range cmd {
		if shellRe.MatchString(base(w)) && depth+nested < maxNesting {
			for j := i + 1; j+1 < len(cmd) && strings.HasPrefix(cmd[j].val, "-"); j++ {
				if shellCRe.MatchString(cmd[j].val) {
					s.nested(cmd[j+1], depth+nested+1)
					return
				}
			}
		}
		if pipRe.MatchString(base(w)) || strings.Contains(w.val, Unknown) && strings.Contains(strings.ToLower(w.raw), "pip") {
			s.pip(cmd[i+1:])
			return
		}
		if args, ok := syncArgs(cmd, i); ok {
			s.pipSync(args, w.off)
			return
		}
	}
}

// nested reads the script of "sh -c". What it changes ends with it.
func (s *shell) nested(w word, depth int) {
	inner := newShell(Env{Dir: s.dir, Var: s.value, Expr: s.expr})
	inner.installs, inner.named = s.installs, s.named
	inner.script(w.val, depth, w.off)
	s.installs, s.named = inner.installs, inner.named
}

func isKeyword(s string) bool {
	switch s {
	case "if", "then", "elif", "else", "while", "until", "do", "!", "{", "time", "exec", "command":
		return true
	}
	return false
}

func (s *shell) assign(words []word) {
	for _, w := range words {
		if m := assignRe.FindStringSubmatch(w.raw); m != nil {
			_, v, _ := strings.Cut(w.val, "=")
			s.set(m[1], v)
		}
	}
}

func (s *shell) chdir(args []word) {
	for len(args) > 0 && (args[0].val == "--" || args[0].val == "/d" || args[0].val == "-P" || args[0].val == "-L") {
		args = args[1:]
	}
	old := s.dir
	switch {
	case len(args) == 0:
		s.dir = Unknown
	case args[0].val == "-":
		s.dir = s.prev
	default:
		s.dir = Join(s.dir, readings(args[0])[0])
	}
	s.prev = old
}

// Join returns the absolute path of p for the working directory dir.
func Join(dir, p string) string {
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	if strings.HasPrefix(p, Unknown) || driveRe.MatchString(p) {
		return Unknown
	}
	return path.Join(dir, p)
}

// readings returns what a word can stand for as a path.
func readings(w word) []string {
	raw := strings.Trim(w.raw, `"'`)
	if cmdVarRe.MatchString(raw) {
		return []string{Unknown}
	}
	if strings.Contains(raw, `\`) && !strings.ContainsAny(raw, "$`\"'\n") {
		return []string{strings.ReplaceAll(raw, `\`, "/"), w.val}
	}
	return []string{w.val}
}

// full reports whether no more files are read. One more than the limit is, for
// the [Collector] to report.
func (s *shell) full() bool { return s.named > maxRefs }

// file adds the file that w names after option to list.
func (s *shell) file(list *[]Ref, option string, w word) {
	if w.val == "" || s.full() {
		return
	}
	s.named++
	r := Ref{Option: option, Raw: w.raw, Offset: w.off}
	if strings.Contains(w.val, "://") {
		r.Paths = []string{Unknown}
	} else {
		for _, p := range readings(w) {
			r.Paths = append(r.Paths, Join(s.dir, p))
		}
	}
	*list = append(*list, r)
}

func (s *shell) add(in Install) {
	if len(in.Files)+len(in.Constraints) > 0 {
		s.installs = append(s.installs, in)
	}
}

// after returns the part of a word that is its value, such as "a" of "-ra".
func after(w word, value string) word {
	w.raw, w.val = strings.TrimPrefix(w.raw, strings.TrimSuffix(w.val, value)), value
	return w
}

// fileOptions are the long options of pip and uv that name a file, by what
// they are reported as.
var fileOptions = map[string]string{
	"--requirement": "-r", "--requirements": "-r", "--constraint": "-c", "--constraints": "-c",
}

// pip handles the arguments of pip and of "uv pip".
func (s *shell) pip(args []word) {
	option := false
	for len(args) > 0 {
		v := args[0].val
		if v == "sync" { // pip itself has no such command
			s.uvSync(args[1:])
			return
		}
		if v == "install" || v == "download" || v == "wheel" {
			break
		}
		if !strings.HasPrefix(v, "-") && !option {
			return
		}
		option = strings.HasPrefix(v, "-")
		args = args[1:]
	}
	var in Install
	for i := 1; i < len(args) && args[i].val != "--"; i++ {
		w := args[i]
		name, value, has := strings.Cut(w.val, "=")
		option := fileOptions[name]
		if option != "" && has {
			w = after(w, value)
		} else {
			if m := fileOptionRe.FindStringSubmatch(w.val); m != nil {
				option, value = "-"+m[1], m[2]
			}
			switch {
			case option == "":
				continue
			case value != "":
				w = after(w, value)
			default:
				if i++; i == len(args) {
					continue
				}
				w = args[i]
			}
		}
		if option == "-c" {
			s.file(&in.Constraints, option, w)
		} else {
			s.file(&in.Files, option, w)
		}
	}
	s.add(in)
}

// syncOptions says which options of a command that takes names of files
// without an option have a value of their own.
type syncOptions struct {
	long  map[string]bool
	short string
}

func longOptions(names string) map[string]bool {
	out := map[string]bool{}
	for n := range strings.FieldsSeq(names) {
		out["--"+n] = true
	}
	return out
}

var (
	// https://docs.astral.sh/uv/reference/cli/#uv-pip-sync
	uvSyncOptions = syncOptions{short: "cbptifC", long: longOptions(`
		constraint constraints build-constraint build-constraints extra group python target prefix python-version
		python-platform output-format torch-backend index default-index index-url extra-index-url find-links
		index-strategy keyring-provider config-setting config-settings config-settings-package link-mode
		exclude-newer exclude-newer-package refresh-package reinstall-package no-binary only-binary no-build-package
		no-binary-package no-build-isolation-package no-sources-package cache-dir config-file color
		python-preference allow-insecure-host trusted-host preview-features preview-feature directory project`)}
	// https://pip-tools.readthedocs.io/en/stable/cli/pip-sync/
	pipSyncOptions = syncOptions{short: "fi", long: longOptions(`
		find-links index-url extra-index-url trusted-host python-executable cert client-cert pip-args config`)}
)

// uvSync handles the arguments of "uv pip sync".
func (s *shell) uvSync(args []word) {
	in, _ := s.sync("uv pip sync", args, uvSyncOptions)
	s.add(in)
}

// pipSync handles the arguments of pip-sync, which is at off. Without a file it
// takes requirements.txt.
func (s *shell) pipSync(args []word, off int) {
	in, ok := s.sync("pip-sync", args, pipSyncOptions)
	if ok && len(in.Files) == 0 {
		s.file(&in.Files, "pip-sync", word{raw: "requirements.txt", val: "requirements.txt", off: off})
	}
	s.add(in)
}

// sync reads the arguments of a command that installs the files it names. ok
// is false when it only prints something.
func (s *shell) sync(command string, args []word, opts syncOptions) (in Install, ok bool) {
	for i := 0; i < len(args); i++ {
		w := args[i]
		switch {
		case w.val == "--":
			for _, w := range args[i+1:] {
				s.file(&in.Files, command, w)
			}
			return in, true
		case w.val == "--help" || w.val == "-h" || w.val == "--version":
			return Install{}, false
		case strings.HasPrefix(w.val, "--"):
			name, value, has := strings.Cut(w.val, "=")
			switch {
			case !opts.long[name]:
				continue
			case has:
				w = after(w, value)
			default:
				if i++; i == len(args) {
					continue
				}
				w = args[i]
			}
			if fileOptions[name] == "-c" {
				s.file(&in.Constraints, "-c", w)
			}
		case len(w.val) > 1 && w.val[0] == '-':
			at := strings.IndexAny(w.val, opts.short)
			if at < 0 {
				continue
			}
			letter := w.val[at]
			if at+1 < len(w.val) {
				w = after(w, w.val[at+1:])
			} else {
				if i++; i == len(args) {
					continue
				}
				w = args[i]
			}
			if letter == 'c' {
				s.file(&in.Constraints, "-c", w)
			}
		default:
			s.file(&in.Files, command, w)
		}
	}
	return in, true
}

// syncArgs returns the arguments of pip-sync when the word i of a command runs
// it. It runs without arguments, so more has to be asked than for pip: the
// word can be a file that another program works on.
func syncArgs(cmd []word, i int) ([]word, bool) {
	name := base(cmd[i])
	if i > 0 {
		if strings.ContainsAny(cmd[i].val, " \t\n") || strings.HasPrefix(cmd[0].val, "-") { // "command -v"
			return nil, false
		}
		switch base(cmd[0]) {
		case "which", "where", "type", "hash", "test", "[", "[[", "ls", "cat", "rm", "ln", "cp", "mv", "chmod", "chown", "touch", "git", "install":
			return nil, false
		}
	}
	switch {
	case syncRe.MatchString(name):
		return cmd[i+1:], true
	case name == "piptools" && i+1 < len(cmd) && cmd[i+1].val == "sync":
		return cmd[i+2:], true
	}
	return nil, false
}
