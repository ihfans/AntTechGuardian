// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
)

// setupProviders are the modules whose function "setup" takes the options of
// setuptools as they are written in the call.
var setupProviders = []string{"setuptools", "distutils", "numpy.distutils", "skbuild", "cx_Freeze", "Cython.Distutils"}

// codeRunners run the code of another file that the text names or computes.
var codeRunners = []string{"runpy.run_path", "runpy.run_module", "exec", "execfile"}

// codeLoaders load a module by a name that is a text. They count only when
// nothing is done with the result.
var codeLoaders = []string{"__import__", "importlib.import_module", "imp.load_source", "importlib.machinery.SourceFileLoader"}

// otherLibraries are modules that do not call setup: the standard library of
// Python 2 and 3, and libraries that scripts and applications often call.
var otherLibraries = strings.Fields(`
	__future__ __main__ _thread abc aifc argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb binascii
	bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop collections colorsys commands
	compileall concurrent configparser contextlib contextvars cookielib copy copyreg crypt csv ctypes curses dataclasses
	datetime dbm decimal difflib dis doctest email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput
	fnmatch formatter fractions ftplib functools gc genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac
	html http httplib idlelib imaplib imghdr imp importlib inspect io ipaddress itertools json keyword lib2to3 linecache
	locale logging lzma mailbox mailcap marshal math md5 mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc
	nis nntplib nt ntpath numbers opcode operator optparse os ossaudiodev parser pathlib pdb pickle pickletools pipes
	pkgutil platform plistlib poplib popen2 posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pyexpat
	queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex
	shutil signal site smtpd smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat
	statistics string stringprep struct subprocess sunau symbol symtable sys sysconfig syslog tabnanny tarfile telnetlib
	tempfile termios test textwrap this thread threading time timeit tkinter token tokenize tomllib trace traceback
	tracemalloc tty turtle types typing unicodedata unittest urllib urllib2 urlparse uu uuid venv warnings wave weakref
	webbrowser winreg winsound wsgiref xdrlib xml xmlrpc xmlrpclib zipapp zipfile zipimport zlib zoneinfo
	ConfigParser Queue SocketServer StringIO Tkinter __builtin__ cPickle cStringIO
	absl aiohttp alembic anyio arcade attr attrs boto3 botocore bpy bs4 celery certifi click colorama colorlog coloredlogs
	cv2 discord django dotenv fastapi fire flask gevent gi httpx jinja2 kivy langchain logfire loguru maya
	matplotlib mock mypy_extensions nltk numpy pandas pkg_resources playwright plotly psutil psycopg2 pydantic pygame
	pymongo pymysql pytest redis requests rich scipy seaborn selenium sentry_sdk simplejson six sklearn sqlalchemy
	starlette streamlit structlog tensorflow termcolor toml tomli torch tornado tqdm trio typer typing_extensions ujson urllib3
	uvicorn uvloop voluptuous win32api wx yaml`)

var (
	// helperRe matches code that has the function "setup" of setuptools, or
	// runs the code of another file.
	helperRe = regexp.MustCompile(`\bfrom\s+(?:setuptools|distutils|numpy\.distutils|skbuild|cx_Freeze)[\w.]*\s+import\s+(?:\([^)]*|[^\n(]*)\bsetup\b` +
		`|\b(?:setuptools|distutils\.core|skbuild|cx_Freeze)\.setup\b|\bimport\s+setuptools\s+as\b|\brunpy\.run_`)
	// loadedSetupRe matches the usual one-line file that imports setuptools in
	// the middle of the call.
	loadedSetupRe = regexp.MustCompile(`\b(?:__import__|import_module)\(\s*['"](?:setuptools|distutils\.core)['"]\s*\)\s*\.\s*setup\s*\(`)
	loadedNameRe  = regexp.MustCompile(`^['"][A-Za-z_][\w.]*['"]$`)
	// The code could not be split into tokens: a call that is a line of its
	// own outside of any block, or a program.
	bareCallRe = regexp.MustCompile(`(?m)^(?:[A-Za-z_][\w.]*[ \t]*\(|if[ \t(]+__name__\b)`)
	bareSafeRe = regexp.MustCompile(`^(?:print|if|super|sys\.path\.\w+)[ \t]*\($`)
)

const (
	helperDepth = 3  // files from one import to the next
	helperFiles = 40 // for one setup.py
	helperNames = 1000
	nameOrigins = 20 // meanings of one name that are looked at
)

// setupElsewhere returns the first place where a setup.py without a call of
// setup that can be read may lead to one in other code: its line and what is
// there, or 0. That is the function setup under a name given by an
// assignment, a call that runs another file, or a statement that only calls a
// function of a module that is not known to do something else. What the module
// does is looked up when it is in the scan. The code is read, never run.
//
// A module that only has the name setup.py calls such functions too, but
// mostly for a result, as a decorator, or from its own package.
func setupElsewhere(fsys fs.FS, p string, data []byte) (int, string) {
	if loadedSetupRe.Match(data) {
		return 0, ""
	}
	lines, ok := pyLines(string(data))
	if !ok {
		return setupElsewhereText(data)
	}
	c := newSetupCode(lines)
	if c.callsSetup() {
		return 0, ""
	}
	h := &helpers{fsys: fsys, seen: map[string]bool{}, known: map[string][]string{}}
	running, acting := c.running()
	for _, s := range running {
		if what := c.leads(s, acting[s.owner], h, path.Dir(p)); what != "" {
			return s.line, what
		}
	}
	// "import build" alone runs the file as well.
	var last *pyStatement
	for i, s := range running {
		switch {
		case s.toks[0].is("import"):
			last = &running[i]
		case s.toks[0].is("from") || len(s.toks) == 1 && s.toks[0].kind == pyString:
		default:
			return 0, ""
		}
	}
	if last != nil {
		if name := dottedName(last.toks[1:]); len(name) > 0 && h.leads(path.Dir(p), strings.Join(name, "."), true) {
			return last.line, "import " + strings.Join(name, ".")
		}
	}
	return 0, ""
}

// setupElsewhereText is [setupElsewhere] for code that cannot be split into
// tokens.
func setupElsewhereText(data []byte) (int, string) {
	code := setupCommentRe.ReplaceAll(data, nil)
	if setupRe.Match(code) && setupCallRe.Match(code) {
		return 0, ""
	}
	for _, at := range bareCallRe.FindAllIndex(code, -1) {
		if call := string(code[at[0]:at[1]]); !bareSafeRe.MatchString(call) {
			what := strings.TrimRight(call, " \t(") + "()"
			if strings.HasPrefix(what, "if") {
				what = "__main__"
			}
			return 1 + strings.Count(string(code[:at[0]]), "\n"), what
		}
	}
	return 0, ""
}

// pyStatement is one simple statement, or the head of a compound one.
type pyStatement struct {
	line  int
	owner string // the outermost function or class whose call runs it; "" when it runs on import
	head  bool
	toks  []pyTok
}

type setupCode struct {
	statements []pyStatement
	defined    map[string]bool     // functions and classes
	imported   map[string][]string // name to "module.member"
	assigned   map[string][]string // the same through "name = other.name"
	results    map[string][]string // name to the function whose result it is
	objects    map[string][]string // name to the class or function of this file
	star       []string            // modules of "import *"
}

func newSetupCode(lines []pyLine) *setupCode {
	c := &setupCode{
		defined: map[string]bool{}, imported: map[string][]string{},
		assigned: map[string][]string{}, results: map[string][]string{}, objects: map[string][]string{},
	}
	c.split(lines)
	raw := map[string][]string{}
	for _, s := range c.statements {
		if !s.toks[0].is("import") && !s.toks[0].is("from") {
			continue
		}
		importedNames(s.toks, raw)
		if last := len(s.toks) - 1; last >= 3 && s.toks[0].is("from") && s.toks[last].is("*") {
			module := ""
			for _, t := range s.toks[1 : last-1] {
				module += t.text
			}
			c.star = append(c.star, module)
		}
	}
	for name, from := range raw {
		for _, f := range from {
			module, member, isMember := strings.Cut(f, " ")
			if isMember && !strings.HasSuffix(module, ".") {
				module += "."
			}
			c.imported[name] = append(c.imported[name], module+member)
		}
		slices.Sort(c.imported[name])
		c.imported[name] = slices.Compact(c.imported[name])
		c.imported[name] = c.imported[name][:min(len(c.imported[name]), nameOrigins)]
	}
	for _, s := range c.statements {
		if s.head || len(s.toks) < 3 || s.toks[0].kind != pyName || !s.toks[1].is("=") {
			continue
		}
		value := dottedName(s.toks[2:])
		rest := s.toks[min(len(s.toks), 2+max(0, 2*len(value)-1)):]
		into := c.assigned
		if len(rest) > 0 {
			if !rest[0].is("(") {
				continue
			}
			into = c.results
		}
		name := s.toks[0].text
		if len(value) > 0 && value[0] != name && len(into[name]) < nameOrigins {
			into[name] = append(into[name], c.origins(value)...)
			if c.defined[value[0]] && len(c.objects[name]) < nameOrigins {
				c.objects[name] = append(c.objects[name], value[0])
			}
		}
	}
	return c
}

// split fills in the statements and the names that are defined.
func (c *setupCode) split(lines []pyLine) {
	type block struct {
		indent int
		name   string
		def    bool
	}
	var blocks []block
	owner := func() string {
		if !slices.ContainsFunc(blocks, func(b block) bool { return b.def }) {
			return ""
		}
		return blocks[0].name
	}
	for _, l := range lines {
		for len(blocks) > 0 && blocks[len(blocks)-1].indent >= l.indent {
			blocks = blocks[:len(blocks)-1]
		}
		toks := l.toks
		first := toks[0]
		if first.is("async") && len(toks) > 1 {
			first = toks[1]
		}
		if first.kind == pyName && slices.Contains(pyCompound, first.text) {
			if end := headEnd(toks); end > 0 {
				c.statements = append(c.statements, pyStatement{l.line, owner(), true, toks[:end]})
				if at := slices.IndexFunc(toks[:end], func(t pyTok) bool { return t.is("def") || t.is("class") }); at >= 0 && at+1 < end {
					name := toks[at+1].text
					c.defined[name] = true
					blocks = append(blocks, block{l.indent, name, toks[at].is("def")})
				}
				toks = toks[end+1:]
			}
		}
		for len(toks) > 0 {
			end, depth := len(toks), 0
			for i, t := range toks {
				switch {
				case t.is("(") || t.is("[") || t.is("{"):
					depth++
				case t.is(")") || t.is("]") || t.is("}"):
					depth--
				case t.is(";") && depth == 0:
					end = i
				}
				if end == i {
					break
				}
			}
			if end > 0 {
				c.statements = append(c.statements, pyStatement{l.line, owner(), false, toks[:end]})
			}
			toks = toks[min(len(toks), end+1):]
		}
	}
}

var pyCompound = strings.Fields("class def elif else except finally for if try while with")

// origins returns what a name can stand for, as the module it is imported
// from and the names behind that; nothing for a name of the file itself.
func (c *setupCode) origins(name []string) []string {
	var out []string
	for _, from := range slices.Concat(c.imported[name[0]], c.assigned[name[0]]) {
		out = append(out, strings.Join(append([]string{from}, name[1:]...), "."))
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), nameOrigins)]
}

func inModule(origin string, modules []string) bool {
	return slices.ContainsFunc(modules, func(m string) bool { return origin == m || strings.HasPrefix(origin, m+".") })
}

func isSetup(origin string) bool {
	return strings.HasSuffix(origin, ".setup") && inModule(origin, setupProviders)
}

// names calls f for every name in toks that is not a member of something
// else, until f returns true.
func names(toks []pyTok, f func(name []string, called bool) bool) bool {
	for i, t := range toks {
		if t.kind != pyName || i > 0 && toks[i-1].is(".") {
			continue
		}
		name := dottedName(toks[i:])
		end := i + 2*len(name) - 1
		if f(name, end < len(toks) && toks[end].is("(")) {
			return true
		}
	}
	return false
}

// callsSetup reports whether the code has a call of setup whose options can
// be read, also where it is not run.
func (c *setupCode) callsSetup() bool {
	fromElsewhere := slices.ContainsFunc(c.star, func(m string) bool { return !inModule(m, setupProviders) })
	return slices.ContainsFunc(c.statements, func(s pyStatement) bool {
		if s.toks[0].is("def") || s.toks[0].is("class") {
			return false
		}
		return names(s.toks, func(name []string, called bool) bool {
			if !called {
				return false
			}
			if len(name) == 1 && name[0] == "setup" && len(c.imported["setup"])+len(c.assigned["setup"]) == 0 {
				return !c.defined["setup"] && !fromElsewhere
			}
			return slices.ContainsFunc(c.imported[name[0]], func(from string) bool {
				return isSetup(strings.Join(append([]string{from}, name[1:]...), "."))
			})
		})
	})
}

// running returns the statements that run on import, or in a function or
// class that these mention. Those that only do something, and are not there
// for a result, are in the functions and classes in acting: the ones that are
// mentioned in a statement of the same kind.
func (c *setupCode) running() (running []pyStatement, acting map[string]bool) {
	owned := map[string][]pyStatement{}
	for _, s := range c.statements {
		if !s.toks[0].is("import") && !s.toks[0].is("from") {
			owned[s.owner] = append(owned[s.owner], s)
		}
	}
	reach := func(follow func(pyStatement) bool) map[string]bool {
		out := map[string]bool{"": true}
		for queue := []string{""}; len(queue) > 0; queue = queue[1:] {
			for _, s := range owned[queue[0]] {
				if !follow(s) {
					continue
				}
				for i, t := range s.toks {
					if t.kind != pyName || i > 0 && (s.toks[i-1].is("def") || s.toks[i-1].is("class")) {
						continue
					}
					for _, name := range append([]string{t.text}, c.objects[t.text]...) {
						if c.defined[name] && !out[name] {
							out[name] = true
							queue = append(queue, name)
						}
					}
				}
			}
		}
		return out
	}
	runs := reach(func(pyStatement) bool { return true })
	acting = reach(func(s pyStatement) bool {
		first := s.toks[0]
		if s.head {
			return first.is("if") || first.is("elif") || first.is("while")
		}
		return !first.is("@") && (len(s.toks) < 2 || !s.toks[1].is("=") && !s.toks[1].is(":"))
	})
	return slices.DeleteFunc(slices.Clone(c.statements), func(s pyStatement) bool { return !runs[s.owner] }), acting
}

// leads returns what in a statement may lead to a call of setup in other
// code, or "". See [setupCode.running] for acting.
func (c *setupCode) leads(s pyStatement, acting bool, h *helpers, dir string) string {
	first := s.toks[0]
	if first.is("import") || first.is("from") {
		return ""
	}
	if acting && first.is("exec") && len(s.toks) > 1 && !s.toks[1].is("=") && !s.toks[1].is(".") {
		return "exec"
	}
	what := ""
	names(s.toks, func(name []string, called bool) bool {
		origins := c.origins(name)
		runs := func(o string) bool { return slices.Contains(codeRunners, o) }
		builtin := len(name) == 1 && len(origins) == 0 && !c.defined[name[0]] && runs(name[0])
		if slices.ContainsFunc(origins, isSetup) || acting && called && (builtin || slices.ContainsFunc(origins, runs)) {
			what = strings.Join(name, ".")
			return true
		}
		return false
	})
	if what != "" || s.head || first.is("@") {
		return what
	}

	toks, only := s.toks, acting
	switch {
	case first.is("raise"):
		if len(toks) < 2 || !toks[1].is("SystemExit") {
			return "" // an error
		}
		toks = toks[1:]
	case first.is("return") || first.is("await"):
		toks = toks[1:]
	case len(toks) > 2 && toks[1].is("="):
		toks, only = toks[2:], false
	}
	for {
		name := dottedName(toks)
		end := 2*len(name) - 1
		if len(name) == 0 || end >= len(toks) || !toks[end].is("(") {
			return ""
		}
		text := strings.Join(name, ".")
		if slices.Contains([]string{"exit", "quit", "sys.exit", "SystemExit"}, text) {
			toks = toks[end+1:]
			continue
		}
		if loader := slices.Contains(codeLoaders, text) || slices.ContainsFunc(c.origins(name), func(o string) bool { return slices.Contains(codeLoaders, o) }); loader {
			if arg := toks[min(end+1, len(toks)-1)]; arg.kind == pyString && loadedNameRe.MatchString(arg.text) {
				only = only && h.leads(dir, arg.text[1:len(arg.text)-1], true)
			}
			if only {
				return text + "()"
			}
			return ""
		}
		if c.callLeads(name, only, h, dir) {
			return text + "()"
		}
		return ""
	}
}

// callLeads reports whether a call of name may lead to a call of setup. only
// is set when the call is the whole statement.
func (c *setupCode) callLeads(name []string, only bool, h *helpers, dir string) bool {
	origins := c.origins(name)
	if len(origins) == 0 && !c.defined[name[0]] {
		// The method of a result, or a name that "import *" may bring.
		for _, o := range c.results[name[0]] {
			if h.leads(dir, o, false) {
				return true
			}
		}
		if len(c.results[name[0]]) == 0 && !slices.Contains(pyBuiltins, name[0]) {
			return slices.ContainsFunc(c.star, func(m string) bool { return h.leads(dir, m, only) })
		}
		return false
	}
	return slices.ContainsFunc(origins, func(o string) bool { return h.leads(dir, o, only) })
}

var pyBuiltins = strings.Fields("abs all any bytes chr dict dir eval filter float getattr globals hasattr help input int isinstance iter len list locals map max min next open print range raw_input reload repr set setattr sorted str sum super tuple type vars zip")

// helpers looks at the modules that a setup.py uses.
type helpers struct {
	fsys  fs.FS
	seen  map[string]bool // files
	known map[string][]string
}

// leads reports whether a function of a module may call setup. For a module
// that is not in the scan the answer is unknown, unless its name says that it
// is for something else.
func (h *helpers) leads(dir, origin string, unknown bool) bool {
	if inModule(origin, setupProviders) || !strings.HasPrefix(origin, ".") && slices.Contains(otherLibraries, top(origin)) {
		return false
	}
	files, found := h.find(dir, origin)
	if !found {
		return unknown && !strings.HasPrefix(origin, ".")
	}
	return h.read(files, 1)
}

func top(origin string) string {
	name, _, _ := strings.Cut(origin, ".")
	return name
}

// find returns the files of a module and of the packages it is in. They are
// searched like Python does for a script in dir, and then in the directories
// above it, as for a module of a package.
// Nothing is searched beyond the limit of names, as if nothing was there.
func (h *helpers) find(dir, origin string) (files []string, found bool) {
	key := dir + "\x00" + origin
	if files, ok := h.known[key]; ok || len(h.known) >= helperNames {
		return files, len(files) > 0
	}
	defer func() { h.known[key] = files }()
	name := strings.TrimLeft(origin, ".")
	parts := strings.Split(name, ".")
	at := func(base string) bool {
		for i := range parts {
			stem := path.Join(base, path.Join(parts[:i+1]...))
			for _, f := range []string{stem + ".py", stem + "/__init__.py"} {
				if _, err := fs.Stat(h.fsys, f); !errors.Is(err, fs.ErrNotExist) {
					files = append(files, f)
				}
			}
		}
		return len(files) > 0
	}
	if dots := len(origin) - len(name); dots > 0 {
		for range dots - 1 {
			dir = path.Dir(dir)
		}
		return files, at(dir)
	}
	for {
		if at(dir) || at(path.Join(dir, "src")) {
			return files, true
		}
		if dir == "." || dir == "/" {
			return nil, false
		}
		dir = path.Dir(dir)
	}
}

// read reports whether one of the files, or a file they import, has the
// function setup. A file that cannot be read may have it.
func (h *helpers) read(files []string, depth int) bool {
	var next []string
	for _, f := range files {
		if h.seen[f] || len(h.seen) >= helperFiles {
			continue
		}
		data, err := readFile(h.fsys, f)
		if err != nil {
			return true
		}
		h.seen[f] = true
		if helperRe.Match(setupCommentRe.ReplaceAll(data, nil)) {
			return true
		}
		lines, ok := pyLines(string(data))
		if !ok || depth == helperDepth {
			continue
		}
		c := newSetupCode(lines)
		origins := slices.Clone(c.star)
		for _, from := range c.imported {
			origins = append(origins, from...)
		}
		slices.Sort(origins) // the limits must not depend on the order of a map
		for _, o := range slices.Compact(origins) {
			if strings.HasPrefix(o, ".") || !slices.Contains(otherLibraries, top(o)) {
				found, _ := h.find(path.Dir(f), o)
				next = append(next, found...)
			}
		}
	}
	return len(next) > 0 && h.read(next, depth+1)
}
