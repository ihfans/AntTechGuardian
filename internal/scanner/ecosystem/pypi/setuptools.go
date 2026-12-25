// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// iniValue is the value of one option: its lines with their numbers.
type iniValue struct {
	key   string
	lines []iniLine
}

type iniLine struct {
	n    int
	text string
}

// setupConfig is what a setup.cfg declares for setuptools
// (https://setuptools.pypa.io/en/latest/userguide/declarative_config.html).
type setupConfig struct {
	name, python                  string
	install, extras, setup, tests []iniValue
}

// readINI reads a file like Python's configparser does with its default
// settings, which setuptools uses. It returns the options by section.
func readINI(data []byte) (map[string][]iniValue, error) {
	text := strings.ReplaceAll(strings.ReplaceAll(string(data), "\r\n", "\n"), "\r", "\n")
	out := map[string][]iniValue{}
	section, inSection := "", false
	var cur *iniValue
	indent := 0
	for i, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || s[0] == '#' || s[0] == ';' {
			continue // allowed inside a value as well
		}
		depth := len(line) - len(strings.TrimLeft(line, " \t\f\v"))
		if cur != nil && depth > indent {
			cur.lines = append(cur.lines, iniLine{i + 1, s})
			continue
		}
		indent = depth
		if end := strings.LastIndexByte(s, ']'); s[0] == '[' && end > 1 {
			section, inSection, cur = s[1:end], true, nil
			continue
		}
		sep := strings.IndexAny(s, "=:")
		if !inSection || sep <= 0 {
			return nil, fmt.Errorf("line %d: neither a section nor an option", i+1)
		}
		out[section] = append(out[section], iniValue{key: strings.TrimSpace(s[:sep])})
		cur = &out[section][len(out[section])-1]
		cur.lines = append(cur.lines, iniLine{i + 1, strings.TrimSpace(s[sep+1:])})
	}
	return out, nil
}

func readSetupConfig(data []byte) (*setupConfig, error) {
	sections, err := readINI(data)
	if err != nil {
		return nil, err
	}
	c := &setupConfig{extras: sections["options.extras_require"]}
	for _, v := range sections["metadata"] {
		if v.key == "name" {
			c.name = v.lines[0].text
		}
	}
	// Options of [DEFAULT] apply to every section.
	for _, v := range slices.Concat(sections["DEFAULT"], sections["options"]) {
		switch strings.ReplaceAll(strings.ToLower(v.key), "-", "_") {
		case "install_requires":
			c.install = append(c.install, v)
		case "setup_requires":
			c.setup = append(c.setup, v)
		case "tests_require":
			c.tests = append(c.tests, v)
		case "extras_require":
			return nil, fmt.Errorf("line %d: extras_require must be a section", v.lines[0].n)
		case "python_requires":
			c.python = v.lines[0].text
		}
	}
	nonEmpty := func(vs []iniValue) []iniValue {
		return slices.DeleteFunc(vs, func(v iniValue) bool {
			return !slices.ContainsFunc(v.lines, func(l iniLine) bool { return l.text != "" })
		})
	}
	c.install, c.extras, c.setup, c.tests = nonEmpty(c.install), nonEmpty(c.extras), nonEmpty(c.setup), nonEmpty(c.tests)
	return c, nil
}

// setupCfg returns what the setup.cfg next to the file declares; nothing
// when there is none. The scan reports one that cannot be read on its own.
func (m *manifestParser) setupCfg() *setupConfig {
	data, err := readFile(m.fsys, sibling(m.path, setupCfg))
	if err == nil {
		if c, err := readSetupConfig(data); err == nil {
			return c
		}
	}
	return &setupConfig{}
}

// parseSetupCfg parses a setup.cfg. Its declarations are reported like those
// of a pyproject.toml. A file that only configures other tools declares
// nothing.
func parseSetupCfg(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	c, err := readSetupConfig(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	m := &manifestParser{
		reqParser: reqParser{ctx: ctx, fsys: fsys, visited: map[string]bool{}},
		path:      p, self: normalizeName(c.name), pythons: supportedPythons(c.python),
	}
	if m.lock, err = readLocks(ctx, fsys, path.Dir(p)); err != nil {
		return nil, err
	}
	if _, err := m.siblings(); err != nil {
		return nil, err
	}
	for _, part := range []struct {
		values []iniValue
		scope  domain.Scope
		add    func(*reqEntry, domain.Scope)
	}{
		{c.install, domain.ScopeProd, m.add},
		{c.extras, domain.ScopeOptional, m.add},
		{c.setup, domain.ScopeProd, m.separate},
		{c.tests, domain.ScopeDev, m.separate},
	} {
		for _, v := range part.values {
			if err := m.setupList(v, part.scope, part.add); err != nil {
				return nil, fmt.Errorf("%s: %s: %w", p, v.key, err)
			}
		}
	}
	sections, err := readINI(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	// tox reads its settings from this file only with this section.
	if core, ok := sections["tox:tox"]; ok {
		if err := m.toxINI(sections, core); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	return m.build()
}

// setupList adds the requirements of one option: one per line, or separated
// by ";" when they are all on one line, or in the files after "file:".
func (m *manifestParser) setupList(v iniValue, scope domain.Scope, add func(*reqEntry, domain.Scope)) error {
	lines := slices.DeleteFunc(slices.Clone(v.lines), func(l iniLine) bool { return l.text == "" })
	if files, ok := strings.CutPrefix(v.lines[0].text, "file:"); ok {
		for _, l := range v.lines[1:] {
			files += " " + l.text
		}
		for name := range strings.SplitSeq(files, ",") {
			if name = strings.TrimSpace(name); name == "" {
				continue
			}
			if _, err := m.requirementsFile(name, scope, false); err != nil {
				return err
			}
		}
		return nil
	}
	if len(v.lines) == 1 {
		first := v.lines[0]
		lines = nil
		for s := range strings.SplitSeq(first.text, ";") {
			lines = append(lines, iniLine{first.n, s})
		}
	}
	for _, l := range lines {
		text := strings.TrimSpace(commentRe.ReplaceAllString(l.text, ""))
		if text == "" {
			continue
		}
		r, err := parsePEP508(text)
		if err != nil {
			return fmt.Errorf("line %d: %w", l.n, err)
		}
		e := pep508Entry(r)
		e.req.Location = domain.Location{Path: m.path, Line: l.n}
		add(e, scope)
	}
	return nil
}

var (
	setupCommentRe = regexp.MustCompile(`(?m)^[ \t\f]*#.*$`)
	// setupEmptyRe matches an argument that declares nothing.
	setupEmptyRe = regexp.MustCompile(`\b(?:install_requires|setup_requires|tests_require|extras_require|dependency_links)\s*=\s*(?:\[\s*\]|\{\s*\}|None)\s*[,)]`)
	// setupDeclaresRe matches the names by which setuptools takes
	// dependencies, anywhere in the code, also as keys of a dictionary.
	setupDeclaresRe = regexp.MustCompile(`\b(?:install_requires|setup_requires|tests_require|extras_require|dependency_links|fetch_build_eggs)\b`)
	// setupUnpackRe matches "**name" as an argument, which can hold any
	// option.
	setupUnpackRe = regexp.MustCompile(`[(,]\s*\*\*`)
	setupRe       = regexp.MustCompile(`\b(?:setup|setuptools|distutils)\b`)
	setupCallRe   = regexp.MustCompile(`\bsetup\s*\(`)
)

// callEnd returns the index after the parenthesis that closes the one at
// code[open], or the length of the code when it is not closed. Texts are
// passed over.
func callEnd(code []byte, open int) int {
	depth := 0
	for i := open; i < len(code); i++ {
		switch c := code[i]; c {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1
			}
		case '#':
			for i < len(code) && code[i] != '\n' {
				i++
			}
		case '\'', '"':
			quote := string(c)
			if strings.HasPrefix(string(code[i:min(i+3, len(code))]), strings.Repeat(quote, 3)) {
				quote = strings.Repeat(quote, 3)
			}
			for i += len(quote); i < len(code) && !strings.HasPrefix(string(code[i:min(i+3, len(code))]), quote); i++ {
				if code[i] == '\\' {
					i++
				}
			}
			i += len(quote) - 1
		}
	}
	return len(code)
}

// unpacked returns the index of a "**name" argument in the calls of setup,
// or in the whole code when it calls it by another name; -1 for none.
func unpacked(code []byte) int {
	calls := setupCallRe.FindAllIndex(code, -1)
	if len(calls) == 0 && setupRe.Match(code) {
		if at := setupUnpackRe.FindIndex(code); at != nil {
			return at[1]
		}
		return -1
	}
	next := 0
	for _, c := range calls {
		if c[0] < next {
			continue // inside the previous call
		}
		next = callEnd(code, c[1]-1)
		if at := setupUnpackRe.FindIndex(code[c[1]-1 : next]); at != nil {
			return c[1] - 1 + at[1]
		}
	}
	return -1
}

// setupPyDeclares returns the first place where the code of a setup.py deals
// with dependencies: its line and what is there, or 0. The code is searched
// as text and never run.
func setupPyDeclares(data []byte) (int, string) {
	blank := func(b []byte) []byte { return []byte(strings.Repeat("\n", strings.Count(string(b), "\n"))) }
	code := setupCommentRe.ReplaceAllFunc(data, func(line []byte) []byte {
		if bytes.Contains(line, []byte("'''")) || bytes.Contains(line, []byte(`"""`)) {
			return line // can be the end of a text, with code after it
		}
		return nil
	})
	code = setupEmptyRe.ReplaceAllFunc(code, blank)
	line := func(at int) int { return 1 + strings.Count(string(code[:at]), "\n") }
	if at := setupDeclaresRe.FindIndex(code); at != nil {
		return line(at[0]), string(code[at[0]:at[1]])
	}
	if at := unpacked(code); at >= 0 {
		return line(at), "**"
	}
	return 0, ""
}

// parseSetupPy looks at a setup.py, which is code and never run. One that
// does not deal with dependencies, or is a module that only has this name (see
// [ordinaryModule]), declares nothing, unless it leaves the call of setup to
// other code (see [setupElsewhere]). For any other, what it declares is not
// known: an unresolved entry says so when another file next to it probably
// lists the dependencies, and otherwise it is an error, because the project
// would look as if it had none.
func parseSetupPy(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	b := newBuilder(ctx)
	reason := errSetupPy
	line, what := setupPyDeclares(data)
	switch {
	case line == 0:
		if line, what = setupElsewhere(fsys, p, data); line == 0 {
			return b.result()
		}
		what = "setup through " + what
		reason = fmt.Errorf("%s: %w", what, errSetupElsewhere)
	case ordinaryModule(fsys, p, data):
		return b.result()
	}
	m := &manifestParser{reqParser: reqParser{ctx: ctx, fsys: fsys}, path: p}
	elsewhere, err := m.siblings()
	if err != nil {
		return nil, err
	}
	lock, err := readLocks(ctx, fsys, path.Dir(p))
	if err != nil {
		return nil, err
	}
	if !elsewhere && !lock.found && len(m.setupCfg().install) == 0 && !m.projectDeclares() {
		return nil, fmt.Errorf("%s:%d: %w", p, line, reason)
	}
	b.requirement(domain.Requirement{
		Kind: domain.RequirementPath, Source: what + " (set by code)", Scope: domain.ScopeProd,
		Location: domain.Location{Path: p, Line: line},
	})
	return b.result()
}

var (
	errSetupPy        = errors.New("the dependencies are set by code, which is never run; add a lockfile or a requirements file next to it")
	errSetupElsewhere = errors.New("other code may set the dependencies, and code is never run; add a lockfile or a requirements file next to it")
)

// projectDeclares reports whether the pyproject.toml next to the file says
// what the project depends on, so that setuptools does not take the
// dependencies from setup.py.
func (m *manifestParser) projectDeclares() bool {
	data, err := readFile(m.fsys, sibling(m.path, pyproject))
	if err != nil {
		return false
	}
	var f struct {
		Project *struct {
			Dynamic []string `toml:"dynamic"`
		} `toml:"project"`
		Tool struct {
			Poetry map[string]any `toml:"poetry"`
		} `toml:"tool"`
	}
	if _, err := toml.Decode(string(data), &f); err != nil {
		return false
	}
	return f.Tool.Poetry != nil || f.Project != nil && !slices.Contains(f.Project.Dynamic, "dependencies")
}
