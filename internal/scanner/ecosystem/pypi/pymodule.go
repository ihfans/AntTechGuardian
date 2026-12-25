// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// ordinaryModule reports whether a file named setup.py is certainly not a
// setuptools script but a module of a package that has this name by chance.
// The code is read, never run. A build runs the top level of setup.py, so the
// file is a module when it is part of a package and nothing at its top level
// can lead to a call of setup:
//
//   - setuptools, distutils and the name "setup" do not occur in the code;
//   - what runs on import (everything outside the bodies of functions) calls
//     only the few functions of [importCalls], and has no "import *";
//   - the names of the dependency options do not occur in what runs on
//     import, except as attributes of a class without bases.
//
// Everything else, also code that cannot be split into tokens with certainty,
// is not taken for a module.
func ordinaryModule(fsys fs.FS, p string, data []byte) bool {
	lines, ok := pyLines(string(data))
	if !ok {
		return false
	}
	for _, l := range lines {
		for _, t := range l.toks {
			if t.kind == pyName && slices.Contains([]string{"setup", "setuptools", "distutils"}, t.text) {
				return false
			}
		}
	}
	run, ok := importedCode(lines)
	if !ok {
		return false
	}
	inPackage := false
	for _, l := range run {
		// Python refuses a relative import in a script, when it gets there.
		if l.indent == 0 && len(l.toks) > 1 && l.toks[0].is("from") && l.toks[1].is(".") {
			inPackage = true
		}
	}
	if !inPackage {
		if info, err := fs.Stat(fsys, sibling(p, "__init__.py")); err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return harmlessCalls(run)
}

// importCalls are the functions that code run on import may call, by the
// module they are imported from; "" for built-in ones. None of them calls
// what it is given, or runs or loads other code.
var importCalls = map[string][]string{
	"":                  {"classmethod", "dict", "frozenset", "object", "property", "set", "staticmethod", "tuple"},
	"abc":               {"abstractmethod"},
	"collections":       {"OrderedDict", "namedtuple"},
	"dataclasses":       {"dataclass", "field"},
	"enum":              {"auto", "unique"},
	"functools":         {"cached_property", "lru_cache", "total_ordering", "wraps"},
	"logging":           {"getLogger"},
	"pathlib":           {"Path"},
	"re":                {"compile"},
	"typing":            {"NewType", "TypeVar", "final", "no_type_check", "overload", "runtime_checkable"},
	"typing_extensions": {"TypeVar", "final", "overload", "override", "runtime_checkable"},
}

type pyKind int

const (
	pyName pyKind = iota
	pyNumber
	pyString
	pyFormatted // a text with code inside: f"..." and t"..."
	pyOp
)

type pyTok struct {
	kind pyKind
	text string
}

func (t pyTok) is(s string) bool { return (t.kind == pyName || t.kind == pyOp) && t.text == s }

// pyLine is a logical line: line breaks inside brackets do not end it.
type pyLine struct {
	line   int
	indent int
	toks   []pyTok
	class  bool // directly in the body of a class without bases
}

var (
	pyCodingRe    = regexp.MustCompile(`^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)`)
	pyKeywordList = strings.Fields("False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield")
)

// pyLines splits Python code into logical lines. ok is false for code that is
// not plain enough to be sure of the result.
func pyLines(code string) (lines []pyLine, ok bool) {
	code = strings.ReplaceAll(strings.ReplaceAll(code, "\r\n", "\n"), "\r", "\n")
	if !utf8.ValidString(code) {
		return nil, false
	}
	// In some encodings a comment can hold a line break.
	for i, l := range strings.SplitN(code, "\n", 3) {
		if m := pyCodingRe.FindStringSubmatch(l); i < 2 && m != nil && !strings.EqualFold(strings.ReplaceAll(m[1], "_", "-"), "utf-8") {
			return nil, false
		}
	}
	var (
		cur            pyLine
		brackets       []byte
		start          = true // of a logical line
		line, counted  = 1, 0 // the number of the line at code[counted]
		tabs, spaces   bool
		closes         = map[byte]byte{')': '(', ']': '[', '}': '{'}
		add            = func(k pyKind, s string) { cur.toks = append(cur.toks, pyTok{k, s}) }
		isLetter       = func(c byte) bool { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' }
		isDigit        = func(c byte) bool { return c >= '0' && c <= '9' }
		stringPrefixes = []string{"b", "br", "f", "fr", "r", "rb", "rf", "rt", "t", "tr", "u"}
	)
	for i := 0; i < len(code); {
		if start {
			from := i
			for i < len(code) && (code[i] == ' ' || code[i] == '\t') {
				i++
			}
			if i == len(code) || code[i] == '\n' || code[i] == '#' {
				for i < len(code) && code[i] != '\n' {
					i++
				}
				i++
				continue
			}
			tabs = tabs || strings.Contains(code[from:i], "\t")
			spaces = spaces || strings.Contains(code[from:i], " ")
			if tabs && spaces {
				return nil, false
			}
			line, counted = line+strings.Count(code[counted:i], "\n"), i
			cur, start = pyLine{line: line, indent: i - from}, false
		}
		switch c := code[i]; {
		case c == '\n':
			i++
			if len(brackets) == 0 {
				start = true
				if len(cur.toks) > 0 {
					lines = append(lines, cur)
				}
			}
		case c == ' ' || c == '\t':
			i++
		case c == '#':
			for i < len(code) && code[i] != '\n' {
				i++
			}
		case c == '\\':
			if i+1 >= len(code) || code[i+1] != '\n' {
				return nil, false
			}
			i += 2
		case isLetter(c):
			from := i
			for i < len(code) && (isLetter(code[i]) || isDigit(code[i])) {
				i++
			}
			word := code[from:i]
			if i == len(code) || code[i] != '\'' && code[i] != '"' {
				add(pyName, word)
				continue
			}
			word = strings.ToLower(word)
			if !slices.Contains(stringPrefixes, word) {
				return nil, false
			}
			n, ok := pyStringEnd(code[i:], strings.ContainsAny(word, "ft"))
			if !ok {
				return nil, false
			}
			kind := pyString
			if strings.ContainsAny(word, "ft") {
				kind = pyFormatted
			}
			add(kind, code[i:i+n])
			i += n
		case c == '\'' || c == '"':
			n, ok := pyStringEnd(code[i:], false)
			if !ok {
				return nil, false
			}
			add(pyString, code[i:i+n])
			i += n
		case isDigit(c):
			from := i
			for i < len(code) && (isLetter(code[i]) || isDigit(code[i]) || code[i] == '.') {
				i++
			}
			add(pyNumber, code[from:i])
		case strings.IndexByte("([{", c) >= 0:
			brackets = append(brackets, c)
			add(pyOp, string(c))
			i++
		case strings.IndexByte(")]}", c) >= 0:
			if len(brackets) == 0 || brackets[len(brackets)-1] != closes[c] {
				return nil, false
			}
			brackets = brackets[:len(brackets)-1]
			add(pyOp, string(c))
			i++
		case strings.IndexByte("+-*/%@&|^~<>=!.,:;", c) >= 0:
			add(pyOp, string(c))
			i++
		default:
			return nil, false // also names with other letters, which Python normalizes
		}
	}
	if !start && len(cur.toks) > 0 {
		lines = append(lines, cur)
	}
	return lines, len(brackets) == 0
}

// pyStringEnd returns the length of the text literal at the start of s. A
// formatted one with quotes inside its braces is refused: what they mean
// depends on the version of Python.
func pyStringEnd(s string, formatted bool) (int, bool) {
	quote := s[:1]
	if strings.HasPrefix(s, strings.Repeat(quote, 3)) {
		quote = s[:3]
	}
	depth := 0
	for i := len(quote); i < len(s); i++ {
		switch {
		case strings.HasPrefix(s[i:], quote):
			return i + len(quote), depth == 0
		case s[i] == '\\':
			i++
			if i < len(s) && s[i] == '\n' {
				continue
			}
		case s[i] == '\n' && len(quote) == 1:
			return 0, false
		case formatted && depth == 0 && strings.HasPrefix(s[i:], "{{"):
			i++
		case formatted && s[i] == '{':
			depth++
		case formatted && s[i] == '}' && depth > 0:
			depth--
		}
	}
	return 0, false
}

// importedCode returns the code that runs when the module is imported: all of
// it except the bodies of functions. What the head of a function holds, such
// as default values and decorators, does run.
func importedCode(lines []pyLine) (run []pyLine, ok bool) {
	type block struct {
		indent    int
		def, bare bool
	}
	var blocks []block
	for _, l := range lines {
		for len(blocks) > 0 && blocks[len(blocks)-1].indent >= l.indent {
			blocks = blocks[:len(blocks)-1]
		}
		if len(blocks) > 0 {
			top := blocks[len(blocks)-1]
			if top.def {
				continue
			}
			l.class = top.bare
		}
		head := l.toks
		if head[0].is("async") {
			head = head[1:]
		}
		isDef := len(head) > 0 && head[0].is("def")
		if isDef {
			end := headEnd(head)
			if end < 0 {
				return nil, false
			}
			blocks = append(blocks, block{indent: l.indent, def: true})
			head = head[:end]
			l.toks = head
		} else if l.toks[0].is("class") {
			blocks = append(blocks, block{indent: l.indent, bare: len(l.toks) > 2 && l.toks[2].is(":")})
		}
		for i, t := range head {
			if i > 0 && (t.is("def") || t.is("class")) || t.is("with") || t.is("exec") || t.kind == pyFormatted {
				return nil, false
			}
		}
		run = append(run, l)
	}
	return run, true
}

// headEnd returns the index of the colon that ends the head of a function.
func headEnd(toks []pyTok) int {
	depth := 0
	for i, t := range toks {
		if t.kind != pyOp {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
		case ":":
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// harmlessCalls checks the calls, the imports and the mentions of dependency
// options in code that runs on import.
func harmlessCalls(run []pyLine) bool {
	imported := map[string][]string{} // name to "module" or "module name"
	uses := map[string]int{}          // places that can give a name another meaning
	for _, l := range run {
		if l.toks[0].is("import") || l.toks[0].is("from") {
			if slices.ContainsFunc(l.toks, func(t pyTok) bool { return t.is("*") || t.is(";") }) {
				return false
			}
			importedNames(l.toks, imported)
			continue
		}
		for i, t := range l.toks {
			if t.is("import") {
				return false // in the middle of a line
			}
			if t.kind != pyName || i > 0 && l.toks[i-1].is(".") {
				continue
			}
			called := i+1 < len(l.toks) && (l.toks[i+1].is("(") || l.toks[i+1].is(".") || l.toks[i+1].is("["))
			declared := i > 0 && (l.toks[i-1].is("def") || l.toks[i-1].is("class"))
			if decorator := i == 1 && l.toks[0].is("@"); !decorator && (!called || declared) {
				uses[t.text]++
			}
		}
	}
	allowed := func(name []string) bool {
		if len(name) == 0 || uses[name[0]] > 0 {
			return false
		}
		from := imported[name[0]]
		switch {
		case len(name) == 1 && len(from) == 0:
			return slices.Contains(importCalls[""], name[0])
		case len(from) != 1:
			return false
		}
		module, member, isMember := strings.Cut(from[0], " ")
		if isMember {
			return len(name) == 1 && slices.Contains(importCalls[module], member)
		}
		return module != "" && len(name) == 2 && slices.Contains(importCalls[module], name[1])
	}
	for _, l := range run {
		if l.toks[0].is("import") || l.toks[0].is("from") {
			if mentionsOptions(l.toks) {
				return false
			}
			continue
		}
		if !l.class && mentionsOptions(l.toks) {
			return false
		}
		for i, t := range l.toks {
			switch {
			case i == 0 && t.is("@"):
				if !allowed(dottedName(l.toks[1:])) {
					return false
				}
			case i > 0 && t.is("(") && callsBefore(l.toks[:i]) && !allowed(dottedBefore(l.toks[:i])):
				return false
			}
		}
	}
	return true
}

// mentionsOptions reports whether a line names one of the options by which
// setuptools takes dependencies, also in a text. A line that is only a text
// is documentation.
func mentionsOptions(toks []pyTok) bool {
	if !slices.ContainsFunc(toks, func(t pyTok) bool { return t.kind != pyString }) {
		return false
	}
	return slices.ContainsFunc(toks, func(t pyTok) bool { return setupDeclaresRe.MatchString(t.text) })
}

// importedNames adds the names that an import statement binds.
func importedNames(toks []pyTok, out map[string][]string) {
	module, member := "", false
	if toks[0].is("from") {
		at := slices.IndexFunc(toks, func(t pyTok) bool { return t.is("import") })
		if at < 0 {
			return
		}
		for _, t := range toks[1:at] {
			module += t.text
		}
		member, toks = true, toks[at:]
	}
	toks = slices.DeleteFunc(slices.Clone(toks[1:]), func(t pyTok) bool { return t.is("(") || t.is(")") })
	for len(toks) > 0 {
		item := toks
		if at := slices.IndexFunc(toks, func(t pyTok) bool { return t.is(",") }); at >= 0 {
			item, toks = toks[:at], toks[at+1:]
		} else {
			toks = nil
		}
		if len(item) == 0 {
			continue
		}
		name, from := dottedName(item), ""
		if len(name) == 0 {
			continue
		}
		bound := name[0]
		renamed := len(item) > 2 && item[len(item)-2].is("as")
		if renamed {
			bound = item[len(item)-1].text
		}
		switch {
		case member:
			from = module + " " + name[0]
		case len(name) == 1 || renamed:
			from = strings.Join(name, ".")
		default:
			from = name[0] // "import a.b" binds a
		}
		out[bound] = append(out[bound], from)
	}
}

// dottedName returns the parts of the name "a.b.c" that toks start with.
func dottedName(toks []pyTok) []string {
	var parts []string
	for i := 0; i < len(toks) && toks[i].kind == pyName; i += 2 {
		parts = append(parts, toks[i].text)
		if i+1 >= len(toks) || !toks[i+1].is(".") {
			break
		}
	}
	return parts
}

// dottedBefore returns the parts of the name that toks end with, or nothing
// when it is a member of something else than a name.
func dottedBefore(toks []pyTok) []string {
	var parts []string
	for i := len(toks) - 1; i >= 0 && toks[i].kind == pyName; i -= 2 {
		parts = append(parts, toks[i].text)
		if i == 0 || !toks[i-1].is(".") {
			slices.Reverse(parts)
			return parts
		}
	}
	return nil
}

// callsBefore reports whether a "(" after toks starts the arguments of a
// call, and not a group, the parameters of a function or the bases of a class.
func callsBefore(toks []pyTok) bool {
	last := toks[len(toks)-1]
	switch last.kind {
	case pyName:
		if len(toks) > 1 && (toks[len(toks)-2].is("def") || toks[len(toks)-2].is("class")) {
			return false
		}
		return !slices.Contains(pyKeywordList, last.text)
	case pyOp:
		return last.text == ")" || last.text == "]" || last.text == "}"
	}
	return true
}
