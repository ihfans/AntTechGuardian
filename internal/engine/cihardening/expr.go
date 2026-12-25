// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import (
	"errors"
	"fmt"
	"strings"
)

// maxExprDepth bounds the nesting of an expression.
const maxExprDepth = 100

type exprKind int

const (
	exprString  exprKind = iota // a string literal
	exprLiteral                 // a number, true, false or null
	exprRef                     // a context such as github.event.issue.title
	exprCall                    // a function call
	exprNot
	exprAnd
	exprOr
	exprCompare // ==, !=, <, <=, >, >=
)

// expr is a parsed GitHub Actions expression.
type expr struct {
	kind exprKind
	// text is the value of a literal, the lower-case name of a function or
	// the operator of a comparison.
	text string
	// path holds the lower-case parts of a context. "*" stands for every
	// element, also for a numeric index, and "?" for an index that is only
	// known when the workflow runs.
	path []string
	args []*expr
}

// ref returns the context as text.
func refText(path []string) string { return strings.Join(path, ".") }

type exprParser struct {
	s     string
	i     int
	depth int
}

var errExpr = errors.New("not a valid expression")

// parseExpr parses the text between "${{" and "}}", or an "if" value.
func parseExpr(s string) (*expr, error) {
	p := &exprParser{s: s}
	e, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.space(); p.i < len(p.s) {
		return nil, fmt.Errorf("%w: unexpected text at offset %d", errExpr, p.i)
	}
	return e, nil
}

func (p *exprParser) space() {
	for p.i < len(p.s) && strings.IndexByte(" \t\r\n", p.s[p.i]) >= 0 {
		p.i++
	}
}

// accept skips spaces and consumes tok when it comes next.
func (p *exprParser) accept(tok string) bool {
	p.space()
	if strings.HasPrefix(p.s[p.i:], tok) {
		p.i += len(tok)
		return true
	}
	return false
}

func (p *exprParser) binary(kind exprKind, tok string, next func() (*expr, error)) (*expr, error) {
	first, err := next()
	if err != nil {
		return nil, err
	}
	args := []*expr{first}
	for p.accept(tok) {
		e, err := next()
		if err != nil {
			return nil, err
		}
		args = append(args, e)
	}
	if len(args) == 1 {
		return first, nil
	}
	return &expr{kind: kind, args: args}, nil
}

func (p *exprParser) or() (*expr, error) {
	if p.depth++; p.depth > maxExprDepth {
		return nil, fmt.Errorf("%w: nested too deeply", errExpr)
	}
	defer func() { p.depth-- }()
	return p.binary(exprOr, "||", p.and)
}

func (p *exprParser) and() (*expr, error) { return p.binary(exprAnd, "&&", p.compare) }

func (p *exprParser) compare() (*expr, error) {
	left, err := p.unary()
	if err != nil {
		return nil, err
	}
next:
	for {
		for _, op := range []string{"==", "!=", "<=", ">=", "<", ">"} {
			if p.accept(op) {
				right, err := p.unary()
				if err != nil {
					return nil, err
				}
				left = &expr{kind: exprCompare, text: op, args: []*expr{left, right}}
				continue next
			}
		}
		return left, nil
	}
}

func (p *exprParser) unary() (*expr, error) {
	not := 0
	for p.accept("!") {
		not++
	}
	e, err := p.primary()
	if err != nil {
		return nil, err
	}
	// "!!x" is x as a boolean, which is still not its text.
	for range min(not, 2-not%2) {
		e = &expr{kind: exprNot, args: []*expr{e}}
	}
	return e, nil
}

func identByte(c byte, first bool) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !first && (c == '-' || c >= '0' && c <= '9')
}

func (p *exprParser) ident() string {
	start := p.i
	for p.i < len(p.s) && identByte(p.s[p.i], p.i == start) {
		p.i++
	}
	return strings.ToLower(p.s[start:p.i])
}

func (p *exprParser) primary() (*expr, error) {
	p.space()
	if p.i == len(p.s) {
		return nil, fmt.Errorf("%w: it ends too early", errExpr)
	}
	switch c := p.s[p.i]; {
	case c == '(':
		p.i++
		e, err := p.or()
		if err != nil {
			return nil, err
		}
		if !p.accept(")") {
			return nil, fmt.Errorf("%w: missing )", errExpr)
		}
		return p.index(e)
	case c == '\'':
		s, err := p.str()
		return &expr{kind: exprString, text: s}, err
	case c >= '0' && c <= '9' || c == '-' || c == '+' || c == '.':
		start := p.i
		for p.i++; p.i < len(p.s) && (identByte(p.s[p.i], false) || p.s[p.i] == '.' || p.s[p.i] == '+'); p.i++ {
		}
		return &expr{kind: exprLiteral, text: p.s[start:p.i]}, nil
	case identByte(c, true):
		name := p.ident()
		if p.accept("(") {
			call := &expr{kind: exprCall, text: name}
			for !p.accept(")") {
				if len(call.args) > 0 && !p.accept(",") {
					return nil, fmt.Errorf("%w: missing )", errExpr)
				}
				a, err := p.or()
				if err != nil {
					return nil, err
				}
				call.args = append(call.args, a)
			}
			return p.index(call)
		}
		switch name {
		case "true", "false", "null", "nan", "infinity":
			return &expr{kind: exprLiteral, text: name}, nil
		}
		return p.index(&expr{kind: exprRef, path: []string{name}})
	}
	return nil, fmt.Errorf("%w: unexpected %q", errExpr, p.s[p.i])
}

// str parses a string literal, in which a doubled quote stands for one.
func (p *exprParser) str() (string, error) {
	var b strings.Builder
	for p.i++; p.i < len(p.s); p.i++ {
		if p.s[p.i] != '\'' {
			b.WriteByte(p.s[p.i])
			continue
		}
		p.i++
		if p.i == len(p.s) || p.s[p.i] != '\'' {
			return b.String(), nil
		}
		b.WriteByte('\'')
	}
	return "", fmt.Errorf("%w: a string is not closed", errExpr)
}

// index parses the ".name", ".*" and "[...]" parts after e. For anything
// but a context they select a part of a value that is not known anyway.
func (p *exprParser) index(e *expr) (*expr, error) {
	add := func(part string) {
		if e.kind == exprRef {
			e.path = append(e.path, part)
		}
	}
	for {
		switch {
		case p.accept("."):
			p.space()
			if p.accept("*") {
				add("*")
				continue
			}
			name := p.ident()
			if name == "" {
				return nil, fmt.Errorf("%w: missing name after a dot", errExpr)
			}
			add(name)
		case p.accept("["):
			if p.accept("*") {
				add("*")
			} else {
				i, err := p.or()
				if err != nil {
					return nil, err
				}
				switch i.kind {
				case exprString:
					add(strings.ToLower(i.text))
				case exprLiteral:
					add("*")
				default:
					add("?")
				}
			}
			if !p.accept("]") {
				return nil, fmt.Errorf("%w: missing ]", errExpr)
			}
		default:
			return e, nil
		}
	}
}

// walk calls f for e and everything below it.
func (e *expr) walk(f func(*expr)) {
	f(e)
	for _, a := range e.args {
		a.walk(f)
	}
}

// part is a piece of a text with expressions: a literal, an expression, or
// an expression that cannot be parsed.
type part struct {
	// offset is where the part starts in the text.
	offset int
	text   string
	expr   *expr
	bad    bool
}

// split separates the "${{ }}" expressions of a text from the rest.
func split(s string) []part {
	var out []part
	pos := 0
	for {
		i := strings.Index(s[pos:], "${{")
		if i < 0 {
			break
		}
		i += pos
		end, quoted := -1, false
		for j := i + 3; j < len(s); j++ {
			if s[j] == '\'' {
				quoted = !quoted
			} else if !quoted && strings.HasPrefix(s[j:], "}}") {
				end = j
				break
			}
		}
		if end < 0 {
			// Not closed: GitHub refuses the file.
			out = append(out, part{offset: i, text: s[i:], bad: true})
			return out
		}
		if i > pos {
			out = append(out, part{offset: pos, text: s[pos:i]})
		}
		e, err := parseExpr(s[i+3 : end])
		out = append(out, part{offset: i, text: s[i : end+2], expr: e, bad: err != nil})
		pos = end + 2
	}
	if pos < len(s) {
		out = append(out, part{offset: pos, text: s[pos:]})
	}
	return out
}
