// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"errors"
	"fmt"
	"strings"
)

// unknownMark stands for a part of an expanded value that cannot be
// determined from the file (a build argument without a default, an
// environment variable). Input containing the byte is rejected before
// expansion, so it never comes from the file itself.
const unknownMark = UnknownPart

const (
	// maxExpansion bounds the length of an expanded value.
	maxExpansion = 64 << 10
	// maxNesting bounds nested substitutions such as ${A:-${B:-x}}.
	maxNesting = 16
)

// varState is what the scanned files say about a variable.
type varState int

const (
	// varUnset: the files give the variable no value. With no build
	// arguments or environment, it is unset; a plain reference to it
	// cannot be resolved, but a default given at the reference applies.
	varUnset varState = iota
	// varSet: the variable has the value of a default declared in the
	// file.
	varSet
	// varUnknown: the variable has a value the files do not determine,
	// for example a platform argument BuildKit sets automatically.
	varUnknown
)

// variable is the value of a variable during expansion. A set value may
// itself contain unknownMark.
type variable struct {
	state varState
	value string
}

// lookupFunc returns the value of a variable.
type lookupFunc func(name string) variable

// expander expands variable references. dockerfile selects the rules of
// the Dockerfile frontend (quotes and the escape character are processed);
// otherwise the rules of Compose interpolation apply ("$$" is a literal
// dollar sign and quotes are ordinary characters).
type expander struct {
	lookup     lookupFunc
	dockerfile bool
	escape     byte
}

// expand returns s with every variable reference replaced. Parts that
// cannot be determined are replaced by unknownMark.
func (e *expander) expand(s string) (string, error) {
	var b strings.Builder
	if err := e.word(&b, s, 0, false); err != nil {
		return "", err
	}
	return b.String(), nil
}

func (e *expander) word(b *strings.Builder, s string, depth int, inDefault bool) error {
	if depth > maxNesting {
		return fmt.Errorf("variable substitutions are nested deeper than %d levels", maxNesting)
	}
	for i := 0; i < len(s); {
		if b.Len() > maxExpansion {
			return fmt.Errorf("expanded value is longer than %d bytes", maxExpansion)
		}
		c := s[i]
		switch {
		case e.dockerfile && c == e.escape:
			if i+1 < len(s) {
				b.WriteByte(s[i+1])
				i += 2
			} else {
				b.WriteByte(c)
				i++
			}
		case e.dockerfile && c == '\'' && !inDefault:
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return errors.New("unexpected end of statement while looking for matching single-quote")
			}
			b.WriteString(s[i+1 : i+1+j])
			i += j + 2
		case e.dockerfile && c == '"' && !inDefault:
			n, err := e.doubleQuoted(b, s[i+1:], depth)
			if err != nil {
				return err
			}
			i += n + 1
		case c == '$':
			n, err := e.dollar(b, s[i+1:], depth)
			if err != nil {
				return err
			}
			i += n + 1
		default:
			b.WriteByte(c)
			i++
		}
	}
	return nil
}

// doubleQuoted expands the inside of a double-quoted string and returns
// the number of bytes consumed, including the closing quote.
func (e *expander) doubleQuoted(b *strings.Builder, s string, depth int) (int, error) {
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"':
			return i + 1, nil
		case c == e.escape && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '$' || s[i+1] == e.escape):
			b.WriteByte(s[i+1])
			i += 2
		case c == '$':
			n, err := e.dollar(b, s[i+1:], depth)
			if err != nil {
				return 0, err
			}
			i += n + 1
		default:
			b.WriteByte(c)
			i++
		}
	}
	return 0, errors.New("unexpected end of statement while looking for matching double-quote")
}

func isNameStart(c byte) bool {
	return c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func isNameChar(c byte) bool { return isNameStart(c) || ('0' <= c && c <= '9') }

// dollar expands the reference that follows a "$" and returns the number
// of bytes consumed after the "$".
func (e *expander) dollar(b *strings.Builder, s string, depth int) (int, error) {
	if s == "" {
		if e.dockerfile {
			b.WriteByte('$')
			return 0, nil
		}
		return 0, errors.New("invalid interpolation: \"$\" at the end of a value (write \"$$\" for a literal dollar sign)")
	}
	if !e.dockerfile && s[0] == '$' {
		b.WriteByte('$')
		return 1, nil
	}
	if s[0] != '{' {
		n := 0
		if e.dockerfile {
			for n < len(s) && isNameChar(s[n]) {
				n++
			}
		} else if isNameStart(s[0]) {
			for n < len(s) && isNameChar(s[n]) {
				n++
			}
		}
		if n == 0 {
			if e.dockerfile {
				b.WriteByte('$')
				return 0, nil
			}
			return 0, fmt.Errorf("invalid interpolation at %q", "$"+s[:1])
		}
		e.plain(b, s[:n])
		return n, nil
	}
	end, err := matchingBrace(s)
	if err != nil {
		return 0, err
	}
	body := s[1:end]
	n := 0
	for n < len(body) && isNameChar(body[n]) {
		n++
	}
	name := body[:n]
	if name == "" || (!e.dockerfile && !isNameStart(name[0])) {
		return 0, fmt.Errorf("bad substitution: ${%s}", body)
	}
	rest := body[n:]
	if rest == "" {
		e.plain(b, name)
		return end + 1, nil
	}
	op, word := rest[:1], rest[1:]
	if rest[0] == ':' && len(rest) > 1 {
		op, word = rest[:2], rest[2:]
	}
	v := e.lookup(name)
	// A set value made only of unknown parts may or may not be empty.
	maybeEmpty := v.state == varSet && v.value != "" && strings.Trim(v.value, unknownMark) == ""
	empty := v.state == varSet && v.value == ""
	switch op {
	case ":-", "-":
		switch {
		case v.state == varUnknown || (op == ":-" && maybeEmpty):
			b.WriteString(unknownMark)
		case v.state == varUnset || (op == ":-" && empty):
			if err := e.word(b, word, depth+1, true); err != nil {
				return 0, err
			}
		default:
			b.WriteString(v.value)
		}
	case ":+", "+":
		switch {
		case v.state == varUnknown || (op == ":+" && maybeEmpty):
			b.WriteString(unknownMark)
		case v.state == varSet && (op == "+" || !empty):
			if err := e.word(b, word, depth+1, true); err != nil {
				return 0, err
			}
		}
	case ":?", "?":
		if v.state == varSet && (op == "?" || (!empty && !maybeEmpty)) {
			b.WriteString(v.value)
		} else {
			// Unset (or empty) is an error at build time unless a
			// value comes from a build argument or the environment.
			b.WriteString(unknownMark)
		}
	default:
		if !e.dockerfile {
			return 0, fmt.Errorf("bad substitution: ${%s}", body)
		}
		// Pattern operations (${VAR#pattern}, ${VAR%pattern},
		// ${VAR/pattern/replacement}) are not evaluated.
		b.WriteString(unknownMark)
	}
	return end + 1, nil
}

// plain writes the value of a plain reference ($VAR or ${VAR}). A
// variable without a value in the files cannot be resolved: it is meant to
// be set from outside.
func (e *expander) plain(b *strings.Builder, name string) {
	v := e.lookup(name)
	if v.state == varSet {
		b.WriteString(v.value)
		return
	}
	b.WriteString(unknownMark)
}

// matchingBrace returns the index of the "}" closing the "{" at s[0],
// taking nested substitutions into account.
func matchingBrace(s string) (int, error) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
	}
	return 0, errors.New("missing closing brace in variable substitution")
}

// noLookup is the lookup of a scope without variables.
func noLookup(string) variable { return variable{} }
