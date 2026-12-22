// SPDX-License-Identifier: AGPL-3.0-or-later

package pep440

// The scanner below accepts exactly the language of packaging's
// VERSION_PATTERN (compiled with re.VERBOSE | re.IGNORECASE), restricted to
// ASCII:
//
//	v?
//	(?:(?P<epoch>[0-9]+)!)?
//	(?P<release>[0-9]+(?:\.[0-9]+)*)
//	(?P<pre>[-_\.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_\.]?(?P<pre_n>[0-9]+)?)?
//	(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_\.]?(?P<post_l>post|rev|r)[-_\.]?(?P<post_n2>[0-9]+)?))?
//	(?P<dev>[-_\.]?(?P<dev_l>dev)[-_\.]?(?P<dev_n>[0-9]+)?)?
//	(?:\+(?P<local>[a-z0-9]+(?:[-_\.][a-z0-9]+)*))?
//
// A greedy left-to-right scan yields the same groups as the backtracking
// regular expression: digits can never start a later component, alternative
// labels that share a prefix (alpha/a, beta/b, preview/pre, rev/r) cannot be
// followed by the rest of the longer label, and a separator consumed after a
// label is only ever needed by a later component when it is followed by
// digits, which the label then takes as its number (as the regular
// expression does first).

// scanner walks a lower-cased ASCII copy of the input.
type scanner struct {
	s string
	i int
}

func (sc *scanner) peek(off int) byte {
	if sc.i+off < len(sc.s) {
		return sc.s[sc.i+off]
	}
	return 0
}

func (sc *scanner) digits() string {
	start := sc.i
	for sc.i < len(sc.s) && isDigit(sc.s[sc.i]) {
		sc.i++
	}
	return sc.s[start:sc.i]
}

func isSep(c byte) bool { return c == '-' || c == '_' || c == '.' }

func isAlnum(c byte) bool { return isDigit(c) || ('a' <= c && c <= 'z') }

// label matches an optional separator followed by the first of labels
// found at the current position. On success it consumes them and returns
// the label; otherwise it consumes nothing.
func (sc *scanner) label(labels ...string) (string, bool) {
	j := sc.i
	if j < len(sc.s) && isSep(sc.s[j]) {
		j++
	}
	for _, l := range labels {
		if len(sc.s)-j >= len(l) && sc.s[j:j+len(l)] == l {
			sc.i = j + len(l)
			return l, true
		}
	}
	return "", false
}

// labelNumber consumes an optional separator and digits after a label and
// returns the normalized number ("0" when absent).
func (sc *scanner) labelNumber() string {
	if isSep(sc.peek(0)) {
		sc.i++
	}
	if n := sc.digits(); n != "" {
		return normNum(n)
	}
	return "0"
}

// lowerASCII returns s lower-cased, or false if s contains a non-ASCII byte.
func lowerASCII(s string) (string, bool) {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 0x80:
			return "", false
		case 'A' <= c && c <= 'Z':
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b), true
}

// components records which optional parts a scanned version has; the
// specifier grammar restricts them per operator.
type components struct {
	pre, post, dev, local bool
}

// scan parses a version without surrounding whitespace.
func scan(s string) (Version, bool) {
	v, _, ok := scanParts(s, true)
	return v, ok
}

// scanParts parses s; when full is false only "v?(epoch!)?release" is
// accepted, as for the prefix of a "==X.*" specifier.
func scanParts(s string, full bool) (Version, components, bool) {
	var (
		v Version
		c components
	)
	l, ok := lowerASCII(s)
	if !ok {
		return v, c, false
	}
	sc := &scanner{s: l}
	if sc.peek(0) == 'v' {
		sc.i++
	}
	first := sc.digits()
	if first == "" {
		return v, c, false
	}
	v.epoch = "0"
	if sc.peek(0) == '!' {
		sc.i++
		v.epoch = normNum(first)
		if first = sc.digits(); first == "" {
			return v, c, false
		}
	}
	v.release = []string{normNum(first)}
	for sc.peek(0) == '.' && isDigit(sc.peek(1)) {
		sc.i++
		v.release = append(v.release, normNum(sc.digits()))
	}
	if !full {
		return v, c, sc.i == len(sc.s)
	}

	if lbl, ok := sc.label("alpha", "a", "beta", "b", "preview", "pre", "c", "rc"); ok {
		c.pre = true
		switch lbl {
		case "alpha", "a":
			v.preL = PreAlpha
		case "beta", "b":
			v.preL = PreBeta
		default:
			v.preL = PreRC
		}
		v.preN = sc.labelNumber()
	}

	if sc.peek(0) == '-' && isDigit(sc.peek(1)) {
		sc.i++
		c.post, v.hasPost, v.post = true, true, normNum(sc.digits())
	} else if _, ok := sc.label("post", "rev", "r"); ok {
		c.post, v.hasPost, v.post = true, true, sc.labelNumber()
	}

	if _, ok := sc.label("dev"); ok {
		c.dev, v.hasDev, v.dev = true, true, sc.labelNumber()
	}

	if sc.peek(0) == '+' {
		sc.i++
		local, ok := scanLocal(sc)
		if !ok {
			return v, c, false
		}
		c.local, v.local = true, local
	}
	return v, c, sc.i == len(sc.s)
}

// scanLocal parses "[a-z0-9]+(?:[-_\.][a-z0-9]+)*" and normalizes numeric
// segments.
func scanLocal(sc *scanner) ([]string, bool) {
	var segs []string
	for {
		start := sc.i
		for sc.i < len(sc.s) && isAlnum(sc.s[sc.i]) {
			sc.i++
		}
		if sc.i == start {
			return nil, false
		}
		seg := sc.s[start:sc.i]
		if isDigits(seg) {
			seg = normNum(seg)
		}
		segs = append(segs, seg)
		if !isSep(sc.peek(0)) || !isAlnum(sc.peek(1)) {
			return segs, true
		}
		sc.i++
	}
}
