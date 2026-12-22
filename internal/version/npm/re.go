// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// The regular expressions below are a transcription of node-semver's
// internal/re.js (ISC license, see testdata/README.md). They are built the
// same way: every token's source is composed from earlier tokens, and the
// "safe" variant used for matching bounds the greedy \s, \d and identifier
// repetitions exactly as node-semver's makeSafeRegex does. Go's regexp
// package picks the same submatches as a backtracking engine (leftmost
// first), so the capture groups line up with the JavaScript callbacks.

const (
	maxLength          = 256
	maxSafeBuildLength = maxLength - 6
	// maxSafeInteger is JavaScript's Number.MAX_SAFE_INTEGER.
	maxSafeInteger = 1<<53 - 1

	letterDashNumber = `[a-zA-Z0-9-]`

	// jsSpace lists the characters matched by JavaScript's \s and removed
	// by String.prototype.trim, written for use inside a character class.
	jsSpace = "\\t\\n\\v\\f\\r \\x{00A0}\\x{1680}\\x{2000}-\\x{200A}\\x{2028}\\x{2029}\\x{202F}\\x{205F}\\x{3000}\\x{FEFF}"
)

func isJSSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0x00A0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}
	return r >= 0x2000 && r <= 0x200A
}

// jsTrim mirrors String.prototype.trim.
func jsTrim(s string) string { return strings.TrimFunc(s, isJSSpace) }

// jsSplitSpace mirrors s.split(/\s+/), which keeps empty leading and
// trailing fields.
func jsSplitSpace(s string) []string {
	var out []string
	start := 0
	inSpace := false
	for i, r := range s {
		sp := isJSSpace(r)
		switch {
		case sp && !inSpace:
			out = append(out, s[start:i])
			inSpace = true
		case !sp && inSpace:
			start = i
			inSpace = false
		}
	}
	if inSpace {
		return append(out, "")
	}
	return append(out, s[start:])
}

// jsCollapseSpace mirrors s.replace(/\s+/g, ' ').
func jsCollapseSpace(s string) string {
	return strings.Join(jsSplitSpace(s), " ")
}

// jsLen returns the length of s in UTF-16 code units, as JavaScript's
// String.prototype.length does.
func jsLen(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// jsIncrement returns the JavaScript string of `+s + 1`, where s is a
// decimal digit string. Values beyond 2^53 lose precision and values of
// 1e21 and above use exponent notation, exactly as in JavaScript; the
// result then fails validation where node-semver's would.
func jsIncrement(s string) string {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		// Only reachable for empty input, which the callers exclude.
		return "NaN"
	}
	f++
	if f >= 1e21 {
		return strings.Replace(strconv.FormatFloat(f, 'e', -1, 64), "e+0", "e+", 1)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func makeSafe(v string) string {
	for _, r := range []struct {
		tok string
		max int
	}{{`\s`, 1}, {`\d`, maxLength}, {letterDashNumber, maxSafeBuildLength}} {
		v = strings.ReplaceAll(v, r.tok+"*", fmt.Sprintf("%s{0,%d}", r.tok, r.max))
		v = strings.ReplaceAll(v, r.tok+"+", fmt.Sprintf("%s{1,%d}", r.tok, r.max))
	}
	return v
}

// toGo rewrites JavaScript-only escapes: \s becomes the JavaScript
// whitespace class.
func toGo(v string) string {
	v = strings.ReplaceAll(v, `[v=\s]`, "[v="+jsSpace+"]")
	return strings.ReplaceAll(v, `\s`, "["+jsSpace+"]")
}

func compileSafe(src string) *regexp.Regexp { return regexp.MustCompile(toGo(makeSafe(src))) }

type regexps struct {
	full, loose                 *regexp.Regexp
	tilde, tildeLoose           *regexp.Regexp
	caret, caretLoose           *regexp.Regexp
	xrange, xrangeLoose         *regexp.Regexp
	comparator, comparatorLoose *regexp.Regexp
	comparatorTrim              *regexp.Regexp
	tildeTrim, caretTrim        *regexp.Regexp
	hyphen, hyphenLoose         *regexp.Regexp
	star, gte0, gte0Pre         *regexp.Regexp
	build, buildStrip           *regexp.Regexp
}

var re = buildRegexps()

func buildRegexps() *regexps {
	ni := `0|[1-9]\d*`
	niLoose := `\d+`
	nonNum := `\d*[a-zA-Z-]` + letterDashNumber + `*`
	main := `(` + ni + `)\.(` + ni + `)\.(` + ni + `)`
	mainLoose := `(` + niLoose + `)\.(` + niLoose + `)\.(` + niLoose + `)`
	pi := `(?:` + nonNum + `|` + ni + `)`
	piLoose := `(?:` + nonNum + `|` + niLoose + `)`
	pre := `(?:-(` + pi + `(?:\.` + pi + `)*))`
	preLoose := `(?:-?(` + piLoose + `(?:\.` + piLoose + `)*))`
	bi := letterDashNumber + `+`
	build := `(?:\+(` + bi + `(?:\.` + bi + `)*))`
	fullPlain := `v?` + main + pre + `?` + build + `?`
	full := `^` + fullPlain + `$`
	loosePlain := `[v=\s]*` + mainLoose + preLoose + `?` + build + `?`
	loose := `^` + loosePlain + `$`
	gtlt := `((?:<|>)?=?)`
	xriLoose := niLoose + `|x|X|\*`
	xri := ni + `|x|X|\*`
	xrangePlain := `[v=\s]*(` + xri + `)(?:\.(` + xri + `)(?:\.(` + xri + `)(?:` + pre + `)?` + build + `?)?)?`
	xrangePlainLoose := `[v=\s]*(` + xriLoose + `)(?:\.(` + xriLoose + `)(?:\.(` + xriLoose + `)(?:` + preLoose + `)?` + build + `?)?)?`
	xrange := `^` + gtlt + `\s*` + xrangePlain + `$`
	xrangeLoose := `^` + gtlt + `\s*` + xrangePlainLoose + `$`
	loneTilde := `(?:~>?)`
	loneCaret := `(?:\^)`
	r := &regexps{}
	r.full = compileSafe(full)
	r.loose = compileSafe(loose)
	r.tilde = compileSafe(`^` + loneTilde + xrangePlain + `$`)
	r.tildeLoose = compileSafe(`^` + loneTilde + xrangePlainLoose + `$`)
	r.caret = compileSafe(`^` + loneCaret + xrangePlain + `$`)
	r.caretLoose = compileSafe(`^` + loneCaret + xrangePlainLoose + `$`)
	r.xrange = compileSafe(xrange)
	r.xrangeLoose = compileSafe(xrangeLoose)
	r.comparator = compileSafe(`^` + gtlt + `\s*(` + fullPlain + `)$|^$`)
	r.comparatorLoose = compileSafe(`^` + gtlt + `\s*(` + loosePlain + `)$|^$`)
	r.comparatorTrim = compileSafe(`(\s*)` + gtlt + `\s*(` + loosePlain + `|` + xrangePlain + `)`)
	r.tildeTrim = compileSafe(`(\s*)` + loneTilde + `\s+`)
	r.caretTrim = compileSafe(`(\s*)` + loneCaret + `\s+`)
	r.hyphen = compileSafe(`^\s*(` + xrangePlain + `)\s+-\s+(` + xrangePlain + `)\s*$`)
	r.hyphenLoose = compileSafe(`^\s*(` + xrangePlainLoose + `)\s+-\s+(` + xrangePlainLoose + `)\s*$`)
	r.star = compileSafe(`(<|>)?=?\s*\*`)
	r.gte0 = compileSafe(`^\s*>=\s*0\.0\.0\s*$`)
	r.gte0Pre = compileSafe(`^\s*>=\s*0\.0\.0-0\s*$`)
	r.build = compileSafe(build)
	// Range.parseRange strips build metadata with the unbounded source
	// expression, not the safe one.
	r.buildStrip = regexp.MustCompile(toGo(build))
	return r
}

// groups holds the submatches of one match; a group that did not
// participate is "" (JavaScript passes undefined, which every callback
// treats like the empty string).
type groups []string

func submatches(r *regexp.Regexp, s string) (groups, bool) {
	m := r.FindStringSubmatch(s)
	if m == nil {
		return nil, false
	}
	return m, true
}

// replaceFirst mirrors s.replace(r, fn) for a non-global regular
// expression: only the first match is replaced.
func replaceFirst(r *regexp.Regexp, s string, fn func(g groups) string) string {
	loc := r.FindStringSubmatchIndex(s)
	if loc == nil {
		return s
	}
	g := make(groups, len(loc)/2)
	for i := range g {
		if loc[2*i] >= 0 {
			g[i] = s[loc[2*i]:loc[2*i+1]]
		}
	}
	return s[:loc[0]] + fn(g) + s[loc[1]:]
}
