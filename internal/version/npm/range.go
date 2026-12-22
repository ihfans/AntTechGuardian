// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"fmt"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

// Range is a parsed node-semver range: a union of comparator sets, each an
// intersection of primitive comparators.
type Range struct {
	opts Options
	set  [][]comparator
}

// comparator is one primitive comparator. any marks the empty comparator
// that matches every version.
type comparator struct {
	op    string // "", "<", "<=", ">" or ">="
	any   bool
	v     semver.Version
	value string
}

const nullSet = "<0.0.0-0"

// ParseRange parses a node-semver range.
func ParseRange(s string, opts Options) (*Range, error) {
	raw := jsCollapseSpace(jsTrim(s))
	r := &Range{opts: opts}
	for _, part := range strings.Split(raw, "||") {
		comps, err := r.parseSet(jsTrim(part))
		if err != nil {
			return nil, fmt.Errorf("%w %q: %w", ErrInvalidRange, s, err)
		}
		if len(comps) > 0 {
			r.set = append(r.set, comps)
		}
	}
	if len(r.set) == 0 {
		return nil, fmt.Errorf("%w %q", ErrInvalidRange, s)
	}
	if len(r.set) > 1 {
		first := r.set[0]
		kept := r.set[:0:0]
		for _, c := range r.set {
			if c[0].value != nullSet {
				kept = append(kept, c)
			}
		}
		switch {
		case len(kept) == 0:
			r.set = [][]comparator{first}
		case len(kept) > 1:
			r.set = kept
			for _, c := range kept {
				if len(c) == 1 && c[0].any {
					r.set = [][]comparator{c}
					break
				}
			}
		default:
			r.set = kept
		}
	}
	return r, nil
}

// String returns node-semver's normalised form of the range (Range.range);
// a range matching everything is "".
func (r *Range) String() string {
	sets := make([]string, len(r.set))
	for i, comps := range r.set {
		parts := make([]string, len(comps))
		for k, c := range comps {
			parts[k] = jsTrim(c.value)
		}
		sets[i] = strings.Join(parts, " ")
	}
	return strings.Join(sets, "||")
}

// Test reports whether v satisfies r. v should come from [ParseVersion].
func (r *Range) Test(v semver.Version) bool {
	for _, comps := range r.set {
		if r.testSet(comps, v) {
			return true
		}
	}
	return false
}

// TestString parses version with the range's options and tests it, like
// node-semver's Range.test: an invalid version satisfies nothing.
func (r *Range) TestString(version string) bool {
	if version == "" {
		return false
	}
	v, err := ParseVersion(version, r.opts.Loose)
	if err != nil {
		return false
	}
	return r.Test(v)
}

// Satisfies reports whether version satisfies rng. Unlike node-semver's
// satisfies, which returns false for invalid input, an invalid version or
// range is an error, so callers can fail closed.
func Satisfies(version, rng string, opts Options) (bool, error) {
	v, err := ParseVersion(version, opts.Loose)
	if err != nil {
		return false, err
	}
	r, err := ParseRange(rng, opts)
	if err != nil {
		return false, err
	}
	return r.Test(v), nil
}

func (r *Range) testSet(comps []comparator, v semver.Version) bool {
	for _, c := range comps {
		if !c.test(v) {
			return false
		}
	}
	if len(v.Prerelease) > 0 && !r.opts.IncludePrerelease {
		for _, c := range comps {
			if c.any {
				continue
			}
			if len(c.v.Prerelease) > 0 && semver.CompareCore(c.v, v) == 0 {
				return true
			}
		}
		return false
	}
	return true
}

func (c comparator) test(v semver.Version) bool {
	if c.any {
		return true
	}
	n := v.Compare(c.v)
	switch c.op {
	case "":
		return n == 0
	case ">":
		return n > 0
	case ">=":
		return n >= 0
	case "<":
		return n < 0
	case "<=":
		return n <= 0
	}
	return false
}

func newComparator(comp string, loose bool) (comparator, error) {
	comp = strings.Join(jsSplitSpace(jsTrim(comp)), " ")
	r := re.comparator
	if loose {
		r = re.comparatorLoose
	}
	m, ok := submatches(r, comp)
	if !ok {
		return comparator{}, fmt.Errorf("invalid comparator %q", comp)
	}
	c := comparator{op: m[1]}
	if c.op == "=" {
		c.op = ""
	}
	if m[2] == "" {
		c.any = true
		return c, nil
	}
	v, err := ParseVersion(m[2], loose)
	if err != nil {
		return comparator{}, err
	}
	c.v = v
	c.value = c.op + format(v)
	return c, nil
}

// parseSet mirrors node-semver's Range.parseRange for one "||" operand.
func (r *Range) parseSet(rng string) ([]comparator, error) {
	opts := r.opts
	rng = re.buildStrip.ReplaceAllString(rng, "")
	hr := re.hyphen
	if opts.Loose {
		hr = re.hyphenLoose
	}
	rng = replaceFirst(hr, rng, func(g groups) string { return hyphenReplace(g, opts.IncludePrerelease) })
	rng = re.comparatorTrim.ReplaceAllString(rng, "${1}${2}${3}")
	rng = re.tildeTrim.ReplaceAllString(rng, "${1}~")
	rng = re.caretTrim.ReplaceAllString(rng, "${1}^")

	parts := strings.Split(rng, " ")
	for i, p := range parts {
		parts[i] = parseComparator(p, opts)
	}
	list := jsSplitSpace(strings.Join(parts, " "))
	gte0 := re.gte0
	if opts.IncludePrerelease {
		gte0 = re.gte0Pre
	}
	for i, p := range list {
		list[i] = replaceFirst(gte0, jsTrim(p), func(groups) string { return "" })
	}
	if opts.Loose {
		kept := list[:0]
		for _, p := range list {
			if re.comparatorLoose.MatchString(p) {
				kept = append(kept, p)
			}
		}
		list = kept
	}

	// Every comparator is built (and may fail) before the null-set check,
	// as node-semver does.
	comps := make([]comparator, len(list))
	for i, p := range list {
		c, err := newComparator(p, opts.Loose)
		if err != nil {
			return nil, err
		}
		comps[i] = c
	}
	var out []comparator
	index := map[string]int{}
	for _, c := range comps {
		if c.value == nullSet {
			return []comparator{c}, nil
		}
		if i, ok := index[c.value]; ok {
			out[i] = c
			continue
		}
		index[c.value] = len(out)
		out = append(out, c)
	}
	if len(out) > 1 {
		if i, ok := index[""]; ok {
			out = append(out[:i], out[i+1:]...)
		}
	}
	return out, nil
}

func isX(id string) bool { return id == "" || id == "x" || id == "X" || id == "*" }

func parseComparator(comp string, opts Options) string {
	comp = replaceFirst(re.build, comp, func(groups) string { return "" })
	comp = mapWords(jsTrim(comp), func(c string) string { return replaceCaret(c, opts) })
	comp = mapWords(jsTrim(comp), func(c string) string { return replaceTilde(c, opts) })
	comp = mapWords(comp, func(c string) string { return replaceXRange(c, opts) })
	return replaceFirst(re.star, jsTrim(comp), func(groups) string { return "" })
}

func mapWords(s string, fn func(string) string) string {
	words := jsSplitSpace(s)
	for i, w := range words {
		words[i] = fn(w)
	}
	return strings.Join(words, " ")
}

func prereleaseFloor(include bool) string {
	if include {
		return "-0"
	}
	return ""
}

func replaceTilde(comp string, opts Options) string {
	r := re.tilde
	if opts.Loose {
		r = re.tildeLoose
	}
	z := prereleaseFloor(opts.IncludePrerelease)
	return replaceFirst(r, comp, func(g groups) string {
		M, m, p, pr := g[1], g[2], g[3], g[4]
		switch {
		case isX(M):
			return ""
		case isX(m):
			return ">=" + M + ".0.0" + z + " <" + jsIncrement(M) + ".0.0-0"
		case isX(p):
			return ">=" + M + "." + m + ".0" + z + " <" + M + "." + jsIncrement(m) + ".0-0"
		case pr != "":
			return ">=" + M + "." + m + "." + p + "-" + pr + " <" + M + "." + jsIncrement(m) + ".0-0"
		default:
			return ">=" + M + "." + m + "." + p + " <" + M + "." + jsIncrement(m) + ".0-0"
		}
	})
}

func replaceCaret(comp string, opts Options) string {
	r := re.caret
	if opts.Loose {
		r = re.caretLoose
	}
	z := prereleaseFloor(opts.IncludePrerelease)
	return replaceFirst(r, comp, func(g groups) string {
		M, m, p, pr := g[1], g[2], g[3], g[4]
		switch {
		case isX(M):
			return ""
		case isX(m):
			return ">=" + M + ".0.0" + z + " <" + jsIncrement(M) + ".0.0-0"
		case isX(p):
			if M == "0" {
				return ">=" + M + "." + m + ".0" + z + " <" + M + "." + jsIncrement(m) + ".0-0"
			}
			return ">=" + M + "." + m + ".0" + z + " <" + jsIncrement(M) + ".0.0-0"
		}
		from := ">=" + M + "." + m + "." + p
		if pr != "" {
			from += "-" + pr
		}
		switch {
		case M == "0" && m == "0":
			return from + " <" + M + "." + m + "." + jsIncrement(p) + "-0"
		case M == "0":
			return from + " <" + M + "." + jsIncrement(m) + ".0-0"
		default:
			return from + " <" + jsIncrement(M) + ".0.0-0"
		}
	})
}

func replaceXRange(comp string, opts Options) string {
	comp = jsTrim(comp)
	r := re.xrange
	if opts.Loose {
		r = re.xrangeLoose
	}
	return replaceFirst(r, comp, func(g groups) string {
		ret, gtlt, M, m, p := g[0], g[1], g[2], g[3], g[4]
		if (isX(M) && !isX(m)) || (isX(m) && p != "" && !isX(p)) {
			return comp
		}
		xM := isX(M)
		xm := xM || isX(m)
		xp := xm || isX(p)
		if gtlt == "=" && xp {
			gtlt = ""
		}
		pr := prereleaseFloor(opts.IncludePrerelease)
		switch {
		case xM:
			if gtlt == ">" || gtlt == "<" {
				return nullSet
			}
			return "*"
		case gtlt != "" && xp:
			if xm {
				m = "0"
			}
			p = "0"
			switch gtlt {
			case ">":
				gtlt = ">="
				if xm {
					M = jsIncrement(M)
					m = "0"
				} else {
					m = jsIncrement(m)
				}
			case "<=":
				gtlt = "<"
				if xm {
					M = jsIncrement(M)
				} else {
					m = jsIncrement(m)
				}
			}
			if gtlt == "<" {
				pr = "-0"
			}
			return gtlt + M + "." + m + "." + p + pr
		case xm:
			return ">=" + M + ".0.0" + pr + " <" + jsIncrement(M) + ".0.0-0"
		case xp:
			return ">=" + M + "." + m + ".0" + pr + " <" + M + "." + jsIncrement(m) + ".0-0"
		}
		return ret
	})
}

// hyphenReplace mirrors node-semver's hyphenReplace callback. Groups: 1
// from, 2-4 its components, 5 its pre-release; 7 to, 8-10 its components,
// 11 its pre-release.
func hyphenReplace(g groups, incPr bool) string {
	from, fM, fm, fp, fpr := g[1], g[2], g[3], g[4], g[5]
	to, tM, tm, tp, tpr := g[7], g[8], g[9], g[10], g[11]
	z := prereleaseFloor(incPr)
	switch {
	case isX(fM):
		from = ""
	case isX(fm):
		from = ">=" + fM + ".0.0" + z
	case isX(fp):
		from = ">=" + fM + "." + fm + ".0" + z
	case fpr != "":
		from = ">=" + from
	default:
		from = ">=" + from + z
	}
	switch {
	case isX(tM):
		to = ""
	case isX(tm):
		to = "<" + jsIncrement(tM) + ".0.0-0"
	case isX(tp):
		to = "<" + tM + "." + jsIncrement(tm) + ".0-0"
	case tpr != "":
		to = "<=" + tM + "." + tm + "." + tp + "-" + tpr
	case incPr:
		to = "<" + tM + "." + tm + "." + jsIncrement(tp) + "-0"
	default:
		to = "<=" + to
	}
	return jsTrim(from + " " + to)
}
