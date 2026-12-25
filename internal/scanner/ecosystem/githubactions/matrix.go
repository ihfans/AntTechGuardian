// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/docker"
)

const (
	// maxCombinations bounds the combinations of one matrix before "exclude"
	// removes some. GitHub runs at most 256 jobs for a matrix.
	maxCombinations = 1 << 12
	// maxMatrixWork bounds the work for all matrices of a file, in values
	// that are copied, compared or put into an image. A matrix can be shared
	// by any number of jobs through aliases.
	maxMatrixWork = 1 << 20
	// maxMatrixImages bounds the images found through matrices in a file.
	maxMatrixImages = 1 << 14
)

// matrix holds the combinations of a "strategy.matrix", like GitHub makes
// them. A nil matrix is not known at all.
type matrix struct {
	jobs []combination
	// partial is set when an expression decides about some of the
	// combinations, so that there can be others, or fewer.
	partial bool
}

// combination holds the values of one job by key in lower case. GitHub does
// not distinguish keys by case.
type combination map[string]*yaml.Node

// field is one value of an "include" or "exclude" item.
type field struct {
	name  string
	value *yaml.Node
}

// truth is the result of a comparison that an expression can leave open.
type truth int

const (
	no truth = iota
	yes
	open
)

// unknownValue stands for a value that is only known when the workflow runs.
var unknownValue = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "${{"}

// matrixExpander expands the matrices of a file within the limits.
type matrixExpander struct {
	work, images int
	done         map[*yaml.Node]*matrix
}

// spend takes n units of the work that is left, and reports whether there
// were enough.
func (x *matrixExpander) spend(n int) bool {
	if n < 0 || n > maxMatrixWork-x.work {
		x.work = maxMatrixWork
		return false
	}
	x.work += n
	return true
}

// matrixOf returns the "strategy.matrix" of a job, nil when there is none.
func matrixOf(job *yaml.Node) *yaml.Node {
	n := job
	for _, key := range []string{"strategy", "matrix"} {
		if n = child(n, key); n == nil {
			return nil
		}
	}
	return n
}

// child returns the value of a key as it is written, aliases followed.
func child(n *yaml.Node, key string) *yaml.Node {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return deref(n.Content[i+1])
		}
	}
	return nil
}

// expand returns the combinations of the matrix n. It is nil for one that is
// computed as a whole, that GitHub refuses, or that exceeds the limits.
func (x *matrixExpander) expand(n *yaml.Node) *matrix {
	if n == nil {
		return nil
	}
	if m, ok := x.done[n]; ok {
		return m
	}
	if x.done == nil {
		x.done = map[*yaml.Node]*matrix{}
	}
	m := x.combine(n)
	x.done[n] = m
	return m
}

func (x *matrixExpander) combine(n *yaml.Node) *matrix {
	if n.Kind != yaml.MappingNode || !x.spend(len(n.Content)) {
		return nil
	}
	m := &matrix{}
	var include, exclude *yaml.Node
	var names []string
	vectors := map[string][]*yaml.Node{}
	size := 1
	for i := 0; i < len(n.Content); i += 2 {
		name, v := strings.ToLower(n.Content[i].Value), deref(n.Content[i+1])
		switch {
		case strings.Contains(name, "${{"):
			m.partial = true
			continue
		case name == "include" && include == nil:
			include = v
			continue
		case name == "exclude" && exclude == nil:
			exclude = v
			continue
		case vectors[name] != nil || name == "include" || name == "exclude":
			return nil
		}
		switch {
		case v.Kind == yaml.SequenceNode && len(v.Content) > 0:
			vectors[name] = v.Content
		case dynamic(v):
			vectors[name] = []*yaml.Node{unknownValue}
		default:
			return nil
		}
		names = append(names, name)
		if size *= len(vectors[name]); size > maxCombinations {
			return nil
		}
	}
	if len(names) > 0 {
		if !x.spend(size * len(names)) {
			return nil
		}
		m.jobs = product(names, vectors, size)
	}
	if !x.exclude(m, vectors, exclude) || !x.include(m, vectors, include) {
		return nil
	}
	return m
}

func product(names []string, vectors map[string][]*yaml.Node, size int) []combination {
	out := make([]combination, size)
	for i := range out {
		c, rest := make(combination, len(names)), i
		for _, name := range names {
			v := vectors[name]
			c[name] = deref(v[rest%len(v)])
			rest /= len(v)
		}
		out[i] = c
	}
	return out
}

// items returns the mappings of an "include" or "exclude" list. Those that
// an expression makes leave the matrix partial. ok is false when GitHub
// refuses the list.
func (m *matrix) items(list *yaml.Node) (items []*yaml.Node, ok bool) {
	if list == nil {
		return nil, true
	}
	if dynamic(list) {
		m.partial = true
		return nil, true
	}
	if list.Kind != yaml.SequenceNode {
		return nil, false
	}
	for _, item := range list.Content {
		item = deref(item)
		if dynamic(item) {
			m.partial = true
			continue
		}
		if item.Kind != yaml.MappingNode || len(item.Content) == 0 {
			return nil, false
		}
		items = append(items, item)
	}
	return items, true
}

// exclude removes the combinations that have all values of an item. One that
// may have them stays.
func (x *matrixExpander) exclude(m *matrix, vectors map[string][]*yaml.Node, list *yaml.Node) bool {
	items, ok := m.items(list)
	if !ok {
		return false
	}
	for _, item := range items {
		filter, extra, ok := x.split(m, item, vectors)
		if !ok || len(extra) > 0 && !m.partial {
			return false // a key that the matrix does not have
		}
		if len(extra) > 0 {
			continue // the key may come from an expression
		}
		kept := m.jobs[:0]
		for _, c := range m.jobs {
			t, ok := x.match(filter, c)
			if !ok {
				return false
			}
			if t == open {
				m.partial = true
			}
			if t != yes {
				kept = append(kept, c)
			}
		}
		m.jobs = kept
	}
	return true
}

// include adds the other values of an item to every combination that has the
// values it shares with the matrix, or the item as a new combination when
// there is none.
func (x *matrixExpander) include(m *matrix, vectors map[string][]*yaml.Node, list *yaml.Node) bool {
	items, ok := m.items(list)
	if !ok {
		return false
	}
	original := len(m.jobs)
	for _, item := range items {
		filter, extra, ok := x.split(m, item, vectors)
		if !ok {
			return false
		}
		matched := false
		for _, c := range m.jobs[:original] {
			t, ok := x.match(filter, c)
			if !ok || !x.spend(len(extra)) {
				return false
			}
			switch t {
			case open:
				m.partial = true
			case yes:
				matched = true
				for _, f := range extra {
					c[f.name] = f.value
				}
			}
		}
		if matched {
			continue
		}
		// Also when a match is open: its values are used in either case.
		if len(m.jobs) >= 2*maxCombinations || !x.spend(len(item.Content)) {
			return false
		}
		c := combination{}
		for _, f := range slices.Concat(filter, extra) {
			c[f.name] = f.value
		}
		m.jobs = append(m.jobs, c)
	}
	return true
}

// split separates the values of an item for keys of the matrix from the
// others.
func (x *matrixExpander) split(m *matrix, item *yaml.Node, vectors map[string][]*yaml.Node) (filter, extra []field, ok bool) {
	if !x.spend(len(item.Content)) {
		return nil, nil, false
	}
	seen := map[string]bool{}
	for i := 0; i < len(item.Content); i += 2 {
		name := strings.ToLower(item.Content[i].Value)
		if strings.Contains(name, "${{") {
			m.partial = true
			continue
		}
		if seen[name] {
			return nil, nil, false
		}
		seen[name] = true
		f := field{name, deref(item.Content[i+1])}
		if vectors[name] != nil {
			filter = append(filter, f)
		} else {
			extra = append(extra, f)
		}
	}
	return filter, extra, true
}

// match compares a combination with the values of a filter. ok is false when
// the limits are reached.
func (x *matrixExpander) match(filter []field, c combination) (t truth, ok bool) {
	t = yes
	for _, f := range filter {
		one, ok := x.equal(f.value, c[f.name], 0)
		if !ok {
			return no, false
		}
		if one == no {
			return no, true
		}
		if one == open {
			t = open
		}
	}
	return t, true
}

// equal compares a value of a combination with that of a filter. Lists and
// mappings in a filter are compared value by value; got can have more.
func (x *matrixExpander) equal(want, got *yaml.Node, depth int) (t truth, ok bool) {
	cost := 1 + len(want.Value)/64
	if got != nil {
		cost += len(got.Value) / 64
	}
	if !x.spend(cost) || depth > maxDepth {
		return no, false
	}
	if got != nil && dynamic(got) {
		return open, true
	}
	if want.Kind == yaml.ScalarNode {
		return looseEqual(want, got), true
	}
	t = yes
	step := 1
	if want.Kind == yaml.MappingNode {
		step = 2
	}
	for i := 0; i < len(want.Content); i += step {
		var sub *yaml.Node
		switch {
		case got == nil || got.Kind != want.Kind:
		case step == 2:
			var known bool
			if !x.spend(len(got.Content) / 2) {
				return no, false
			}
			if sub, known = property(got, want.Content[i].Value); !known || strings.Contains(want.Content[i].Value, "${{") {
				t = open
				continue
			}
		case i < len(got.Content):
			sub = deref(got.Content[i])
		}
		one, ok := x.equal(deref(want.Content[i+step-1]), sub, depth+1)
		if !ok {
			return no, false
		}
		if one == no {
			return no, true
		}
		if one == open {
			t = open
		}
	}
	return t, true
}

// property returns the value of a key, nil when there is none. known is
// false when an expression can decide about it.
func property(n *yaml.Node, name string) (v *yaml.Node, known bool) {
	known = true
	for i := 0; i < len(n.Content); i += 2 {
		key := n.Content[i].Value
		if strings.Contains(key, "${{") {
			known = false
		}
		if strings.EqualFold(key, name) {
			if v != nil {
				return nil, false
			}
			v = deref(n.Content[i+1])
		}
	}
	return v, known
}

// dynamic reports whether n is a text with an expression.
func dynamic(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "${{")
}

type literalKind int

const (
	literalUnknown literalKind = iota
	literalNull
	literalBool
	literalNumber
	literalText
)

// literal is a plain value as GitHub reads it.
type literal struct {
	kind literalKind
	text string // as GitHub writes it into a text
	num  float64
}

var (
	// numberRe matches the numbers that are read alike everywhere.
	numberRe = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]*)?$`)
	// decimalRe matches a text that a comparison turns into a number.
	decimalRe = regexp.MustCompile(`^[-+]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?$`)
)

// readLiteral reads a value by the YAML rules of GitHub: "3.10" without
// quotes is the number 3.1. A nil value is null.
func readLiteral(n *yaml.Node) literal {
	switch {
	case n == nil:
		return literal{kind: literalNull}
	case n.Kind != yaml.ScalarNode || dynamic(n):
		return literal{}
	case n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		if n.Style&yaml.TaggedStyle != 0 && n.Tag != "!!str" {
			return literal{}
		}
		return literal{kind: literalText, text: n.Value}
	case n.Style&yaml.TaggedStyle != 0:
		if n.Tag != "!!str" {
			return literal{}
		}
		return literal{kind: literalText, text: n.Value}
	}
	switch n.Value {
	case "", "~", "null", "Null", "NULL":
		return literal{kind: literalNull}
	case "true", "True", "TRUE":
		return literal{kind: literalBool, text: "true", num: 1}
	case "false", "False", "FALSE":
		return literal{kind: literalBool, text: "false"}
	}
	if !numeric(n.Value) {
		return literal{kind: literalText, text: n.Value}
	}
	if len(n.Value) <= 15 && numberRe.MatchString(n.Value) {
		if f, err := strconv.ParseFloat(n.Value, 64); err == nil && (f == 0 && n.Value[0] != '-' || math.Abs(f) >= 1e-4) {
			return literal{kind: literalNumber, text: strconv.FormatFloat(f, 'f', -1, 64), num: f}
		}
		return literal{}
	}
	if mayBeNumber(n.Value) {
		return literal{}
	}
	return literal{kind: literalText, text: n.Value}
}

// numeric reports whether s starts like a number.
func numeric(s string) bool {
	s = strings.TrimLeft(s, "+-")
	return s != "" && (s[0] == '.' || s[0] >= '0' && s[0] <= '9')
}

// mayBeNumber reports whether a notation of numbers other than numberRe has
// the text: signs, leading zeros, exponents, other bases, many digits.
func mayBeNumber(s string) bool {
	s = strings.ReplaceAll(strings.TrimLeft(s, "+-"), "_", "")
	if _, err := strconv.ParseFloat(s, 64); err == nil || strings.HasPrefix(s, ".") {
		return true
	}
	_, err := strconv.ParseUint(s, 0, 64)
	return err == nil
}

// number converts a value for a comparison of different types. ok is false
// when the result is open.
func (l literal) number() (f float64, ok bool) {
	if l.kind != literalText {
		return l.num, true
	}
	s := strings.TrimSpace(l.text)
	if s == "" {
		return 0, true
	}
	if numeric(s) && decimalRe.MatchString(s) {
		f, err := strconv.ParseFloat(s, 64)
		return f, err == nil
	}
	return math.NaN(), !mayBeNumber(s)
}

// looseEqual is the "==" of GitHub's expressions for a plain value: texts
// are compared without regard to case, and values of different types as
// numbers.
func looseEqual(want, got *yaml.Node) truth {
	if got != nil && got.Kind != yaml.ScalarNode {
		if dynamic(want) {
			return open
		}
		return no // a list or mapping equals no plain value
	}
	a, b := readLiteral(want), readLiteral(got)
	switch {
	case a.kind == literalUnknown || b.kind == literalUnknown:
		return open
	case a.kind == literalText && b.kind == literalText:
		return truthOf(strings.EqualFold(a.text, b.text))
	}
	x, okX := a.number()
	y, okY := b.number()
	if !okX || !okY {
		return open
	}
	return truthOf(x == y)
}

func truthOf(b bool) truth {
	if b {
		return yes
	}
	return no
}

// matrixRe matches an expression that is only a value of the matrix:
// "matrix.a.b" or "matrix['a']".
var matrixRe = regexp.MustCompile(`^\s*(?i:matrix)((?:\s*\.\s*[A-Za-z_][A-Za-z0-9_-]*|\s*\[\s*'[^']*'\s*\])+)\s*$`)

// matrixKeyRe matches one key of such an expression.
var matrixKeyRe = regexp.MustCompile(`\.\s*([A-Za-z_][A-Za-z0-9_-]*)|\[\s*'([^']*)'\s*\]`)

// template is an image with values of the matrix: literal texts, with a path
// of keys after each but the last.
type template struct {
	texts []string
	paths [][]string
}

// parseTemplate returns false when an expression is anything else than a
// value of the matrix.
func parseTemplate(s string) (*template, bool) {
	t := &template{}
	for {
		before, rest, found := strings.Cut(s, "${{")
		t.texts = append(t.texts, before)
		if !found {
			return t, len(t.paths) > 0
		}
		expr, after, found := strings.Cut(rest, "}}")
		sub := matrixRe.FindStringSubmatch(expr)
		if !found || sub == nil {
			return nil, false
		}
		var keys []string
		for _, k := range matrixKeyRe.FindAllStringSubmatch(sub[1], -1) {
			keys = append(keys, k[1]+k[2])
		}
		t.paths = append(t.paths, keys)
		s = after
	}
}

// value returns the value at a path; nil when there is none.
func (x *matrixExpander) value(c combination, path []string) (v *yaml.Node, known bool) {
	v = c[strings.ToLower(path[0])]
	for _, key := range path[1:] {
		if v == nil || v.Kind == yaml.ScalarNode && !dynamic(v) {
			return nil, true
		}
		if v.Kind != yaml.MappingNode || !x.spend(len(v.Content)) {
			return nil, false
		}
		if v, known = property(v, key); !known {
			return nil, false
		}
	}
	return v, true
}

// image returns the image for one combination. mapping allows the value to
// be the whole container, with its image. known is false when the image is
// not known, or is none that GitHub could run.
func (x *matrixExpander) image(t *template, c combination, mapping bool) (ref string, known bool) {
	var b strings.Builder
	for i, text := range t.texts {
		b.WriteString(text)
		if i == len(t.paths) {
			break
		}
		v, ok := x.value(c, t.paths[i])
		if !ok {
			return "", false
		}
		if mapping && v != nil && v.Kind == yaml.MappingNode && len(t.paths) == 1 && strings.TrimSpace(t.texts[0]+t.texts[1]) == "" {
			if !x.spend(len(v.Content)) {
				return "", false
			}
			if v, ok = property(v, "image"); !ok || v == nil {
				return "", false
			}
		}
		if v != nil && len(v.Value) > maxReferenceLength {
			return "", false
		}
		l := readLiteral(v)
		if l.kind == literalUnknown || b.Len()+len(l.text) > maxReferenceLength {
			return "", false
		}
		b.WriteString(l.text)
	}
	ref = strings.TrimPrefix(b.String(), imagePrefix)
	if ref == "" {
		return "", true // no container for this combination
	}
	_, err := docker.ImagePackage(ref, domain.ScopeUnknown, domain.Location{Path: "x", Line: 1})
	return ref, err == nil
}

// imagesOf returns the images that s, a text with expressions, stands for in
// the jobs of the matrix n. complete is false when there can be others, and
// when there are none: a report without any trace of s would look as if the
// file had no image there.
func (x *matrixExpander) imagesOf(s string, n *yaml.Node, mapping bool) (refs []string, complete bool) {
	t, ok := parseTemplate(s)
	if !ok {
		return nil, false
	}
	m := x.expand(n)
	if m == nil {
		return nil, false
	}
	complete = !m.partial
	seen := map[string]bool{}
	cost := 1 + len(s)/64 + len(t.paths)
	for _, c := range m.jobs {
		if !x.spend(cost) {
			return refs, false
		}
		ref, known := x.image(t, c, mapping)
		switch {
		case !known:
			complete = false
		case ref != "" && !seen[ref]:
			if x.images++; x.images > maxMatrixImages {
				return refs, false
			}
			seen[ref] = true
			refs = append(refs, ref)
		}
	}
	return refs, complete && len(refs) > 0
}
