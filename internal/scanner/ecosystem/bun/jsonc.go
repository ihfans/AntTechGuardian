// SPDX-License-Identifier: AGPL-3.0-or-later

package bun

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Limits of the JSON reader. Real lockfiles are a few megabytes and
// nest six levels deep.
const (
	maxLockfileSize = 32 << 20
	maxDepth        = 32
)

// kind is the type of a decoded JSON value.
type kind int

const (
	kindNull kind = iota
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

func (k kind) String() string {
	switch k {
	case kindBool:
		return "a boolean"
	case kindNumber:
		return "a number"
	case kindString:
		return "a string"
	case kindArray:
		return "an array"
	case kindObject:
		return "an object"
	}
	return "null"
}

// value is a decoded JSON value. Object members keep their order and the
// line of their key.
type value struct {
	kind   kind
	str    string // string value, or the literal of a number
	b      bool
	fields []field
	items  []*value
}

// field is one member of an object.
type field struct {
	key  string
	line int
	val  *value
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// stripJSONC turns the JSONC that Bun writes into plain JSON of the same
// length, so that offsets and lines are unchanged: a trailing comma
// before a closing bracket or brace becomes a space, as does a leading
// UTF-8 byte order mark. Comments are rejected: Bun never writes them,
// and a hand-edited lockfile is not something to guess about.
func stripJSONC(data []byte) ([]byte, error) {
	out := bytes.Clone(data)
	if bytes.HasPrefix(out, utf8BOM) {
		copy(out, "   ")
	}
	inString, escaped := false, false
	comma := -1   // offset of a comma that may be trailing
	var prev byte // last significant byte outside strings
	line := 1
	for i, c := range out {
		if c == '\n' {
			line++
		}
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '"':
			inString = true
			comma = -1
		case ',':
			// A comma right after an opening bracket or another comma
			// is left alone, so that the JSON decoder rejects it.
			comma = -1
			if prev != '[' && prev != '{' && prev != ',' {
				comma = i
			}
		case '}', ']':
			if comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
		case '/':
			return nil, fmt.Errorf("line %d: comments are not supported in bun.lock", line)
		default:
			comma = -1
		}
		prev = c
	}
	return out, nil
}

// decoder reads a JSON document into a tree of values, rejecting
// duplicate object keys and nesting deeper than maxDepth.
type decoder struct {
	dec   *json.Decoder
	lines []int // offsets of every '\n'
}

// decodeJSONC parses a bun.lock document.
func decodeJSONC(data []byte) (*value, error) {
	if len(data) > maxLockfileSize {
		return nil, fmt.Errorf("lockfile is larger than %d bytes", maxLockfileSize)
	}
	plain, err := stripJSONC(data)
	if err != nil {
		return nil, err
	}
	d := &decoder{dec: json.NewDecoder(bytes.NewReader(plain))}
	d.dec.UseNumber()
	for i, c := range plain {
		if c == '\n' {
			d.lines = append(d.lines, i)
		}
	}
	v, err := d.value(0)
	if err != nil {
		return nil, d.wrap(err)
	}
	if _, err := d.dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, d.wrap(err)
		}
		return nil, d.wrap(errors.New("unexpected data after the top-level JSON value"))
	}
	return v, nil
}

// line returns the line the decoder has reached.
func (d *decoder) line() int {
	n, _ := slices.BinarySearch(d.lines, int(d.dec.InputOffset()))
	return n + 1
}

func (d *decoder) wrap(err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("line %d: %w", d.line(), err)
}

func (d *decoder) value(depth int) (*value, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("JSON nesting deeper than %d levels", maxDepth)
	}
	tok, err := d.dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case nil:
		return &value{kind: kindNull}, nil
	case bool:
		return &value{kind: kindBool, b: t}, nil
	case json.Number:
		return &value{kind: kindNumber, str: t.String()}, nil
	case string:
		return &value{kind: kindString, str: t}, nil
	case json.Delim:
		switch t {
		case '[':
			v := &value{kind: kindArray}
			for d.dec.More() {
				item, err := d.value(depth + 1)
				if err != nil {
					return nil, err
				}
				v.items = append(v.items, item)
			}
			_, err := d.dec.Token()
			return v, err
		case '{':
			v := &value{kind: kindObject}
			seen := make(map[string]struct{})
			for d.dec.More() {
				tok, err := d.dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := tok.(string)
				if !ok {
					return nil, errors.New("want an object key")
				}
				if _, dup := seen[key]; dup {
					return nil, fmt.Errorf("duplicate key %q", key)
				}
				seen[key] = struct{}{}
				line := d.line()
				val, err := d.value(depth + 1)
				if err != nil {
					return nil, err
				}
				v.fields = append(v.fields, field{key: key, line: line, val: val})
			}
			_, err := d.dec.Token()
			return v, err
		}
	}
	return nil, fmt.Errorf("unexpected JSON token %v", tok)
}
