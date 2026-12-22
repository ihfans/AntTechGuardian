// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// maxNesting bounds the depth of nested "dependencies" objects in a
// lockfile version 1. Real trees are a few dozen levels deep at most.
const maxNesting = 512

// doc is a JSON document held in memory with an index of its line starts,
// so that object keys can be reported with their line number.
type doc struct {
	data  []byte
	lines []int // offsets of every '\n'
}

func newDoc(data []byte) *doc {
	d := &doc{data: data}
	for i, c := range data {
		if c == '\n' {
			d.lines = append(d.lines, i)
		}
	}
	return d
}

// line returns the 1-based line of the byte at off.
func (d *doc) line(off int64) int {
	n, _ := slices.BinarySearch(d.lines, int(off))
	return n + 1
}

// reader decodes a JSON value of a doc that starts at byte base.
type reader struct {
	doc  *doc
	dec  *json.Decoder
	base int64
}

func (d *doc) reader(start, end int64) *reader {
	return &reader{doc: d, dec: json.NewDecoder(bytes.NewReader(d.data[start:end])), base: start}
}

// offset returns the absolute offset the decoder has reached.
func (r *reader) offset() int64 { return r.base + r.dec.InputOffset() }

// object reads a JSON object and calls fn for every key, with the line of
// the key. fn must consume the value, with r.value or r.dec.Decode. Keys
// must be unique: a lockfile with a duplicate key is ambiguous, so it is
// rejected instead of silently keeping one of the values.
func (r *reader) object(what string, fn func(key string, line int) error) error {
	tok, err := r.dec.Token()
	if err != nil {
		return fmt.Errorf("%s: %w", what, syntaxErr(err))
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("%s: want a JSON object, got %s", what, describe(tok))
	}
	seen := make(map[string]struct{})
	for r.dec.More() {
		tok, err := r.dec.Token()
		if err != nil {
			return fmt.Errorf("%s: %w", what, syntaxErr(err))
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("%s: want an object key, got %s", what, describe(tok))
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("%s: duplicate key %q", what, key)
		}
		seen[key] = struct{}{}
		if err := fn(key, r.doc.line(r.offset())); err != nil {
			return err
		}
	}
	if _, err := r.dec.Token(); err != nil { // closing '}'
		return fmt.Errorf("%s: %w", what, syntaxErr(err))
	}
	return nil
}

// value decodes the next value into v, naming what in errors.
func (r *reader) value(what string, v any) error {
	if err := r.dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", what, syntaxErr(err))
	}
	return nil
}

// raw consumes the next value and returns a reader positioned at its
// start, so it can be decoded later with correct line numbers.
func (r *reader) raw(what string) (*reader, error) {
	var m json.RawMessage
	if err := r.value(what, &m); err != nil {
		return nil, err
	}
	end := r.offset()
	return r.doc.reader(end-int64(len(m)), end), nil
}

// end checks that nothing but white space follows the top-level value.
func (r *reader) end() error {
	if _, err := r.dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return syntaxErr(err)
		}
		return errors.New("unexpected data after the top-level JSON value")
	}
	return nil
}

func syntaxErr(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func describe(tok json.Token) string {
	switch v := tok.(type) {
	case json.Delim:
		return fmt.Sprintf("%q", string(v))
	case string:
		return "a string"
	case nil:
		return "null"
	case bool:
		return "a boolean"
	default:
		return "a number"
	}
}
