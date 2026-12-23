// SPDX-License-Identifier: AGPL-3.0-or-later

package releases

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
)

// Limits of a CSV file of the crates.io dump.
const (
	maxCSVColumns = 256
	// maxCSVValue bounds the values that are kept, and the column names.
	maxCSVValue = 256
	// maxCSVSkipped bounds the values that are read over, such as the
	// readme of a crate. A quote that is never closed ends here.
	maxCSVSkipped = 64 << 20
	csvBuffer     = 256 << 10
)

// dumpCSV reads the CSV that PostgreSQL writes (COPY ... CSV HEADER):
// comma separated, "\n" line ends, quotes doubled inside quoted values.
// Unlike encoding/csv it keeps only the wanted columns, so its memory use
// does not depend on the size of the others, and every value is bounded.
type dumpCSV struct {
	r     *bufio.Reader
	names []string
	// keep maps a column to its position in vals, or -1.
	keep []int
	vals [][]byte
	row  int64
}

// newDumpCSV reads the header, which must contain every wanted column
// exactly once; others are ignored, and the order is free.
func newDumpCSV(r io.Reader, want ...string) (*dumpCSV, error) {
	c := &dumpCSV{r: bufio.NewReaderSize(r, csvBuffer)}
	for last := false; !last; {
		if len(c.names) == maxCSVColumns {
			return nil, fmt.Errorf("%w: more than %d columns", ErrFeed, maxCSVColumns)
		}
		name := make([]byte, 0, 32)
		var err error
		if last, err = c.value(&name); err != nil {
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%w: no header", ErrFeed)
			}
			return nil, fmt.Errorf("header: %w", err)
		}
		c.names = append(c.names, string(name))
		c.keep = append(c.keep, slices.Index(want, string(name)))
	}
	for i, w := range want {
		n := 0
		for _, k := range c.keep {
			if k == i {
				n++
			}
		}
		if n != 1 {
			return nil, fmt.Errorf("%w: the header has %d columns named %q, want one", ErrFeed, n, w)
		}
	}
	c.vals = make([][]byte, len(want))
	return c, nil
}

// next reads one row and returns the wanted values, in the order they were
// asked for. They are valid until the following call. It returns io.EOF
// after the last row.
func (c *dumpCSV) next() ([][]byte, error) {
	if _, err := c.r.Peek(1); err != nil {
		return nil, err
	}
	c.row++
	for i, k := range c.keep {
		var dst *[]byte
		if k >= 0 {
			c.vals[k] = c.vals[k][:0]
			dst = &c.vals[k]
		}
		last, err := c.value(dst)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = fmt.Errorf("%w: the file ends inside a row", ErrFeed)
			}
			return nil, fmt.Errorf("row %d, column %q: %w", c.row, c.names[i], err)
		}
		if last != (i == len(c.keep)-1) {
			return nil, fmt.Errorf("%w: row %d does not have %d columns", ErrFeed, c.row, len(c.keep))
		}
	}
	return c.vals, nil
}

// value reads one value and the separator behind it, appending the value
// to dst unless that is nil. last is set when the value ended the row. An
// io.EOF means that the file ended before the value did.
func (c *dumpCSV) value(dst *[]byte) (last bool, err error) {
	limit, size := maxCSVSkipped, 0
	if dst != nil {
		limit = maxCSVValue
	}
	add := func(b []byte) error {
		if size += len(b); size > limit {
			return fmt.Errorf("%w: a value is longer than %d bytes", ErrFeed, limit)
		}
		if dst != nil {
			*dst = append(*dst, b...)
		}
		return nil
	}
	first, err := c.r.Peek(1)
	if err != nil {
		return false, err
	}
	if first[0] != '"' {
		for {
			if _, err := c.r.Peek(1); err != nil {
				return false, err
			}
			b, _ := c.r.Peek(c.r.Buffered())
			n := bytes.IndexAny(b, ",\n\"\r")
			if n < 0 {
				n = len(b)
			}
			if err := add(b[:n]); err != nil {
				return false, err
			}
			if n == len(b) {
				_, _ = c.r.Discard(n)
				continue
			}
			sep := b[n]
			_, _ = c.r.Discard(n + 1)
			if sep == '"' || sep == '\r' {
				return false, fmt.Errorf("%w: unexpected %q in an unquoted value", ErrFeed, sep)
			}
			return sep == '\n', nil
		}
	}
	_, _ = c.r.Discard(1)
	for {
		b, err := c.r.ReadSlice('"')
		if errors.Is(err, bufio.ErrBufferFull) {
			if err := add(b); err != nil {
				return false, err
			}
			continue
		}
		if err != nil {
			return false, err
		}
		if err := add(b[:len(b)-1]); err != nil {
			return false, err
		}
		sep, err := c.r.ReadByte()
		if err != nil {
			return false, err
		}
		switch sep {
		case '"':
			if err := add([]byte{'"'}); err != nil {
				return false, err
			}
		case ',', '\n':
			return sep == '\n', nil
		default:
			return false, fmt.Errorf("%w: unexpected %q after a quoted value", ErrFeed, sep)
		}
	}
}
