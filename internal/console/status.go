// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"context"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// statusMargin is kept free behind the text: writing in the last column
	// wraps the line on some terminals, and a terminal echoes "^C" there.
	statusMargin = 5
	// minStatusWidth is the narrowest terminal that shows a status.
	minStatusWidth = 20
)

// Status shows one line of text on a terminal that is replaced in place
// while work is running. It uses no escape sequences, only carriage returns
// and spaces.
//
// Other output to the same terminal must go through Write, which removes
// the line first, or happen after Stop. The methods are safe for concurrent
// use, except that Start and Stop belong to one goroutine.
type Status struct {
	// Delay is the time before the line first appears, so that short work
	// shows nothing; without a delay Start shows it itself. Interval is the time between two updates.
	Delay, Interval time.Duration

	w     io.Writer
	width func() (cols int, ok bool)

	mu    sync.Mutex
	shown string // The text on the screen, empty for none.

	stop chan struct{} // nil when not running
	done chan struct{}
}

// NewStatus returns a status line on w. width returns the number of columns
// of the terminal, and false when w is not a terminal: then only Write
// writes anything.
func NewStatus(w io.Writer, width func() (cols int, ok bool)) *Status {
	return &Status{Delay: 500 * time.Millisecond, Interval: 100 * time.Millisecond, w: w, width: width}
}

// Start shows what text returns, until Stop is called or ctx is done. text
// is called from another goroutine.
func (s *Status) Start(ctx context.Context, text func() string) {
	if s.stop != nil {
		return
	}
	if _, ok := s.width(); !ok {
		return
	}
	if s.Delay <= 0 {
		s.draw(text())
	}
	stop, done := make(chan struct{}), make(chan struct{})
	s.stop, s.done = stop, done
	go func() {
		defer close(done)
		defer s.clear()
		next := time.NewTimer(max(s.Delay, s.Interval))
		defer next.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-next.C:
				s.draw(text())
				next.Reset(s.Interval)
			}
		}
	}()
}

// Stop removes the line. When it returns, nothing more is drawn. It may be
// called again, and without Start.
func (s *Status) Stop() {
	if s.stop == nil {
		return
	}
	close(s.stop)
	<-s.done
	s.stop = nil
}

// Write removes the line and writes p, which should end with a newline.
// The line comes back with the next update.
func (s *Status) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearLocked()
	return s.w.Write(p)
}

func (s *Status) draw(text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cols, ok := s.width()
	if !ok || cols < minStatusWidth {
		s.clearLocked()
		return
	}
	text = statusText(text, cols-statusMargin)
	if text == s.shown {
		return
	}
	_, _ = io.WriteString(s.w, blank(cols)+text)
	s.shown = text
}

func (s *Status) clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearLocked()
}

func (s *Status) clearLocked() {
	if s.shown == "" {
		return
	}
	cols, ok := s.width()
	if !ok {
		cols = utf8.RuneCountInString(s.shown) + statusMargin
	}
	_, _ = io.WriteString(s.w, blank(cols))
	s.shown = ""
}

// blank overwrites the current line and returns to its start.
func blank(cols int) string { return "\r" + strings.Repeat(" ", max(cols-1, 0)) + "\r" }

// statusText makes text safe to show on one line of limit columns: without
// characters that move the cursor, change the terminal or reorder the text.
func statusText(text string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range text {
		if !unicode.IsPrint(r) || r == utf8.RuneError {
			r = '?'
		}
		if n == limit {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
