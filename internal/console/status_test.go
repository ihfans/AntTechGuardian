// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a buffer that a test can read while a status is running.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newTestStatus(cols int, terminal bool) (*Status, *syncBuffer) {
	out := &syncBuffer{}
	s := NewStatus(out, func() (int, bool) { return cols, terminal })
	s.Delay, s.Interval = 0, time.Millisecond
	return s, out
}

// screen returns what a terminal of cols columns shows after out.
func screen(t *testing.T, out string, cols int) string {
	t.Helper()
	lines, x := [][]rune{{}}, 0
	for _, r := range out {
		y := len(lines) - 1
		switch {
		case r == '\r':
			x = 0
		case r == '\n':
			lines, x = append(lines, []rune{}), 0
		case r < ' ' || r == 0x7f:
			t.Fatalf("control character %q in %q", r, out)
		case x >= cols:
			t.Fatalf("the line wraps: %q", out)
		default:
			for len(lines[y]) <= x {
				lines[y] = append(lines[y], ' ')
			}
			lines[y][x] = r
			x++
		}
	}
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(strings.TrimRight(string(l), " ") + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func TestStatusShowsAndClears(t *testing.T) {
	s, out := newTestStatus(40, true)
	var mu sync.Mutex
	text := "a long first message"
	s.Start(t.Context(), func() string { mu.Lock(); defer mu.Unlock(); return text })
	if got := screen(t, out.String(), 40); got != "a long first message" {
		t.Errorf("screen = %q", got)
	}
	if _, err := fmt.Fprintln(s, "warning: x"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	text = "short"
	mu.Unlock()
	waitFor(t, func() bool { return screen(t, out.String(), 40) == "warning: x\nshort" })
	s.Stop()
	if got := screen(t, out.String(), 40); got != "warning: x" {
		t.Errorf("screen after Stop = %q", got)
	}
	n := len(out.String())
	s.Stop()
	time.Sleep(5 * time.Millisecond)
	if len(out.String()) != n {
		t.Error("something was written after Stop")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timeout")
		}
	}
}

func TestStatusClearsWhenCancelled(t *testing.T) {
	s, out := newTestStatus(40, true)
	ctx, cancel := context.WithCancel(t.Context())
	s.Start(ctx, func() string { return "working" })
	cancel()
	// Without Stop: a second signal can end the process at any time.
	waitFor(t, func() bool { return screen(t, out.String(), 40) == "" })
	s.Stop()
}

func TestStatusShowsNothing(t *testing.T) {
	for name, tt := range map[string]struct {
		cols     int
		terminal bool
		delay    time.Duration
	}{
		"not a terminal": {80, false, 0},
		"too narrow":     {10, true, 0},
		"short work":     {80, true, time.Hour},
	} {
		s, out := newTestStatus(tt.cols, tt.terminal)
		s.Delay = tt.delay
		s.Start(t.Context(), func() string { return "working" })
		time.Sleep(5 * time.Millisecond)
		fmt.Fprintln(s, "log")
		s.Stop()
		if out.String() != "log\n" {
			t.Errorf("%s: output = %q", name, out.String())
		}
	}
}

func TestStatusConcurrentWrites(t *testing.T) {
	s, out := newTestStatus(60, true)
	var n int
	s.Start(t.Context(), func() string { n++; return fmt.Sprint("step ", n) })
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				fmt.Fprintln(s, "log line")
			}
		})
	}
	wg.Wait()
	s.Stop()
	if got, want := screen(t, out.String(), 60), strings.TrimSpace(strings.Repeat("log line\n", 400)); got != want {
		t.Errorf("screen = %q", got)
	}
}

func TestStatusText(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                 "plain",
		"é 12 日":                "é 12 日",
		"a\x1b[2Jb\nc\rd\x07":   "a?[2Jb?c?d?",
		"x\u202ey\u009bz\u200b": "x?y?z?",
		"bad \xff":              "bad ?",
		"0123456789abcdef":      "0123456789ab",
	} {
		if got := statusText(in, 12); got != want {
			t.Errorf("statusText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWidth(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if _, ok := Width(&bytes.Buffer{}); ok {
		t.Error("a buffer is a terminal")
	}
	for _, f := range []*os.File{w, null} {
		if _, ok := Width(f); ok {
			t.Errorf("%s is a terminal", f.Name())
		}
	}
}
