// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"io"
	"sync/atomic"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// Test hooks: tests pretend that a buffer is a terminal and remove the
// delay. They are never set by the binary itself.
var (
	terminalWidth = console.Width
	progressDelay = 500 * time.Millisecond
	progressEvery = 100 * time.Millisecond
)

// scanProgress is what a scan is doing, for the status line of "antguard
// scan", "explain" and "why". It holds counts only: names from the scanned
// project are untrusted and do not appear in it.
type scanProgress struct {
	files scanner.Progress
	// packages is the number of packages to compare, 0 before matching.
	packages atomic.Int64
	checking atomic.Bool
}

// newStatus returns the status line for stderr. All log messages go through
// it, so that they do not end up in the middle of the line.
func newStatus(stderr io.Writer) *console.Status {
	s := console.NewStatus(stderr, func() (int, bool) { return terminalWidth(stderr) })
	s.Delay, s.Interval = progressDelay, progressEvery
	return s
}

// startProgress shows the progress of a scan on stderr. The caller passes
// files to the scanner, defers a.status.Stop, so that the line is gone before
// an error is printed, and stops it before it writes a report, which may go
// to the same terminal.
func (a *app) startProgress(ctx context.Context) *scanProgress {
	p := new(scanProgress)
	a.showProgress(ctx, p)
	return p
}

// showProgress shows p on stderr until a.status is stopped or ctx is done.
// Nothing is shown when stderr is not a terminal, in CI, with --quiet, or
// on a terminal that says it cannot replace a line (TERM=dumb).
func (a *app) showProgress(ctx context.Context, p *scanProgress) {
	if a.cfg.CI || a.cfg.LogLevel == config.LogError || a.inv.getenv("TERM") == "dumb" {
		return
	}
	start := time.Now()
	a.status.Start(ctx, func() string {
		return a.progressText(p) + " (" + time.Since(start).Truncate(time.Second).String() + ")"
	})
}

// progressText describes the current step. A total is only named when it is
// known, and there is no estimate of the time left.
func (a *app) progressText(p *scanProgress) string {
	if p.checking.Load() {
		return a.loc.T("progress_check")
	}
	if n := p.packages.Load(); n > 0 {
		return a.loc.T("progress_match", map[string]any{"Packages": n})
	}
	if done, total, ok := p.files.Files(); ok {
		return a.loc.T("progress_read", map[string]any{"Done": done, "Total": total})
	}
	return a.loc.T("progress_walk", map[string]any{"Entries": p.files.Entries()})
}
