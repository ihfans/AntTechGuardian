// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import "sync/atomic"

// Progress counts what a running [Scan] has done. Its methods can be called
// while the scan runs.
type Progress struct {
	entries, done, total atomic.Int64
	walked               atomic.Bool
}

// Entries returns the number of files and directories seen so far. How many
// there are is not known before the walk ends.
func (p *Progress) Entries() int64 { return p.entries.Load() }

// Files returns how many of the manifests and lockfiles were processed. ok
// is false while they are still being looked for.
func (p *Progress) Files() (done, total int64, ok bool) {
	if !p.walked.Load() {
		return 0, 0, false
	}
	return p.done.Load(), p.total.Load(), true
}

func (p *Progress) found(files int) {
	p.total.Store(int64(files))
	p.walked.Store(true)
}
