// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// FileStatus is the outcome of handling one candidate file during a scan.
type FileStatus string

// File statuses.
const (
	// FileScanned: an adapter parsed the file successfully.
	FileScanned FileStatus = "scanned"
	// FileUnsupported: the file is a known manifest or lockfile type that
	// no adapter supports yet.
	FileUnsupported FileStatus = "unsupported"
	// FileParseError: an adapter supports the file but failed to parse it.
	FileParseError FileStatus = "parse_error"
)

// Acknowledgement records that a user explicitly accepted an unsupported
// file, with a reason and an expiry date.
type Acknowledgement struct {
	// Reason is why the gap is accepted.
	Reason string
	// Expires is when the acknowledgement stops applying.
	Expires time.Time
}

// FileCoverage is the coverage record of one file.
type FileCoverage struct {
	// Path is the slash-separated path relative to the scan root.
	Path string
	// Ecosystem is the ecosystem the file belongs to, if known.
	Ecosystem Ecosystem
	// Status is the outcome for the file.
	Status FileStatus
	// Detail is an optional diagnostic, for example the parse error. It
	// must not contain secrets.
	Detail string
	// Acknowledgement is set when the user accepted an unsupported file.
	// Parse errors cannot be acknowledged.
	Acknowledgement *Acknowledgement
}

// Coverage describes which files of a target were scanned and which were not.
// A scan is fail-closed: unacknowledged gaps produce [ExitIncomplete].
type Coverage struct {
	// Files lists every candidate file found.
	Files []FileCoverage
	// AllowPartial is set when the user passed the emergency flag that
	// accepts unsupported files and walk limits. It never accepts files
	// that failed to parse. Reports must show it prominently.
	AllowPartial bool
}

// Validate checks paths, statuses and acknowledgements.
func (c *Coverage) Validate() error {
	var errs []error
	for _, f := range c.Files {
		if err := (Location{Path: f.Path}).Validate(); err != nil {
			errs = append(errs, err)
		}
		switch f.Status {
		case FileScanned, FileUnsupported, FileParseError:
		default:
			errs = append(errs, fmt.Errorf("%s: unknown status %q", f.Path, f.Status))
		}
		if a := f.Acknowledgement; a != nil {
			if f.Status != FileUnsupported {
				errs = append(errs, fmt.Errorf("%s: only unsupported files can be acknowledged", f.Path))
			}
			if strings.TrimSpace(a.Reason) == "" || a.Expires.IsZero() {
				errs = append(errs, fmt.Errorf("%s: acknowledgement needs a reason and an expiry", f.Path))
			}
		}
	}
	return errors.Join(errs...)
}

// Count returns the number of files with the given status.
func (c *Coverage) Count(s FileStatus) int {
	n := 0
	for _, f := range c.Files {
		if f.Status == s {
			n++
		}
	}
	return n
}

// ExitReasons returns the coverage gaps that make the scan incomplete at
// time now: one [ReasonCoverageUnsupported] per unsupported file without a
// current acknowledgement and one [ReasonParseError] per file that failed to
// parse. An acknowledgement only applies to unsupported files and expires
// at its Expires time. AllowPartial accepts unsupported files only: a file
// that failed to parse is a broken or hostile input, not a known gap, so it
// always fails the scan.
func (c *Coverage) ExitReasons(now time.Time) []ExitReason {
	var out []ExitReason
	for _, f := range c.Files {
		switch f.Status {
		case FileUnsupported:
			if c.AllowPartial {
				continue
			}
			if a := f.Acknowledgement; a != nil && strings.TrimSpace(a.Reason) != "" && now.Before(a.Expires) {
				continue
			}
			out = append(out, ExitReason{Code: ReasonCoverageUnsupported, Subject: f.Path})
		case FileParseError:
			out = append(out, ExitReason{Code: ReasonParseError, Subject: f.Path})
		case FileScanned:
		default:
			// An unknown status cannot be trusted as covered.
			out = append(out, ExitReason{Code: ReasonScanError, Subject: f.Path})
		}
	}
	return out
}

// Complete reports whether coverage has no gaps at time now, ignoring
// AllowPartial: a partial scan is never reported as complete.
func (c *Coverage) Complete(now time.Time) bool {
	cp := *c
	cp.AllowPartial = false
	return len(cp.ExitReasons(now)) == 0
}
