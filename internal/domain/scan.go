// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "time"

// DatabaseStatus describes the vulnerability database used by a scan.
type DatabaseStatus struct {
	// Source names the database origin, for example the signed artifact or
	// a direct OSV download.
	Source string
	// BuiltAt is when the database was built; zero if unknown.
	BuiltAt time.Time
	// Verified is true when the database integrity was verified.
	Verified bool
	// Stale is true when the database exceeds its freshness limit.
	Stale bool
}

// ScanResult is the complete outcome of a scan, the input of policy
// evaluation and reporting.
type ScanResult struct {
	// Target describes what was scanned, for example a directory path.
	Target string
	// StartedAt and FinishedAt bound the scan.
	StartedAt, FinishedAt time.Time
	// Graph is the dependency graph of the target.
	Graph *DependencyGraph
	// Findings are the scan findings.
	Findings []Finding
	// Coverage is the file coverage of the scan.
	Coverage Coverage
	// Database is the database status.
	Database DatabaseStatus
	// Policy is the policy result; nil if no policy was evaluated.
	Policy *PolicyResult
	// ExitReasons are the reasons for a non-zero exit code. A scan can
	// succeed technically while its security result is not clean; both are
	// visible here.
	ExitReasons []ExitReason
}

// ExitCode returns the exit code implied by the result's exit reasons.
func (r *ScanResult) ExitCode() ExitCode {
	return ResolveExitCode(r.ExitReasons)
}
