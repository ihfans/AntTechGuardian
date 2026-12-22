// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "slices"

// ExitCode is a process exit code of antguard. The values are part of the
// public interface and never change.
type ExitCode int

// Exit codes.
const (
	// ExitOK: the scan completed and the policy passed.
	ExitOK ExitCode = 0
	// ExitPolicyFail: the scan completed and the policy failed.
	ExitPolicyFail ExitCode = 1
	// ExitUsage: invalid flags or arguments.
	ExitUsage ExitCode = 2
	// ExitIncomplete: the result cannot be trusted as complete, for example
	// because files were unsupported or failed to parse, the scan errored,
	// the database is stale or unverified, or the policy is invalid.
	ExitIncomplete ExitCode = 3
)

// priority orders exit codes when several conditions apply: 2 > 3 > 1 > 0.
func (c ExitCode) priority() int {
	switch c {
	case ExitUsage:
		return 3
	case ExitIncomplete:
		return 2
	case ExitPolicyFail:
		return 1
	case ExitOK:
		return 0
	}
	// Unknown codes rank as incomplete so they can never mask a failure.
	return 2
}

// ReasonCode is a stable, machine-readable reason for a non-zero exit code,
// reported in JSON output as exit.reasons[].code.
type ReasonCode string

// Reason codes. New codes may be added; existing codes never change meaning.
const (
	ReasonPolicyFail          ReasonCode = "POLICY_FAIL"
	ReasonUsageError          ReasonCode = "USAGE_ERROR"
	ReasonCoverageUnsupported ReasonCode = "COVERAGE_UNSUPPORTED"
	ReasonParseError          ReasonCode = "PARSE_ERROR"
	ReasonScanError           ReasonCode = "SCAN_ERROR"
	ReasonDBMissing           ReasonCode = "DB_MISSING"
	ReasonDBStale             ReasonCode = "DB_STALE"
	ReasonDBUnverified        ReasonCode = "DB_UNVERIFIED"
	ReasonPolicyInvalid       ReasonCode = "POLICY_INVALID"
)

// ExitCode returns the exit code the reason implies. Unknown reason codes map
// to [ExitIncomplete], so that an unrecognized problem fails closed.
func (r ReasonCode) ExitCode() ExitCode {
	switch r {
	case ReasonPolicyFail:
		return ExitPolicyFail
	case ReasonUsageError:
		return ExitUsage
	default:
		return ExitIncomplete
	}
}

// ExitReason is one cause of a non-zero exit code.
type ExitReason struct {
	// Code is the stable reason code.
	Code ReasonCode
	// Subject optionally names what the reason is about, for example a
	// file path or a policy rule ID.
	Subject string
}

// ResolveExitCode returns the exit code for a set of reasons, applying the
// priority 2 > 3 > 1 > 0. No reasons means [ExitOK].
func ResolveExitCode(reasons []ExitReason) ExitCode {
	code := ExitOK
	for _, r := range reasons {
		if c := r.Code.ExitCode(); c.priority() > code.priority() {
			code = c
		}
	}
	return code
}

// SortExitReasons orders reasons by exit code priority (highest first), then
// by code and subject, and removes duplicates.
func SortExitReasons(reasons []ExitReason) []ExitReason {
	out := slices.Clone(reasons)
	slices.SortFunc(out, func(a, b ExitReason) int {
		if pa, pb := a.Code.ExitCode().priority(), b.Code.ExitCode().priority(); pa != pb {
			return pb - pa
		}
		if a.Code != b.Code {
			if a.Code < b.Code {
				return -1
			}
			return 1
		}
		switch {
		case a.Subject < b.Subject:
			return -1
		case a.Subject > b.Subject:
			return 1
		}
		return 0
	})
	return slices.Compact(out)
}
