// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"maps"
	"slices"
)

// ExitCode is a process exit code of antguard. The values are part of the
// public interface and never change.
//
// This file is the single source of truth for exit codes and reason codes.
// The CLI layer (internal/exitcode) only aggregates and transports them.
type ExitCode int

// Exit codes.
const (
	// ExitOK: the run completed and no policy failed.
	ExitOK ExitCode = 0
	// ExitPolicyFail: the scan completed and the policy failed.
	ExitPolicyFail ExitCode = 1
	// ExitUsage: invalid flags, arguments, command or configuration.
	ExitUsage ExitCode = 2
	// ExitIncomplete: the result cannot be trusted as complete, for example
	// because files were unsupported or failed to parse, the scan errored,
	// the database is missing, stale or unverified, the policy is invalid,
	// or the run was interrupted.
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

// MaxExitCode returns the code with the highest priority (2 > 3 > 1 > 0).
// Unknown codes rank like [ExitIncomplete], so they never yield success;
// on equal priority the first code wins. No codes means [ExitOK].
func MaxExitCode(codes ...ExitCode) ExitCode {
	out := ExitOK
	for _, c := range codes {
		if c.priority() > out.priority() {
			out = c
		}
	}
	return out
}

// ReasonCode is a stable, machine-readable reason for a non-zero exit code,
// reported in JSON output as exit.reasons[].code.
type ReasonCode string

// Reason codes. New codes may be added; existing codes never change meaning
// or exit code. Each code's exit code is listed in [ReasonCodes].
const (
	// ReasonPolicyFail (exit 1): a policy rule failed.
	ReasonPolicyFail ReasonCode = "POLICY_FAIL"
	// ReasonUsageError (exit 2): invalid flag, argument or command.
	ReasonUsageError ReasonCode = "USAGE_ERROR"
	// ReasonConfigInvalid (exit 2): the configuration file or a
	// configuration value is invalid.
	ReasonConfigInvalid ReasonCode = "CONFIG_INVALID"
	// ReasonCoverageUnsupported (exit 3): a file or ecosystem in scope is
	// not supported and was not acknowledged.
	ReasonCoverageUnsupported ReasonCode = "COVERAGE_UNSUPPORTED"
	// ReasonParseError (exit 3): a supported file failed to parse.
	ReasonParseError ReasonCode = "PARSE_ERROR"
	// ReasonScanError (exit 3): the scan failed for another reason.
	ReasonScanError ReasonCode = "SCAN_ERROR"
	// ReasonScopeEmpty (exit 3): paths were excluded from the scan and no
	// scanned file is left, so the result says nothing about the project.
	ReasonScopeEmpty ReasonCode = "SCOPE_EMPTY"
	// ReasonDBMissing (exit 3): no vulnerability database is available.
	ReasonDBMissing ReasonCode = "DB_MISSING"
	// ReasonDBStale (exit 3): the database is older than allowed.
	ReasonDBStale ReasonCode = "DB_STALE"
	// ReasonDBUnverified (exit 3): the database signature could not be
	// verified.
	ReasonDBUnverified ReasonCode = "DB_UNVERIFIED"
	// ReasonDBUpdateFailed (exit 3): the vulnerability database could not
	// be updated, for example because the source was unreachable, answered
	// with an error or served invalid data, another update of the same
	// database was in progress, a bundle was older than the database, or
	// the file was open in another process (Windows). The previous
	// database, if any, is left unchanged.
	ReasonDBUpdateFailed ReasonCode = "DB_UPDATE_FAILED"
	// ReasonMatchIncomplete (exit 3): for at least one package the scan
	// could not decide whether an advisory applies, for example because the
	// advisory only gives a range of commits.
	ReasonMatchIncomplete ReasonCode = "MATCH_INCOMPLETE"
	// ReasonLookupNotFound (exit 3): the identifier given to "antguard
	// explain" is neither in the vulnerability database nor among the
	// findings of the project, so the question could not be answered.
	ReasonLookupNotFound ReasonCode = "LOOKUP_NOT_FOUND"
	// ReasonPolicyInvalid (exit 3): the policy could not be loaded or is
	// invalid.
	ReasonPolicyInvalid ReasonCode = "POLICY_INVALID"
	// ReasonInterrupted (exit 3): the run was cancelled, for example by
	// Ctrl+C.
	ReasonInterrupted ReasonCode = "INTERRUPTED"
	// ReasonInternalError (exit 3): an unexpected internal error.
	ReasonInternalError ReasonCode = "INTERNAL_ERROR"
)

// reasonExitCodes maps every known reason code to its exit code.
var reasonExitCodes = map[ReasonCode]ExitCode{
	ReasonPolicyFail:          ExitPolicyFail,
	ReasonUsageError:          ExitUsage,
	ReasonConfigInvalid:       ExitUsage,
	ReasonCoverageUnsupported: ExitIncomplete,
	ReasonParseError:          ExitIncomplete,
	ReasonScanError:           ExitIncomplete,
	ReasonScopeEmpty:          ExitIncomplete,
	ReasonDBMissing:           ExitIncomplete,
	ReasonDBStale:             ExitIncomplete,
	ReasonDBUnverified:        ExitIncomplete,
	ReasonDBUpdateFailed:      ExitIncomplete,
	ReasonMatchIncomplete:     ExitIncomplete,
	ReasonLookupNotFound:      ExitIncomplete,
	ReasonPolicyInvalid:       ExitIncomplete,
	ReasonInterrupted:         ExitIncomplete,
	ReasonInternalError:       ExitIncomplete,
}

// ReasonCodes returns every known reason code mapped to its exit code. The
// returned map is a copy.
func ReasonCodes() map[ReasonCode]ExitCode {
	return maps.Clone(reasonExitCodes)
}

// Known reports whether r is one of the documented reason codes.
func (r ReasonCode) Known() bool {
	_, ok := reasonExitCodes[r]
	return ok
}

// ExitCode returns the exit code the reason implies. Unknown reason codes map
// to [ExitIncomplete], so that an unrecognized problem fails closed.
func (r ReasonCode) ExitCode() ExitCode {
	if c, ok := reasonExitCodes[r]; ok {
		return c
	}
	return ExitIncomplete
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
		code = MaxExitCode(code, r.Code.ExitCode())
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
