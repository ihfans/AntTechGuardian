// SPDX-License-Identifier: AGPL-3.0-or-later

// Package exitcode defines the stable process exit codes of antguard and
// the aggregation rules used when several conditions happen in one run.
//
// The codes are part of the public CLI contract:
//
//	0  success: the run completed and no policy failed
//	1  policy failed
//	2  usage error: invalid flags, arguments or configuration
//	3  incomplete: scan error, unsupported coverage, stale or unverified
//	   database, invalid policy, or an interrupted run
//
// When several conditions apply, the reported code follows the priority
// 2 > 3 > 1 > 0. Every condition is still recorded as a [Reason] so that
// machine-readable reports can list all of them under exit.reasons[].
package exitcode

import (
	"context"
	"errors"
	"slices"
	"sync"
)

// Code is a process exit code.
type Code int

// Stable exit codes.
const (
	OK         Code = 0
	PolicyFail Code = 1
	Usage      Code = 2
	Incomplete Code = 3
)

// rank orders codes by priority. Unknown codes rank like Incomplete so a
// stray value can never be mistaken for success.
func (c Code) rank() int {
	switch c {
	case Usage:
		return 3
	case Incomplete:
		return 2
	case PolicyFail:
		return 1
	case OK:
		return 0
	default:
		return 2
	}
}

// Max returns the code with the highest priority (2 > 3 > 1 > 0).
// It returns OK when no code is given.
func Max(codes ...Code) Code {
	out := OK
	for _, c := range codes {
		if c.rank() > out.rank() {
			out = c
		}
	}
	return out
}

// ReasonCode is a stable, machine-readable cause of a non-zero exit.
type ReasonCode string

// Stable reason codes. New codes may be added; existing ones never change
// meaning or exit code.
const (
	ReasonPolicyFail          ReasonCode = "POLICY_FAIL"
	ReasonCoverageUnsupported ReasonCode = "COVERAGE_UNSUPPORTED"
	ReasonParseError          ReasonCode = "PARSE_ERROR"
	ReasonDBStale             ReasonCode = "DB_STALE"
	ReasonDBUnverified        ReasonCode = "DB_UNVERIFIED"
	ReasonPolicyInvalid       ReasonCode = "POLICY_INVALID"
	ReasonUsage               ReasonCode = "USAGE_ERROR"
	ReasonConfigInvalid       ReasonCode = "CONFIG_INVALID"
	ReasonInterrupted         ReasonCode = "INTERRUPTED"
	ReasonInternal            ReasonCode = "INTERNAL_ERROR"
)

var reasonCodes = map[ReasonCode]Code{
	ReasonPolicyFail:          PolicyFail,
	ReasonCoverageUnsupported: Incomplete,
	ReasonParseError:          Incomplete,
	ReasonDBStale:             Incomplete,
	ReasonDBUnverified:        Incomplete,
	ReasonPolicyInvalid:       Incomplete,
	ReasonUsage:               Usage,
	ReasonConfigInvalid:       Usage,
	ReasonInterrupted:         Incomplete,
	ReasonInternal:            Incomplete,
}

// Code returns the exit code a reason maps to. Unknown reasons map to
// Incomplete (fail closed).
func (r ReasonCode) Code() Code {
	if c, ok := reasonCodes[r]; ok {
		return c
	}
	return Incomplete
}

// Reason is one recorded cause of a non-zero exit.
type Reason struct {
	Code    ReasonCode `json:"code"`
	Exit    Code       `json:"exit_code"`
	Message string     `json:"message,omitempty"`
}

// Result aggregates reasons collected during a run. The zero value is ready
// to use and safe for concurrent use.
type Result struct {
	mu      sync.Mutex
	reasons []Reason
}

// Add records a reason. Exact duplicates (same code and message) are
// recorded once.
func (r *Result) Add(code ReasonCode, message string) {
	reason := Reason{Code: code, Exit: code.Code(), Message: message}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.Contains(r.reasons, reason) {
		return
	}
	r.reasons = append(r.reasons, reason)
}

// Code returns the aggregated exit code following the priority rules.
func (r *Result) Code() Code {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := OK
	for _, reason := range r.reasons {
		out = Max(out, reason.Exit)
	}
	return out
}

// Reasons returns a copy of the recorded reasons in insertion order.
func (r *Result) Reasons() []Reason {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.reasons)
}

// Summary is the JSON shape of the "exit" object in machine-readable
// reports.
type Summary struct {
	Code    Code     `json:"code"`
	Reasons []Reason `json:"reasons"`
}

// Summary returns a snapshot suitable for JSON encoding. Reasons is never
// nil so it always encodes as an array.
func (r *Result) Summary() Summary {
	reasons := r.Reasons()
	if reasons == nil {
		reasons = []Reason{}
	}
	return Summary{Code: r.Code(), Reasons: reasons}
}

// Error is an error that carries a reason code and therefore an exit code.
type Error struct {
	Reason ReasonCode
	Err    error
}

// New wraps err with a reason code.
func New(reason ReasonCode, err error) *Error {
	return &Error{Reason: reason, Err: err}
}

func (e *Error) Error() string {
	if e.Err == nil {
		return string(e.Reason)
	}
	return e.Err.Error()
}

func (e *Error) Unwrap() error { return e.Err }

// ReasonOf classifies err. It returns false for a nil error. Errors without
// an explicit reason are classified as interrupted (context cancellation)
// or internal errors, both of which map to Incomplete.
func ReasonOf(err error) (ReasonCode, bool) {
	if err == nil {
		return "", false
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Reason, true
	}
	if errors.Is(err, context.Canceled) {
		return ReasonInterrupted, true
	}
	return ReasonInternal, true
}

// FromError returns the exit code for err; nil maps to OK.
func FromError(err error) Code {
	reason, ok := ReasonOf(err)
	if !ok {
		return OK
	}
	return reason.Code()
}
