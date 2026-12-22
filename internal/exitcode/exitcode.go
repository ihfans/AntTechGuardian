// SPDX-License-Identifier: AGPL-3.0-or-later

// Package exitcode is the CLI-side layer over the exit codes and reason
// codes defined in internal/domain, which is their single source of truth.
//
// It adds what only a running command needs: a concurrency-safe [Result]
// that collects reasons during a run and renders the "exit" object of
// machine-readable reports, and an [Error] type that lets a command return
// an error carrying its reason code, so the process exit code can be
// derived from the error with [FromError].
//
// The exit codes, their priority (2 > 3 > 1 > 0) and the reason code table
// are documented on [domain.ExitCode] and [domain.ReasonCode].
package exitcode

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Reason is one recorded cause of a non-zero exit, as rendered in
// exit.reasons[] of machine-readable reports.
type Reason struct {
	Code    domain.ReasonCode `json:"code"`
	Exit    domain.ExitCode   `json:"exit_code"`
	Message string            `json:"message,omitempty"`
}

// Result aggregates reasons collected during a run. The zero value is ready
// to use and safe for concurrent use.
type Result struct {
	mu      sync.Mutex
	reasons []Reason
}

// Add records a reason. Exact duplicates (same code and message) are
// recorded once.
func (r *Result) Add(code domain.ReasonCode, message string) {
	reason := Reason{Code: code, Exit: code.ExitCode(), Message: message}
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.Contains(r.reasons, reason) {
		return
	}
	r.reasons = append(r.reasons, reason)
}

// AddExitReasons records domain exit reasons, using each subject as the
// message.
func (r *Result) AddExitReasons(reasons []domain.ExitReason) {
	for _, er := range reasons {
		r.Add(er.Code, er.Subject)
	}
}

// Code returns the aggregated exit code following the priority rules.
func (r *Result) Code() domain.ExitCode {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := domain.ExitOK
	for _, reason := range r.reasons {
		out = domain.MaxExitCode(out, reason.Exit)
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
	Code    domain.ExitCode `json:"code"`
	Reasons []Reason        `json:"reasons"`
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
	Reason domain.ReasonCode
	Err    error
}

// New wraps err with a reason code.
func New(reason domain.ReasonCode, err error) *Error {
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
// or internal errors, both of which map to [domain.ExitIncomplete].
func ReasonOf(err error) (domain.ReasonCode, bool) {
	if err == nil {
		return "", false
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Reason, true
	}
	if errors.Is(err, context.Canceled) {
		return domain.ReasonInterrupted, true
	}
	return domain.ReasonInternalError, true
}

// FromError returns the exit code for err; nil maps to [domain.ExitOK].
func FromError(err error) domain.ExitCode {
	reason, ok := ReasonOf(err)
	if !ok {
		return domain.ExitOK
	}
	return reason.ExitCode()
}
