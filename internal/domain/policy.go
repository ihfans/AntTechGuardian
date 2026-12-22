// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "time"

// PolicyAction is what a policy rule does when its condition holds.
type PolicyAction string

// Policy actions.
const (
	// PolicyFail fails the policy and leads to [ExitPolicyFail].
	PolicyFail PolicyAction = "fail"
	// PolicyWarn reports the finding prominently without failing.
	PolicyWarn PolicyAction = "warn"
	// PolicyIgnore suppresses the finding from the verdict until the
	// exception expires. Ignored findings and their evidence stay in the
	// report.
	PolicyIgnore PolicyAction = "ignore"
)

// PolicyDecision is the outcome of one policy rule for one finding, or for
// the scan as a whole when FindingID is empty.
type PolicyDecision struct {
	// RuleID is the policy rule identifier, for example "kev-block".
	RuleID string
	// FindingID is the finding the decision applies to, if any.
	FindingID FindingID
	// Action is the action of the rule.
	Action PolicyAction
	// Reason is the justification given in the policy, for exceptions.
	Reason string
	// Expires is the expiry of an exception; zero for regular rules.
	Expires time.Time
}

// PolicyResult is the result of evaluating a policy against a scan.
type PolicyResult struct {
	// Decisions lists every decision, including warnings and ignores.
	Decisions []PolicyDecision
}

// Failed reports whether any decision has the fail action.
func (r *PolicyResult) Failed() bool {
	for _, d := range r.Decisions {
		if d.Action == PolicyFail {
			return true
		}
	}
	return false
}

// ExitReasons returns one [ReasonPolicyFail] per failing rule, deduplicated
// and sorted.
func (r *PolicyResult) ExitReasons() []ExitReason {
	var out []ExitReason
	for _, d := range r.Decisions {
		if d.Action == PolicyFail {
			out = append(out, ExitReason{Code: ReasonPolicyFail, Subject: d.RuleID})
		}
	}
	return SortExitReasons(out)
}
