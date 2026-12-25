// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import (
	"errors"
	"fmt"
	"time"
)

// RiskLevel is the prioritized risk of a finding. The zero value
// [RiskUnknown] is used when data is missing; missing data is never treated
// as low risk. Levels are ordered: a larger value is more urgent, and
// [RiskUnknown] sorts below [RiskInformational] only for ordering purposes.
type RiskLevel int

// Risk levels.
const (
	RiskUnknown RiskLevel = iota
	RiskInformational
	RiskLow
	RiskMedium
	RiskHigh
	RiskCritical
)

var riskNames = []string{"unknown", "informational", "low", "medium", "high", "critical"}

// String returns the lower-case name of the level.
func (r RiskLevel) String() string { return enumName("RiskLevel", riskNames, int(r)) }

// MarshalText implements [encoding.TextMarshaler].
func (r RiskLevel) MarshalText() ([]byte, error) { return enumMarshal("risk level", riskNames, int(r)) }

// UnmarshalText implements [encoding.TextUnmarshaler].
func (r *RiskLevel) UnmarshalText(b []byte) error {
	i, err := enumParse("risk level", riskNames, string(b))
	*r = RiskLevel(i)
	return err
}

// Valid reports whether r is a defined level.
func (r RiskLevel) Valid() bool { return r >= 0 && int(r) < len(riskNames) }

// Reachability is the state of evidence about whether vulnerable code can be
// reached from the project.
type Reachability string

// Reachability states. [ReachabilityNotDemonstrated] means analysis ran but
// found no path; it does not mean the code is safe.
const (
	ReachabilityUnknown         Reachability = ""
	ReachabilityReachable       Reachability = "reachable"
	ReachabilityNotDemonstrated Reachability = "not_demonstrated"
)

// RansomwareUse mirrors the CISA KEV field knownRansomwareCampaignUse.
type RansomwareUse string

// RansomwareUse values as published by CISA.
const (
	RansomwareUnknown RansomwareUse = "Unknown"
	RansomwareKnown   RansomwareUse = "Known"
)

// KEV is a CISA Known Exploited Vulnerabilities entry relevant to a finding.
type KEV struct {
	// DateAdded is when the vulnerability was added to the catalog.
	DateAdded time.Time
	// DueDate is the remediation deadline for US federal agencies.
	DueDate time.Time
	// RansomwareUse is the knownRansomwareCampaignUse flag.
	RansomwareUse RansomwareUse
}

// EPSS is a FIRST Exploit Prediction Scoring System score.
type EPSS struct {
	// Score is the probability of exploitation in the next 30 days (0-1).
	Score float64
	// Percentile is the rank of the score among all scored CVEs (0-1).
	Percentile float64
	// Date is the model date of the score.
	Date time.Time
}

// RiskSignals are the inputs the risk model evaluated. Nil pointers mean the
// signal is not available.
type RiskSignals struct {
	// Rating is the qualitative rating of the CVSS scores of the advisory.
	Rating Rating
	// PublisherRating is the rating that the publisher states in words, for
	// records without a CVSS vector. No score belongs to it.
	PublisherRating Rating
	// KEV is set when the vulnerability is in the CISA KEV catalog.
	KEV *KEV
	// EPSS is set when an EPSS score is available.
	EPSS *EPSS
	// Malicious is true for malicious package findings.
	Malicious bool
	// PublicExploit is true when a public exploit is known.
	PublicExploit bool
	// Reachability is the reachability state.
	Reachability Reachability
	// FixAvailable is true when a released version with the fix is known;
	// a fixing commit alone does not count.
	FixAvailable bool
}

// Risk is the result of the risk model for one finding. It records enough to
// explain the level: model version, input signals and triggered rules.
type Risk struct {
	// Level is the resulting risk level.
	Level RiskLevel
	// Model identifies the versioned risk model, for example "risk-model/v1".
	Model string
	// Rules lists the identifiers of the model rules that fired, in order.
	Rules []string
	// Signals are the inputs that were evaluated.
	Signals RiskSignals
	// EvaluatedAt is when the model ran.
	EvaluatedAt time.Time
}

// Validate checks that the level is defined and that a non-unknown level
// names the model that produced it.
func (r *Risk) Validate() error {
	if !r.Level.Valid() {
		return fmt.Errorf("invalid risk level %d", int(r.Level))
	}
	if r.Level != RiskUnknown && r.Model == "" {
		return errors.New("risk level without risk model")
	}
	return nil
}
