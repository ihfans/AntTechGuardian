// SPDX-License-Identifier: AGPL-3.0-or-later

// Package risk assigns a risk level to a finding with the documented,
// versioned decision rules of docs/risk-model.md.
//
// Model [Model] is the first, partial version of the model. Its rules are
// applied in this order, and every rule that changes or decides the level
// is recorded in [domain.Risk.Rules]:
//
//  1. base: the most severe CVSS rating among the advisory records of the
//     finding (critical, high, medium and low map to the risk level of the
//     same name; none maps to informational). A record without a CVSS
//     vector counts with the rating its publisher states in words. Without
//     any rating the base is unknown, never low.
//  2. malicious: a malicious package is critical.
//  3. kev: a vulnerability in the CISA KEV catalog is at least high.
//  4. kev-ransomware: a KEV entry with known ransomware campaign use is
//     critical.
//
// When the database holds no KEV catalog, rules 3 and 4 cannot be
// evaluated; the rule "kev-unavailable" records that the result does not
// account for known exploitation. Public exploits, EPSS, reachability and
// exposure are not evaluated by this version.
package risk

import (
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Model is the identifier of the rules implemented here.
const Model = "risk-model/v0"

// Rule identifiers recorded in [domain.Risk.Rules].
const (
	RuleBaseCVSS       = "base-cvss"
	RuleBasePublisher  = "base-publisher-rating"
	RuleBaseUnknown    = "base-unknown"
	RuleMalicious      = "malicious"
	RuleKEV            = "kev"
	RuleKEVRansomware  = "kev-ransomware"
	RuleKEVUnavailable = "kev-unavailable"
)

// Input holds the signals of one finding.
type Input struct {
	// Rating is the most severe CVSS rating of the finding's records.
	Rating domain.Rating
	// PublisherRating is the most severe rating that a publisher states in
	// words, among the records without a CVSS vector.
	PublisherRating domain.Rating
	// Malicious is set for a malicious package.
	Malicious bool
	// KEVKnown is true when a KEV catalog was available to check the
	// finding against.
	KEVKnown bool
	// KEV is the KEV entry of the finding, nil when it is not listed (or
	// when no catalog is available).
	KEV *domain.KEV
	// FixAvailable is set when a released version with the fix is known.
	FixAvailable bool
}

// Evaluate applies the rules to in at time now.
func Evaluate(in Input, now time.Time) domain.Risk {
	r := domain.Risk{
		Model:       Model,
		EvaluatedAt: now.UTC(),
		Signals: domain.RiskSignals{
			Rating:          in.Rating,
			PublisherRating: in.PublisherRating,
			KEV:             in.KEV,
			Malicious:       in.Malicious,
			FixAvailable:    in.FixAvailable,
		},
	}
	switch max(in.Rating, in.PublisherRating) {
	case domain.RatingCritical:
		r.Level = domain.RiskCritical
	case domain.RatingHigh:
		r.Level = domain.RiskHigh
	case domain.RatingMedium:
		r.Level = domain.RiskMedium
	case domain.RatingLow:
		r.Level = domain.RiskLow
	case domain.RatingNone:
		r.Level = domain.RiskInformational
	default:
		r.Level = domain.RiskUnknown
	}
	switch {
	case r.Level == domain.RiskUnknown:
		r.Rules = append(r.Rules, RuleBaseUnknown)
	case in.PublisherRating > in.Rating:
		r.Rules = append(r.Rules, RuleBasePublisher)
	default:
		r.Rules = append(r.Rules, RuleBaseCVSS)
	}
	if in.Malicious {
		r.Level = domain.RiskCritical
		r.Rules = append(r.Rules, RuleMalicious)
	}
	switch {
	case !in.KEVKnown:
		r.Rules = append(r.Rules, RuleKEVUnavailable)
	case in.KEV != nil:
		if r.Level < domain.RiskHigh {
			r.Level = domain.RiskHigh
		}
		r.Rules = append(r.Rules, RuleKEV)
		if in.KEV.RansomwareUse == domain.RansomwareKnown {
			r.Level = domain.RiskCritical
			r.Rules = append(r.Rules, RuleKEVRansomware)
		}
	}
	return r
}
