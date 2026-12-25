// SPDX-License-Identifier: AGPL-3.0-or-later

// Package severity turns the CVSS vectors published with an advisory into
// base scores and qualitative ratings.
//
// OSV records carry CVSS vectors but no scores, so the base score is
// computed from the vector with the scoring rules of the CVSS version the
// vector names (3.0, 3.1 or 4.0). A computed score is always marked as
// computed, so it is never mistaken for a score the source published.
// A vector that does not parse, and CVSS v2 (which this package does not
// rate), yield no score and the rating unknown: a missing score is never
// read as 0.
package severity

import (
	"fmt"
	"math"
	"strings"

	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// maxVectorLen bounds the vectors that are parsed.
const maxVectorLen = 512

// Scored is the base score of one severity entry.
type Scored struct {
	// Severity is the entry as published.
	Severity domain.Severity
	// Version is the CVSS version of the vector, for example "3.1" or
	// "4.0"; empty when it is not known.
	Version string
	// Score is the base score; nil when it is not available.
	Score *float64
	// Computed is true when Score was computed from the vector rather
	// than published by the source.
	Computed bool
	// Rating is the qualitative rating of Score, or [domain.RatingUnknown].
	Rating domain.Rating
	// Err says why no score is available.
	Err error
}

// Score computes the base score and rating of one severity entry. A score
// published by the source is kept and checked against the vector: when
// they disagree the published score wins, as the source's statement, and
// the disagreement is reported in Err.
func Score(s domain.Severity) Scored {
	out := Scored{Severity: s}
	computed, version, err := fromVector(s)
	out.Version = version
	if published, ok := s.BaseScore(); ok {
		out.Score = &published
		out.Rating = domain.RatingFromScore(published)
		if err == nil && math.Abs(computed-published) > 0.05 {
			out.Err = fmt.Errorf("published score %.1f differs from the score %.1f of the vector", published, computed)
		}
		return out
	}
	if err != nil {
		out.Err = err
		return out
	}
	out.Score = &computed
	out.Computed = true
	out.Rating = domain.RatingFromScore(computed)
	return out
}

// fromVector computes the base score of the vector of s.
func fromVector(s domain.Severity) (score float64, version string, err error) {
	v := strings.TrimSpace(s.Vector)
	if v == "" {
		return 0, "", fmt.Errorf("no vector")
	}
	if len(v) > maxVectorLen {
		return 0, "", fmt.Errorf("vector longer than %d bytes", maxVectorLen)
	}
	switch {
	case strings.HasPrefix(v, "CVSS:3.0/"):
		c, err := gocvss30.ParseVector(v)
		if err != nil {
			return 0, "3.0", fmt.Errorf("invalid CVSS 3.0 vector: %w", err)
		}
		return c.BaseScore(), "3.0", nil
	case strings.HasPrefix(v, "CVSS:3.1/"):
		c, err := gocvss31.ParseVector(v)
		if err != nil {
			return 0, "3.1", fmt.Errorf("invalid CVSS 3.1 vector: %w", err)
		}
		return c.BaseScore(), "3.1", nil
	case strings.HasPrefix(v, "CVSS:4.0/"):
		c, err := gocvss40.ParseVector(v)
		if err != nil {
			return 0, "4.0", fmt.Errorf("invalid CVSS 4.0 vector: %w", err)
		}
		return c.Score(), "4.0", nil
	case s.Type == domain.SeverityCVSSv2:
		return 0, "2.0", fmt.Errorf("CVSS v2 is not rated")
	}
	return 0, "", fmt.Errorf("unsupported vector %q", v)
}

// PublisherRating returns the rating that the publisher gave the advisory in
// words, for an advisory without any severity entry, and whether that applies.
// It is the publisher's judgement, not a score, so there is no number for it.
// A word other than the four of the GitHub Advisory Database is
// [domain.RatingUnknown]. An advisory with a vector is rated by the vector
// alone, also when no score can be computed from it.
func PublisherRating(a *domain.Advisory) (domain.Rating, bool) {
	if a.PublisherRating == "" || len(a.Severity) > 0 {
		return domain.RatingUnknown, false
	}
	switch a.PublisherRating {
	case "CRITICAL":
		return domain.RatingCritical, true
	case "HIGH":
		return domain.RatingHigh, true
	case "MODERATE":
		return domain.RatingMedium, true
	case "LOW":
		return domain.RatingLow, true
	}
	return domain.RatingUnknown, true
}

// Highest returns the most severe rating among scored entries, or
// [domain.RatingUnknown] when none has a score.
func Highest(scored []Scored) domain.Rating {
	best := domain.RatingUnknown
	for _, s := range scored {
		best = max(best, s.Rating)
	}
	return best
}
