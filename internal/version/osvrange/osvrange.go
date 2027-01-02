// SPDX-License-Identifier: AGPL-3.0-or-later

// Package osvrange decides whether a package version is affected by one
// affected entry of an OSV record, following the evaluation algorithm of
// the OSV schema (https://ossf.github.io/osv-schema/#evaluation, schema
// version 1.9.3):
//
//   - a version listed in affected[].versions is affected;
//   - a version that lies within any range is affected, where a range is
//     evaluated by sorting its events by version and walking them in order
//     ("introduced" opens, "fixed" and "last_affected" close) after the
//     "limit" events have been checked.
//
// SEMVER ranges are compared with Semantic Versioning 2.0.0 precedence
// (package internal/version/semver), ECOSYSTEM ranges with the ecosystem's
// own comparator (internal/version.ForEcosystem).
//
// Unlike the reference pseudocode, which only answers yes or no, the result
// has a third state, [NotEvaluable], for every case where the answer cannot
// be determined: GIT ranges (which need the repository's commit graph), an
// ecosystem without a comparator, versions that do not parse, unknown range
// types and malformed ranges. A version is reported [NotAffected] only when
// every range of releases (SEMVER and ECOSYSTEM) was evaluated and none of
// them contains it, so callers can fail closed on uncertainty.
//
// A bound of a range that is not a valid version, such as "19.03.9" for a Go
// module or "2.6.0-NA" for a Python package, is replaced by the versions it can
// mean, and the range is decided only when all of them give the same answer. A
// version between two ends of a range is undecided when one of them is
// "last_affected".
//
// A local build of a Python release, such as "2.6.0+cu124", is affected when
// the advisory names the release ("2.6.0") as the last affected or as a listed
// version, although PEP 440 orders the build above it.
//
// A GIT range alone is never decided. Next to a range of releases in the same
// entry it is set aside when every range of releases could be evaluated: those
// state the affected versions of the package itself. [Result.SetAside] names
// the GIT ranges for which this happened, so that callers can show it.
package osvrange

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/version"
	"github.com/ihfans/AntTechGuardian/internal/version/golang"
	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

// Go vulnerability database package names that do not name a module: the
// standard library and the go command (toolchain). Their versions are Go
// release versions ("1.21.4", or "go1.21.4" as reported by toolchains),
// which this package accepts for the Go ecosystem.
const (
	GoStdlib    = "stdlib"
	GoToolchain = "toolchain"
)

// Status is the outcome of an evaluation. The zero value is [NotEvaluable],
// so an unset result never reads as "not affected".
type Status int

// Evaluation outcomes.
const (
	// NotEvaluable means the answer could not be determined; see
	// [Result.Reason] and [Result.Unevaluated].
	NotEvaluable Status = iota
	// NotAffected means every range of releases was evaluated and none
	// contains the version, and the version is not listed. GIT ranges next
	// to them are in [Result.SetAside].
	NotAffected
	// Affected means the version is listed or lies within a range.
	Affected
)

var statusNames = [...]string{"not-evaluable", "not-affected", "affected"}

// String returns a stable lower-case name.
func (s Status) String() string {
	if s < 0 || int(s) >= len(statusNames) {
		return fmt.Sprintf("Status(%d)", int(s))
	}
	return statusNames[s]
}

// Reason explains a [Result] or an [Issue]. Values are stable identifiers.
type Reason string

// Reasons.
const (
	// ReasonListed: the version is listed in affected[].versions.
	ReasonListed Reason = "listed-version"
	// ReasonInRange: the version lies within a range.
	ReasonInRange Reason = "in-range"
	// ReasonOutsideRanges: every range of releases was evaluated and none
	// contains the version.
	ReasonOutsideRanges Reason = "outside-ranges"
	// ReasonGitRange: GIT ranges need the repository's commit graph.
	ReasonGitRange Reason = "git-range-unsupported"
	// ReasonNoComparator: ECOSYSTEM range for an ecosystem without a
	// version comparator.
	ReasonNoComparator Reason = "no-comparator"
	// ReasonInvalidVersion: the queried version does not parse under the
	// range's ordering.
	ReasonInvalidVersion Reason = "invalid-version"
	// ReasonInvalidEvent: an event version does not parse under the range's
	// ordering, and its possible readings do not agree on the answer.
	ReasonInvalidEvent Reason = "invalid-event-version"
	// ReasonInvalidRange: the range breaks the schema (unknown type, no
	// introduced event, an event without exactly one field).
	ReasonInvalidRange Reason = "invalid-range"
	// ReasonAmbiguousVersion: the advisory names a short version such as
	// "1", which can mean one release or every release of a series, and the
	// answer depends on it; or the version lies between two ends of a range
	// and the advisory does not say whether it is affected.
	ReasonAmbiguousVersion Reason = "ambiguous-version"
	// ReasonNoData: the entry has neither ranges nor versions.
	ReasonNoData Reason = "no-ranges-or-versions"
)

// Issue records why one range could not be evaluated.
type Issue struct {
	// Range is the index in affected[].ranges, or -1 for affected[].versions.
	Range int
	// Reason classifies the problem.
	Reason Reason
	// Err describes it.
	Err error
}

// Result is the outcome of [Evaluate].
type Result struct {
	// Status is the verdict.
	Status Status
	// Reason explains Status: ReasonListed or ReasonInRange for
	// [Affected], ReasonOutsideRanges for [NotAffected], and for
	// [NotEvaluable] the reason of the first issue (or ReasonNoData).
	Reason Reason
	// Range is the index of the range that contains the version when
	// Reason is ReasonInRange, otherwise -1.
	Range int
	// Release is the release that the version is a local build of, when an
	// [Affected] result rests on what the advisory says about that release.
	// Empty otherwise.
	Release string
	// Unevaluated lists the ranges that could not be evaluated, in order.
	// It may be non-empty for an [Affected] result (another range or the
	// versions list decided) and is always non-empty for [NotEvaluable]
	// unless Reason is ReasonNoData. For [NotEvaluable] results, ranges
	// not listed here were evaluated and do not contain the version.
	// Always empty for [NotAffected].
	Unevaluated []Issue
	// SetAside lists the indexes of the GIT ranges that a [NotAffected]
	// result leaves out, because the ranges of releases next to them decided.
	// Empty for every other result.
	SetAside []int
}

// Err returns the issues of a [NotEvaluable] result joined into one error,
// or nil for other results.
func (r Result) Err() error {
	if r.Status != NotEvaluable {
		return nil
	}
	if len(r.Unevaluated) == 0 {
		return errors.New("affected entry has neither ranges nor versions")
	}
	errs := make([]error, len(r.Unevaluated))
	for i, is := range r.Unevaluated {
		if is.Range < 0 {
			errs[i] = fmt.Errorf("versions: %s: %w", is.Reason, is.Err)
			continue
		}
		errs[i] = fmt.Errorf("range[%d]: %s: %w", is.Range, is.Reason, is.Err)
	}
	return errors.Join(errs...)
}

// Evaluate decides whether version v of the package described by af is
// affected. It does not check af.Name or af.Ecosystem against the package:
// selecting the matching affected entries is the caller's job.
//
// The version must use the ecosystem's syntax. For the Go ecosystem a
// leading "v" is optional and Go release tags such as "go1.21.4" are
// accepted, so module versions ("v1.2.3") and standard library or
// toolchain versions can be passed as reported.
func Evaluate(af domain.Affected, v string) Result {
	cmp, cmpErr := version.ForEcosystem(af.Ecosystem)
	release := releaseOf(af, v, cmp)
	if listed(af, v, cmp) {
		return Result{Status: Affected, Reason: ReasonListed, Range: -1}
	}
	if release != "" && listed(af, release, cmp) {
		return Result{Status: Affected, Reason: ReasonListed, Range: -1, Release: release}
	}
	res := Result{Range: -1}
	for i, r := range af.Ranges {
		in, issue := evalRange(af.Ecosystem, r, v, release, cmp, cmpErr)
		if issue != nil {
			issue.Range = i
			res.Unevaluated = append(res.Unevaluated, *issue)
			continue
		}
		if in && res.Status != Affected {
			res.Status, res.Reason, res.Range = Affected, ReasonInRange, i
			if release != "" {
				if own, _ := evalRange(af.Ecosystem, r, v, "", cmp, cmpErr); !own {
					res.Release = release
				}
			}
		}
	}
	if res.Status != Affected {
		for _, lv := range af.Versions {
			if issue := ambiguous(cmp, lv, v); issue != nil {
				issue.Range = -1
				res.Unevaluated = append(res.Unevaluated, *issue)
			}
		}
	}
	switch {
	case res.Status == Affected:
	case releasesDecide(af.Ranges, res.Unevaluated):
		for _, is := range res.Unevaluated {
			res.SetAside = append(res.SetAside, is.Range)
		}
		res.Unevaluated = nil
		res.Status, res.Reason = NotAffected, ReasonOutsideRanges
	case len(res.Unevaluated) > 0:
		res.Status, res.Reason = NotEvaluable, res.Unevaluated[0].Reason
	case len(af.Ranges) == 0 && len(af.Versions) == 0:
		res.Status, res.Reason = NotEvaluable, ReasonNoData
	default:
		res.Status, res.Reason = NotAffected, ReasonOutsideRanges
	}
	return res
}

// releasesDecide reports whether the ranges of releases decide an entry whose
// only open issues are GIT ranges: there is at least one, and all of them were
// evaluated.
func releasesDecide(ranges []domain.Range, open []Issue) bool {
	return len(open) > 0 &&
		!slices.ContainsFunc(open, func(is Issue) bool { return is.Reason != ReasonGitRange }) &&
		slices.ContainsFunc(ranges, func(r domain.Range) bool { return r.Type != domain.RangeGit })
}

// listed reports whether v is in af.Versions: an exact string match as in
// the schema's pseudocode, or equality under the ecosystem comparator (so
// "v1.2.3" matches "1.2.3" for Go and "1.0" matches "1.0.0" for PyPI).
// Entries the comparator rejects, such as Git tags, only match exactly.
func listed(af domain.Affected, v string, cmp domain.VersionComparator) bool {
	for _, lv := range af.Versions {
		if lv == v {
			return true
		}
		if cmp != nil {
			if c, err := cmp.Compare(v, lv); err == nil && c == 0 {
				return true
			}
		}
	}
	return false
}

// buildComparator is a comparator of an ecosystem in which a build of a
// release has a version of its own that sorts above the release.
type buildComparator interface {
	// Release returns the release that v is a build of, or false.
	Release(v string) (string, bool)
}

// releaseOf returns the release that v is a local build of, or "" when v is
// none. What an advisory says about the release as the last affected or a
// listed version also holds for its builds: PEP 440 ignores the local label of
// a candidate for "<=" and "==".
//
// It is also "" when af names a build of that release, at or below v, as
// fixed. Such an advisory tells the builds apart.
func releaseOf(af domain.Affected, v string, cmp domain.VersionComparator) string {
	bc, ok := cmp.(buildComparator)
	if !ok {
		return ""
	}
	release, ok := bc.Release(v)
	if !ok {
		return ""
	}
	for _, r := range af.Ranges {
		for _, e := range r.Events {
			fixed, ok := bc.Release(e.Fixed)
			if !ok {
				continue
			}
			// All of these were parsed by Release.
			same, _ := cmp.Compare(fixed, release)
			order, _ := cmp.Compare(e.Fixed, v)
			if same == 0 && order <= 0 {
				return ""
			}
		}
	}
	return release
}

// seriesComparator is a comparator of an ecosystem in which a short version
// can also name a series of releases.
type seriesComparator interface {
	// Ambiguous reports whether bound can also mean the series of v.
	Ambiguous(bound, v string) bool
}

// ambiguous returns an issue when bound, the last affected or a listed
// version, does not say whether v is affected.
func ambiguous(cmp domain.VersionComparator, bound, v string) *Issue {
	if sc, ok := cmp.(seriesComparator); ok && sc.Ambiguous(bound, v) {
		return &Issue{Reason: ReasonAmbiguousVersion, Err: fmt.Errorf(
			"affected version %q can be one release or the series that %q belongs to", bound, v)}
	}
	return nil
}

// ordering compares versions of one range type. parse validates a version
// and returns its comparable form.
type ordering struct {
	parse func(string) (any, error)
	cmp   func(a, b any) int
}

func semverOrdering(eco domain.Ecosystem) ordering {
	return ordering{
		parse: func(s string) (any, error) {
			if eco == domain.EcosystemGo {
				// OSV writes Go versions without "v"; installed module
				// versions carry it and toolchains report "go1.x".
				c, err := golang.Canonical(s)
				if err != nil {
					return nil, err
				}
				s = strings.TrimPrefix(c, "v")
			}
			return semver.Parse(s)
		},
		cmp: func(a, b any) int { return a.(semver.Version).Compare(b.(semver.Version)) },
	}
}

func ecosystemOrdering(c domain.VersionComparator) ordering {
	return ordering{
		parse: func(s string) (any, error) {
			if _, err := c.Compare(s, s); err != nil {
				return nil, err
			}
			return s, nil
		},
		cmp: func(a, b any) int {
			// Both values were validated by parse.
			n, _ := c.Compare(a.(string), b.(string))
			return n
		},
	}
}

// orderingFor returns the ordering of a range type, or the issue that
// prevents its evaluation.
func orderingFor(eco domain.Ecosystem, t domain.RangeType, cmp domain.VersionComparator, cmpErr error) (ordering, *Issue) {
	switch t {
	case domain.RangeGit:
		return ordering{}, &Issue{Reason: ReasonGitRange, Err: errors.New("GIT ranges need the repository commit graph")}
	case domain.RangeSemver:
		if eco == domain.EcosystemGitHubActions {
			// Tags and advisory versions are not strict semantic versions.
			return ecosystemOrdering(cmp), nil
		}
		return semverOrdering(eco), nil
	case domain.RangeEcosystem:
		if cmp == nil {
			return ordering{}, &Issue{Reason: ReasonNoComparator, Err: cmpErr}
		}
		return ecosystemOrdering(cmp), nil
	default:
		return ordering{}, &Issue{Reason: ReasonInvalidRange, Err: fmt.Errorf("unknown range type %q", t)}
	}
}

// Event kinds, in the order used to break ties between events of equal
// version: closing events first, so that an "introduced" at the same
// version wins and the range errs towards "affected". This also keeps the
// result independent of the order of the events in the record.
const (
	kindFixed = iota
	kindLastAffected
	kindIntroduced
	kindLimit
)

type event struct {
	kind int
	zero bool // introduced "0": before every version
	inf  bool // limit containing "*", or an open reading: after every version
	ver  any
	from any // last_affected that names all versions from this one on, or nil
}

// evalRange reports whether v lies within r. release is the result of
// [releaseOf] for v.
func evalRange(eco domain.Ecosystem, r domain.Range, v, release string, cmp domain.VersionComparator, cmpErr error) (bool, *Issue) {
	ord, issue := orderingFor(eco, r.Type, cmp, cmpErr)
	if issue != nil {
		return false, issue
	}
	if err := r.Validate(); err != nil {
		return false, &Issue{Reason: ReasonInvalidRange, Err: err}
	}
	events := make([]event, 0, len(r.Events))
	// unread holds the bounds that the ordering rejects, with their readings.
	type unreadBound struct {
		index    int
		readings []event
		err      error
	}
	var unread []unreadBound
	var doubt *Issue
	for _, e := range r.Events {
		ev, s := event{}, ""
		switch {
		case e.Introduced != "":
			ev.kind, s, ev.zero = kindIntroduced, e.Introduced, e.Introduced == "0"
		case e.Fixed != "":
			ev.kind, s = kindFixed, e.Fixed
		case e.LastAffected != "":
			ev.kind, s = kindLastAffected, e.LastAffected
			if doubt == nil {
				doubt = ambiguous(cmp, s, v)
			}
		default:
			ev.kind, s, ev.inf = kindLimit, e.Limit, strings.Contains(e.Limit, "*")
		}
		if !ev.zero && !ev.inf {
			pv, err := ord.parse(s)
			if err != nil {
				alts := parseReadings(eco, ord, ev.kind, s)
				if len(alts) == 0 || len(unread) == maxUnread {
					return false, &Issue{Reason: ReasonInvalidEvent, Err: err}
				}
				unread = append(unread, unreadBound{index: len(events), readings: alts, err: err})
				ev = alts[0]
			} else {
				ev.ver = pv
			}
		}
		events = append(events, ev)
	}
	pv, err := ord.parse(v)
	if err != nil {
		return false, &Issue{Reason: ReasonInvalidVersion, Err: err}
	}
	var build any // the release that v is a build of, or nil
	if release != "" {
		if build, err = ord.parse(release); err != nil {
			return false, &Issue{Reason: ReasonInvalidVersion, Err: err}
		}
	}
	// cmpV returns the comparison of v with the event version. A build equals
	// its release when that is the last affected version.
	cmpV := func(e event) int {
		switch {
		case e.zero:
			return 1
		case e.inf:
			return -1
		case e.kind == kindLastAffected && build != nil && ord.cmp(build, e.ver) == 0:
			return 0
		}
		return ord.cmp(pv, e.ver)
	}
	if !beforeLimits(events, cmpV) {
		// Limits are never read loosely, so no other reading changes this.
		return false, doubt
	}
	// Every combination of readings has to give the same answer.
	status := inEvents(events, ord, cmpV)
	combinations := 1
	for _, u := range unread {
		combinations *= len(u.readings)
	}
	for n := 1; n < combinations; n++ {
		rest := n
		for _, u := range unread {
			events[u.index] = u.readings[rest%len(u.readings)]
			rest /= len(u.readings)
		}
		if inEvents(events, ord, cmpV) != status {
			return false, &Issue{Reason: ReasonInvalidEvent, Err: unread[0].err}
		}
	}
	switch status {
	case Affected:
		return true, nil
	case NotEvaluable:
		return false, &Issue{Reason: ReasonAmbiguousVersion, Err: fmt.Errorf(
			"%q lies between two ends of the range, and the advisory does not say whether it is affected", v)}
	}
	// The base of a Go pseudo-version can be older than its code, so being
	// below a start that had to be reinterpreted proves nothing.
	if eco == domain.EcosystemGo && golang.IsPseudoVersion(v) {
		for _, u := range unread {
			if e := events[u.index]; e.kind == kindIntroduced && cmpV(e) < 0 {
				return false, &Issue{Reason: ReasonInvalidEvent, Err: u.err}
			}
		}
	}
	return false, doubt
}

// beforeLimits implements BeforeLimits: true without limit events (an
// implicit "*"), otherwise true if v is below any limit.
func beforeLimits(events []event, cmpV func(event) int) bool {
	limits := false
	for _, e := range events {
		if e.kind != kindLimit {
			continue
		}
		if cmpV(e) < 0 {
			return true
		}
		limits = true
	}
	return !limits
}

// inEvents walks the events sorted by version as the schema's
// IncludedInRanges does, with two additions for a range that has more ends
// than starts. A version equal to any "last_affected" is affected, because
// the advisory names it. A version between two ends, of which at least one is
// "last_affected", is [NotEvaluable]: the later end implies affected versions
// below it, and the record does not say where they start.
func inEvents(events []event, ord ordering, cmpV func(event) int) Status {
	sorted := slices.Clone(events)
	slices.SortFunc(sorted, func(a, b event) int {
		if c := compareEventVersions(a, b, ord); c != 0 {
			return c
		}
		return a.kind - b.kind
	})
	vulnerable := false
	closedByLast, closed := false, false // the end that v is past
	for _, e := range sorted {
		c := cmpV(e)
		switch e.kind {
		case kindIntroduced:
			if c >= 0 {
				vulnerable, closed = true, false
			}
		case kindFixed:
			if c >= 0 {
				vulnerable, closed, closedByLast = false, true, false
			}
		case kindLastAffected:
			if c == 0 || c < 0 && e.from != nil && cmpV(event{ver: e.from}) >= 0 {
				return Affected
			}
			if c > 0 {
				vulnerable, closed, closedByLast = false, true, true
			}
		}
	}
	if vulnerable {
		return Affected
	}
	if !closed {
		return NotAffected
	}
	// The first event above v tells whether v is between two ends.
	for _, e := range sorted {
		if e.kind == kindLimit || cmpV(e) >= 0 {
			continue
		}
		if e.kind == kindLastAffected || e.kind == kindFixed && closedByLast {
			return NotEvaluable
		}
		break
	}
	return NotAffected
}

func compareEventVersions(a, b event, ord ordering) int {
	rank := func(e event) int {
		switch {
		case e.zero:
			return -1
		case e.inf:
			return 1
		}
		return 0
	}
	if ra, rb := rank(a), rank(b); ra != 0 || rb != 0 {
		return ra - rb
	}
	return ord.cmp(a.ver, b.ver)
}
