// SPDX-License-Identifier: AGPL-3.0-or-later

// Package releaseindex answers, offline, when a package version was
// published, from the release index stored in the local database (built
// by "antguard db update --source release-index").
//
// The index holds the releases of a recent window per ecosystem. A
// version found in it is recent, with a known publication time. A version
// that is absent was not published inside the covered window: it is older
// than the window when the window reaches back far enough, and it is of
// unknown age otherwise. The window ends at the last update, so a version
// published after that is unknown to the index, exactly as an advisory
// published after the last update is unknown to the database; the
// freshness limit of the release index sources bounds that gap.
//
// An index built from complete snapshots of the registry (crates.io) also
// lists every version that existed when the snapshot was made. There, an
// absent version is only older when it is listed; a version published after
// the snapshot is of unknown age, however old the snapshot is.
package releaseindex

import (
	"context"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/storage"
	"github.com/ihfans/AntTechGuardian/internal/version/golang"
	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
)

// Key returns the form in which a package name and version are stored in
// the index: for PyPI the normalized name (PEP 503) and the canonical
// version (PEP 440, or the trimmed text of a legacy version); for crates.io
// the name in lower case with "-" for "_", the form in which the registry
// keeps names unique, and the version unchanged; for other ecosystems the
// values unchanged.
func Key(eco domain.Ecosystem, name, version string) (string, string) {
	if eco == domain.EcosystemPyPI {
		v := strings.TrimSpace(version)
		if n, err := pep440.Normalize(v); err == nil {
			v = n
		}
		return normalizePyPIName(name), v
	}
	if eco == domain.EcosystemCratesIO {
		return strings.ReplaceAll(strings.ToLower(name), "_", "-"), version
	}
	return name, version
}

func normalizePyPIName(s string) string {
	var b strings.Builder
	run := false
	for _, r := range strings.ToLower(s) {
		if r == '-' || r == '_' || r == '.' {
			if !run {
				b.WriteByte('-')
			}
			run = true
			continue
		}
		run = false
		b.WriteRune(r)
	}
	return b.String()
}

// Status is the outcome of a lookup.
type Status string

// Statuses.
const (
	// Published means the version is in the index: Result.Published is
	// its publication time.
	Published Status = "published"
	// Older means the version is not in the index and the index reaches
	// back to Since: it was published before Result.Coverage.From. When
	// the index lists all versions, it is also known to have existed.
	Older Status = "older"
	// Unknown means the index cannot tell; Result.Reason says why.
	Unknown Status = "unknown"
)

// Reason explains an [Unknown] result.
type Reason string

// Reasons.
const (
	// NoIndex: the database holds no release index for the ecosystem.
	NoIndex Reason = "no_index"
	// OutOfScope: the index leaves this kind of version out (Go
	// pseudo-versions).
	OutOfScope Reason = "out_of_scope"
	// WindowTooShort: the version is absent, but the index does not reach
	// back to the instant asked about.
	WindowTooShort Reason = "window_too_short"
	// NotListed: the index lists every version that existed at
	// Result.Coverage.To, and this one is not among them. It was published
	// later, was removed from the registry, or never existed there.
	NotListed Reason = "not_listed"
	// OnlyRecent: the index lists only the versions of its window, and this
	// one is not among them. Only [Find] gives this reason.
	OnlyRecent Reason = "only_recent_releases"
	// NotRecorded: the index does not say which versions were yanked. Only
	// Existence.YankedReason has this reason.
	NotRecorded Reason = "not_recorded"
)

// Reasons of a lookup in the registry itself; see package registrylookup.
const (
	// InternalPackage: the configuration declares the name as internal, so
	// it was not sent to the public registry.
	InternalPackage Reason = "internal_package"
	// OtherRegistry: a scanned file takes a package of this name from
	// another source than the public registry, or a configuration file of a
	// package manager names another registry for it. It was not sent.
	OtherRegistry Reason = "other_registry"
	// RegistryNotRecorded: the scanned files do not say which registry the
	// package comes from, so its name was not sent.
	RegistryNotRecorded Reason = "registry_not_recorded"
	// NotInRegistry: the public registry does not have the version.
	NotInRegistry Reason = "not_in_registry"
	// LookupFailed: the registry gave no usable answer.
	LookupFailed Reason = "lookup_failed"
	// LookupLimit: the scan reached the limit of requests or time first.
	LookupLimit Reason = "lookup_limit"
)

// Result is the answer for one version.
type Result struct {
	Status Status
	// Published is set for [Published].
	Published time.Time
	// Reason is set for [Unknown].
	Reason Reason
	// Coverage is the stored coverage of the ecosystem, when there is one.
	Coverage *storage.ReleaseCoverage
	// Source names the registry that was asked; empty for the index.
	Source string
	// ObservedAt is when that registry gave the answer.
	ObservedAt time.Time
}

// Presence is what the index knows about whether a version exists.
type Presence string

// Presences.
const (
	// Present: the registry had the version at Existence.AsOf.
	Present Presence = "present"
	// Absent: the registry did not have the version at Existence.AsOf. It
	// was published later, was removed, or never existed.
	Absent Presence = "absent"
	// NotKnown: the index cannot tell; Existence.Reason says why.
	NotKnown Presence = "unknown"
)

// YankStatus is what the index knows about whether a version was yanked:
// withdrawn by its publisher, but still there for projects that use it.
type YankStatus string

// Yank statuses.
const (
	// Yanked: the version was yanked at Existence.AsOf.
	Yanked YankStatus = "yanked"
	// NotYanked: the version was not yanked at Existence.AsOf.
	NotYanked YankStatus = "not_yanked"
	// YankNotKnown: the index cannot tell; Existence.YankedReason says why.
	YankNotKnown YankStatus = "unknown"
)

// Existence is the answer of [Find].
type Existence struct {
	Presence Presence
	// AsOf is when the registry was last known to have, or not to have, the
	// version: the time of the snapshot, or the publication of the version
	// when the index has no snapshot. Later changes are not known.
	AsOf time.Time
	// Reason is set for [NotKnown].
	Reason Reason
	// Yanked is empty for [Absent].
	Yanked YankStatus
	// YankedReason is set for [YankNotKnown].
	YankedReason Reason
}

// NothingKnown is the answer when the index says nothing about a version.
func NothingKnown(r Reason) Existence {
	return Existence{Presence: NotKnown, Reason: r, Yanked: YankNotKnown, YankedReason: r}
}

// Find tells whether the registry has a version, whatever its age, and
// whether it was yanked. Only an index that lists all versions knows the
// latter; one from before that was stored does not.
func Find(ctx context.Context, st *storage.Store, eco domain.Ecosystem, name, version string) (Existence, error) {
	cov, ok, err := st.ReleaseCoverage(ctx, string(eco))
	if err != nil {
		return Existence{}, err
	}
	if !ok {
		return NothingKnown(NoIndex), nil
	}
	n, v := Key(eco, name, version)
	if cov.Listed {
		// The listing replaces what earlier snapshots said, also for a
		// version that was removed since.
		listed, yanked, err := st.ReleaseListed(ctx, string(eco), n, v)
		if err != nil {
			return Existence{}, err
		}
		if !listed {
			return Existence{Presence: Absent, AsOf: cov.To}, nil
		}
		e := Existence{Presence: Present, AsOf: cov.To}
		switch {
		case !cov.YankedListed:
			e.Yanked, e.YankedReason = YankNotKnown, NotRecorded
		case yanked:
			e.Yanked = Yanked
		default:
			e.Yanked = NotYanked
		}
		return e, nil
	}
	e := Existence{Presence: NotKnown, Yanked: YankNotKnown, YankedReason: NotRecorded}
	published, found, err := st.Release(ctx, string(eco), n, v)
	switch {
	case err != nil:
		return Existence{}, err
	case found:
		e.Presence, e.AsOf = Present, published
	case cov.Scope == storage.ScopeTagged && eco == domain.EcosystemGo && golang.IsPseudoVersion(version):
		e.Reason = OutOfScope
	default:
		e.Reason = OnlyRecent
	}
	return e, nil
}

// Lookup tells whether a version was published at or after since (for a
// cooldown of N days, since is now minus N days). A version in the index
// is [Published] whatever since is; the caller compares its time.
func Lookup(ctx context.Context, st *storage.Store, eco domain.Ecosystem, name, version string, since time.Time) (Result, error) {
	cov, ok, err := st.ReleaseCoverage(ctx, string(eco))
	if err != nil {
		return Result{}, err
	}
	if !ok {
		return Result{Status: Unknown, Reason: NoIndex}, nil
	}
	res := Result{Coverage: &cov}
	if cov.Scope == storage.ScopeTagged && eco == domain.EcosystemGo && golang.IsPseudoVersion(version) {
		res.Status, res.Reason = Unknown, OutOfScope
		return res, nil
	}
	n, v := Key(eco, name, version)
	published, found, err := st.Release(ctx, string(eco), n, v)
	if err != nil {
		return Result{}, err
	}
	listed := true
	if !found && cov.Listed {
		if listed, _, err = st.ReleaseListed(ctx, string(eco), n, v); err != nil {
			return Result{}, err
		}
	}
	switch {
	case found:
		res.Status, res.Published = Published, published
	case !listed:
		res.Status, res.Reason = Unknown, NotListed
	case cov.From.After(since):
		res.Status, res.Reason = Unknown, WindowTooShort
	default:
		res.Status = Older
	}
	return res, nil
}
