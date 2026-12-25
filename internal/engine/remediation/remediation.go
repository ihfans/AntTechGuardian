// SPDX-License-Identifier: AGPL-3.0-or-later

// Package remediation suggests the version to which a vulnerable package
// should be upgraded, and the command that does it.
//
// # Versions
//
// The candidates are the fixed versions that the advisories of the package
// publish and that are above the installed one. No other version is ever
// named: which versions exist is not known offline. Every candidate is
// judged by all advisories of the package, not only by those that led to a
// finding, with the same rules as the scan (see [matching.Judge]). The
// lowest candidate that no advisory affects, for which every advisory could
// be evaluated, and that the release index does not show as missing or
// yanked, is the minimum safe version. The target is the lowest
// of those that also passed the release cooldown. A version that a complete
// list of the registry does not contain, or names as yanked, is never the
// target; without such a list, whether it exists stays unknown.
//
// The same package can come from the public registry in one file and from
// another one in the next. The release index describes the public registry
// only, so what it says is applied to every file on its own.
//
// Whatever could not be established stays visible in the [Advice]: the
// status, the outcome of the release age check, and the reason why each
// lower candidate was passed over.
//
// # Commands
//
// See [Advice.SetCommand].
package remediation

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/module"
	modsemver "golang.org/x/mod/semver"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/version"
	"github.com/ihfans/AntTechGuardian/internal/version/golang"
	"github.com/ihfans/AntTechGuardian/internal/version/osvrange"
	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

// Status is the outcome for one package.
type Status string

// Statuses.
const (
	// Recommended: the target passed the advisory and release age checks.
	Recommended Status = "recommended"
	// AgeUnknown: no advisory affects the target, but whether it is older
	// than the release cooldown could not be checked.
	AgeUnknown Status = "age_unknown"
	// Waiting: the only safe versions are still inside the cooldown.
	Waiting Status = "waiting"
	// NoFix: the advisories name no fixed version above the installed one.
	NoFix Status = "no_fix"
	// CommitsOnly: the advisories name commits that fix the source code,
	// but no released version.
	CommitsOnly Status = "commits_only"
	// NoneUsable: fixed versions exist, and every one was rejected.
	NoneUsable Status = "none_usable"
	// DataIncomplete: the database lacks a part of the advisories of the
	// ecosystem, so a version could be affected or malicious without it
	// being known.
	DataIncomplete Status = "advisory_data_incomplete"
	// Undecided: the versions of the package cannot be ordered.
	Undecided Status = "undecided"
	// OtherSource: the file takes the package from git, a local path or a
	// source that cannot be read. The version number of such a copy does not
	// tell whether it contains a fix, so none is suggested.
	OtherSource Status = "other_source"
	// Malicious: the installed version is malicious. An upgrade does not
	// repair that; the guidance for malicious packages applies.
	Malicious Status = "malicious"
)

// Rejection says why a candidate is not the target.
type Rejection string

// Rejections.
const (
	// RejectAffected: an advisory affects the version too.
	RejectAffected Rejection = "affected"
	// RejectMalicious: an advisory calls the version malicious.
	RejectMalicious Rejection = "malicious"
	// RejectUndetermined: an advisory could not be evaluated for it.
	RejectUndetermined Rejection = "undetermined"
	// RejectCooldown: published less than the minimum release age ago.
	RejectCooldown Rejection = "release_cooldown"
	// RejectNotListed: the release index lists the versions of the registry
	// and this one is not among them.
	RejectNotListed Rejection = "not_listed"
	// RejectYanked: the publisher withdrew the version.
	RejectYanked Rejection = "yanked"
	// RejectAgeUnknown: the age is unknown, and a higher version is known to
	// have passed the cooldown.
	RejectAgeUnknown Rejection = "age_unknown"
	// RejectPrerelease: a pre-release, while a release is installed.
	RejectPrerelease Rejection = "prerelease"
	// RejectOtherModule: a Go version of another major version, which is
	// published under another module path.
	RejectOtherModule Rejection = "other_module"
)

// Rejected is a candidate that was passed over.
type Rejected struct {
	Version string
	Reason  Rejection
	// Advisories are the advisories behind [RejectAffected],
	// [RejectMalicious] and [RejectUndetermined].
	Advisories []domain.AdvisoryID
	// Published is set for [RejectCooldown].
	Published time.Time
}

// Change is the most significant part of the version that an upgrade
// changes. It is a hint: compatibility is never checked.
type Change string

// Changes. The empty value means that it is not known.
const (
	ChangeMajor Change = "major"
	ChangeMinor Change = "minor"
	ChangePatch Change = "patch"
)

// Advice is the suggestion for one package version in one file.
type Advice struct {
	Package domain.Package
	// Location is the file that contains the package.
	Location domain.Location
	Status   Status
	// MinimumSafe is the lowest candidate that no advisory affects and that
	// is not known to be missing or yanked, in the form the package manager
	// uses; empty when there is none.
	MinimumSafe string
	// Target is the version to upgrade to, set for [Recommended] and
	// [AgeUnknown]. It is above MinimumSafe when that one did not pass the
	// cooldown.
	Target string
	Change Change
	// Age is the release age check of the target. Its status is empty when
	// there is no target or the cooldown is turned off.
	Age cooldown.Check
	// Existence says whether the registry has the target, and whether it was
	// yanked, as far as the release index knows. It is the zero value when there is no target.
	Existence releaseindex.Existence
	// AvailableAfter is when the first safe version leaves the cooldown,
	// set for [Waiting].
	AvailableAfter time.Time
	// Rejected lists the candidates below the target, or all candidates
	// when there is no target, in ascending order.
	Rejected []Rejected
	// Advisories and Findings are the advisories and findings that the
	// upgrade settles, or that are open when there is no target.
	Advisories []domain.AdvisoryID
	Findings   []domain.FindingID

	// Relationship, Manager, Command, Notes and NoCommand are set by
	// [Advice.SetCommand].

	// Relationship is that of the package in the file at Location. The one
	// in Package is for all files of the scan together.
	Relationship domain.Relationship
	Manager      Manager
	// Command is ready to be pasted into a shell in the directory of the
	// file; empty when NoCommand says why there is none.
	Command   string
	Notes     []Note
	NoCommand NoCommand
	// IntroducedBy lists the direct dependencies of the file that bring in
	// a transitive package, as "name@version".
	IntroducedBy []string
}

// Options configures [Plan].
type Options struct {
	// CheckAge applies the release cooldown to a version; nil means that it
	// is turned off.
	CheckAge func(ctx context.Context, p domain.Package) (cooldown.Check, error)
	// Find looks a version up in the release index; nil means that there is
	// none.
	Find func(ctx context.Context, eco domain.Ecosystem, name, version string) (releaseindex.Existence, error)
	// MinAge is the release cooldown.
	MinAge time.Duration
	// Incomplete reports whether the database lacks advisories of an
	// ecosystem; nil means that it has them all.
	Incomplete func(domain.Ecosystem) bool
	// Sources judges where packages come from, as for matching.
	Sources *lockintegrity.Sources
}

// Plan returns the advice for every package version that has a vulnerability
// or malware finding in m, one per file, in the order of the findings.
func Plan(ctx context.Context, src matching.Source, m *matching.Result, opts Options) ([]Advice, error) {
	type group struct {
		pkg      *domain.Package
		findings []*domain.Finding
	}
	groups := map[string]*group{}
	var keys []string
	for i := range m.Findings {
		f := &m.Findings[i]
		if f.Package == nil || f.AdvisoryID == "" {
			continue
		}
		k := f.Package.Key()
		if groups[k] == nil {
			groups[k] = &group{pkg: f.Package}
			keys = append(keys, k)
		}
		groups[k].findings = append(groups[k].findings, f)
	}
	var out []Advice
	for _, k := range keys {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		g := groups[k]
		base := Advice{Package: *g.pkg, Status: Malicious}
		// chosen has the advice for the files that use the public registry,
		// and for those that use another one.
		chosen := map[bool]Advice{}
		var advs []*domain.Advisory
		switch {
		case slices.ContainsFunc(g.findings, func(f *domain.Finding) bool { return f.Kind == domain.FindingMalicious }):
		case opts.Incomplete != nil && opts.Incomplete(g.pkg.Ecosystem):
			base.Status = DataIncomplete
		default:
			base.Status = ""
			var err error
			if advs, err = src.AdvisoriesByPackage(ctx, g.pkg.Ecosystem, g.pkg.Name); err != nil {
				return nil, fmt.Errorf("look up %s: %w", k, err)
			}
		}
		for _, f := range g.findings {
			i := slices.IndexFunc(out, func(a Advice) bool {
				return a.Location.Path == f.Location.Path && a.Package.Key() == k
			})
			if i < 0 {
				a := base
				path := f.Location.Path
				switch {
				case a.Status != Malicious && ownCopy(opts.Sources, g.pkg, path):
					a.Status = OtherSource
				case a.Status == "":
					other := foreign(opts.Sources, g.pkg, path)
					c, ok := chosen[other]
					if !ok {
						c = base
						if err := c.choose(ctx, advs, inFile(g.pkg, path), other, opts); err != nil {
							return nil, err
						}
						chosen[other] = c
					}
					a = c
					a.Rejected = slices.Clone(c.Rejected)
				}
				a.Location = f.Location
				out = append(out, a)
				i = len(out) - 1
			}
			out[i].Findings = append(out[i].Findings, f.ID)
			out[i].Advisories = append(out[i].Advisories, f.AdvisoryID)
		}
	}
	for i := range out {
		out[i].Advisories = domain.SortAdvisoryIDs(out[i].Advisories)
	}
	return out, nil
}

// OtherRegistry is the reason of an unknown [Advice.Existence] when the file
// takes the package from another registry than the one the index describes.
const OtherRegistry = releaseindex.Reason(cooldown.OtherRegistry)

// foreign reports whether the file at path takes p from somewhere else than
// the public registry.
func foreign(sources *lockintegrity.Sources, p *domain.Package, path string) bool {
	return slices.ContainsFunc(matching.ForeignSources(sources, p), func(s matching.ForeignSource) bool { return s.Location.Path == path })
}

// inFile returns p as the file at path alone has it, so that a check of its
// source does not see those of the other files.
func inFile(p *domain.Package, path string) domain.Package {
	out := *p
	out.Locations, out.Origins = nil, nil
	for _, l := range p.Locations {
		if l.Path == path {
			out.Locations = append(out.Locations, l)
		}
	}
	for _, o := range p.Origins {
		if o.Location.Path == path {
			out.Origins = append(out.Origins, o)
		}
	}
	return out
}

// find looks a candidate up in the release index. other is set when it comes
// from another registry than the public one.
func find(ctx context.Context, p *domain.Package, other bool, opts Options) (releaseindex.Existence, error) {
	switch {
	case other:
		return releaseindex.NothingKnown(OtherRegistry), nil
	case p.Ecosystem == domain.EcosystemGo && goRelease(p.Name):
		return releaseindex.NothingKnown(releaseindex.OutOfScope), nil
	case opts.Find == nil:
		return releaseindex.NothingKnown(releaseindex.NoIndex), nil
	}
	e, err := opts.Find(ctx, p.Ecosystem, p.Name, p.Version)
	if err != nil {
		return e, fmt.Errorf("look up release %s: %w", p.Key(), err)
	}
	return e, nil
}

// ownCopy reports whether the file at path takes p from a source whose
// version numbers are not those of the registry. Another registry is often a
// proxy that keeps them.
func ownCopy(sources *lockintegrity.Sources, p *domain.Package, path string) bool {
	return slices.ContainsFunc(matching.ForeignSources(sources, p), func(s matching.ForeignSource) bool {
		return s.Location.Path == path && s.Kind != lockintegrity.SourceOtherHost
	})
}

// choose sets the status, the target and what led to them. installed is the
// package as the file of the advice has it, and other as for [find].
func (a *Advice) choose(ctx context.Context, advs []*domain.Advisory, installed domain.Package, other bool, opts Options) error {
	cands, commits, ok := candidates(advs, &a.Package)
	switch {
	case !ok:
		a.Status = Undecided
		return nil
	case len(cands) == 0 && commits:
		a.Status = CommitsOnly
		return nil
	case len(cands) == 0:
		a.Status = NoFix
		return nil
	}
	a.Status = NoneUsable
	// held is the lowest safe version whose age is unknown, with the number
	// of candidates rejected before it.
	var held *cooldown.Check
	var heldExistence releaseindex.Existence
	heldRejected := 0
versions:
	for _, v := range cands {
		p := withVersion(&installed, v)
		if r, ok := reject(advs, &a.Package, &p); ok {
			a.Rejected = append(a.Rejected, r)
			continue
		}
		ex, err := find(ctx, &p, other, opts)
		if err != nil {
			return err
		}
		if ex.Presence == releaseindex.Absent {
			a.Rejected = append(a.Rejected, Rejected{Version: p.Version, Reason: RejectNotListed})
			continue
		}
		if ex.Yanked == releaseindex.Yanked {
			a.Rejected = append(a.Rejected, Rejected{Version: p.Version, Reason: RejectYanked})
			continue
		}
		if a.MinimumSafe == "" {
			a.MinimumSafe = p.Version
		}
		if opts.CheckAge == nil {
			a.setTarget(AgeUnknown, cooldown.Check{Version: p.Version}, ex)
			return nil
		}
		c, err := opts.CheckAge(ctx, p)
		if err != nil {
			return err
		}
		switch {
		case c.Status == cooldown.Older:
			a.setTarget(Recommended, c, ex)
			return nil
		case c.Status == cooldown.Violation:
			a.Rejected = append(a.Rejected, Rejected{Version: p.Version, Reason: RejectCooldown, Published: c.Published})
			if end := c.Published.Add(opts.MinAge); a.AvailableAfter.IsZero() || end.Before(a.AvailableAfter) {
				a.AvailableAfter = end
			}
		case c.Reason == cooldown.NotListed:
			a.Rejected = append(a.Rejected, Rejected{Version: p.Version, Reason: RejectNotListed})
		default:
			if held == nil {
				held, heldExistence, heldRejected = &c, ex, len(a.Rejected)
			}
			switch c.Reason {
			case cooldown.NoIndex, cooldown.OtherRegistry, cooldown.NotARelease,
				cooldown.InternalPackage, cooldown.RegistryNotRecorded, cooldown.LookupFailed, cooldown.LookupLimit:
				break versions // the same for every version
			}
			a.Rejected = append(a.Rejected, Rejected{Version: p.Version, Reason: RejectAgeUnknown})
		}
	}
	if held != nil {
		a.Rejected = a.Rejected[:heldRejected]
		a.setTarget(AgeUnknown, *held, heldExistence)
		return nil
	}
	if !a.AvailableAfter.IsZero() {
		a.Status = Waiting
	}
	return nil
}

func (a *Advice) setTarget(s Status, c cooldown.Check, ex releaseindex.Existence) {
	a.Status, a.Target, a.Age, a.Existence = s, c.Version, c, ex
	a.AvailableAfter = time.Time{}
	a.Change = change(a.Package.Ecosystem, a.Package.Version, a.Target)
}

// candidates returns the published fixed versions above the installed one
// in ascending order, and whether a fixing commit is published. ok is false
// when versions of the ecosystem, or the installed one, cannot be ordered.
func candidates(advs []*domain.Advisory, p *domain.Package) (out []string, commits, ok bool) {
	cmp, err := version.ForEcosystem(p.Ecosystem)
	if err != nil {
		return nil, false, false
	}
	if _, err := cmp.Compare(p.Version, p.Version); err != nil { //nolint:gocritic // tests whether the version is valid
		return nil, false, false
	}
	for _, adv := range advs {
		if adv.IsWithdrawn() {
			continue
		}
		for i := range adv.Affected {
			af := &adv.Affected[i]
			if !matching.Applies(af, p) {
				continue
			}
			commits = commits || len(af.FixCommits()) > 0
			for _, v := range af.FixedVersions() {
				// A fixed version that is not a version of the ecosystem
				// cannot be installed.
				if c, err := cmp.Compare(v, p.Version); err != nil || c <= 0 {
					continue
				}
				if !slices.ContainsFunc(out, func(o string) bool { c, err := cmp.Compare(o, v); return err == nil && c == 0 }) {
					out = append(out, v)
				}
			}
		}
	}
	slices.SortFunc(out, func(x, y string) int {
		c, _ := cmp.Compare(x, y) // both were compared above
		return c
	})
	return out, commits, true
}

// withVersion returns p at version v, in the form its package manager uses.
func withVersion(p *domain.Package, v string) domain.Package {
	if p.Ecosystem == domain.EcosystemGo && !goRelease(p.Name) {
		// Advisories write module versions without "v" and
		// "+incompatible".
		if c, err := golang.Canonical(v); err == nil {
			v = c
			if strings.HasSuffix(p.Version, "+incompatible") && !strings.HasSuffix(v, "+incompatible") {
				v += "+incompatible"
			}
		}
	}
	out := *p
	out.Version = v
	out.PURL.Version = v
	return out
}

// goRelease reports whether name is a part of the Go release itself.
func goRelease(name string) bool { return name == osvrange.GoStdlib || name == osvrange.GoToolchain }

// reject reports whether candidate p cannot replace the installed version.
func reject(advs []*domain.Advisory, installed, p *domain.Package) (Rejected, bool) {
	r := Rejected{Version: p.Version}
	if p.Ecosystem == domain.EcosystemGo && !goRelease(p.Name) {
		_, major, ok := module.SplitPathVersion(p.Name)
		if !ok || module.CheckPathMajor(p.Version, major) != nil {
			r.Reason = RejectOtherModule
			return r, true
		}
	}
	v := matching.Judge(advs, p)
	switch {
	case len(v.Malicious) > 0:
		r.Reason, r.Advisories = RejectMalicious, v.Malicious
	case len(v.Affected) > 0:
		r.Reason, r.Advisories = RejectAffected, v.Affected
	case len(v.Undetermined) > 0:
		r.Reason, r.Advisories = RejectUndetermined, v.Undetermined
	case prerelease(p.Ecosystem, p.Version) && !prerelease(p.Ecosystem, installed.Version):
		r.Reason = RejectPrerelease
	default:
		return r, false
	}
	return r, true
}

// prerelease reports whether v is a pre-release. Go pseudo-versions are
// not: many modules are never tagged.
func prerelease(eco domain.Ecosystem, v string) bool {
	switch eco {
	case domain.EcosystemPyPI:
		p, err := pep440.Parse(v)
		return err == nil && p.IsPrerelease()
	case domain.EcosystemGo:
		c, err := golang.Canonical(v)
		return err == nil && modsemver.Prerelease(c) != "" && !golang.IsPseudoVersion(c)
	}
	p, err := semver.Parse(strings.TrimPrefix(v, "v"))
	return err == nil && len(p.Prerelease) > 0
}

// change compares the release numbers of two versions.
func change(eco domain.Ecosystem, from, to string) Change {
	x, y := release(eco, from), release(eco, to)
	if x == nil || y == nil {
		return ""
	}
	for i, c := range []Change{ChangeMajor, ChangeMinor} {
		if x[i] != y[i] {
			return c
		}
	}
	return ChangePatch
}

// release returns the epoch with the major number, and the minor number of
// a version; nil when it cannot be parsed.
func release(eco domain.Ecosystem, v string) []string {
	if eco == domain.EcosystemPyPI {
		p, err := pep440.Parse(v)
		if err != nil {
			return nil
		}
		r := append(p.Release(), "0")
		return []string{p.Epoch() + "!" + r[0], r[1]}
	}
	if eco == domain.EcosystemGitHubActions {
		// Advisories shorten versions: "3" is 3.0.0.
		v = strings.TrimPrefix(strings.TrimPrefix(v, "refs/tags/"), "v")
		if n := strings.Count(v, "."); n < 2 && !strings.ContainsAny(v, "-+") {
			v += strings.Repeat(".0", 2-n)
		}
	}
	p, err := semver.Parse(strings.TrimPrefix(v, "v"))
	if err != nil {
		return nil
	}
	return []string{fmt.Sprint(p.Major), fmt.Sprint(p.Minor)}
}

// introducers returns the direct dependencies of the file at path that lead
// to the package key, as "name@version" in graph order. Only packages of the
// same file are followed, because the graph merges the edges of all files.
func introducers(g *graph.Graph, key, path string) []string {
	in := func(n *graph.Node) bool {
		return slices.ContainsFunc(n.Package.Locations, func(l domain.Location) bool { return l.Path == path })
	}
	seen := map[string]bool{key: true}
	queue := []string{key}
	var roots []string
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		for _, d := range g.Dependents(k) {
			n, ok := g.Node(d)
			if seen[d] || !ok || !in(&n) {
				continue
			}
			seen[d] = true
			if g.FileRelationship(d, path) == domain.RelationshipDirect {
				roots = append(roots, d)
			}
			queue = append(queue, d)
		}
	}
	slices.Sort(roots)
	out := make([]string, len(roots))
	for i, k := range roots {
		n, _ := g.Node(k)
		out[i] = n.Package.Name + "@" + n.Package.Version
	}
	return out
}
