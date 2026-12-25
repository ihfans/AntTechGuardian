// SPDX-License-Identifier: AGPL-3.0-or-later

package lockintegrity

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/pkgpattern"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// Rules for package names that a project declares as internal. In a
// dependency confusion attack somebody publishes such a name to a public
// registry and waits for a package manager to prefer it.
const (
	// RulePublic: the file takes an internal package from a public
	// registry.
	RulePublic = "AG-DEPCONF-001"
	// RuleSearched: the file lets the package manager look for an internal
	// package in a public registry as well as in another one.
	RuleSearched = "AG-DEPCONF-002"
)

// ConfusionModel names the fixed levels of these rules in
// [domain.Risk.Model].
const ConfusionModel = "dependency-confusion/v1"

// confusionSource names these rules in evidence.
const confusionSource = "dependency-confusion"

// Issues of these rules.
const (
	issuePublic   = "public_registry"
	issueSearched = "public_registry_searched"
	issueImplied  = "default_index_searched"
)

// IssueMirror is the "issue" of evidence for a registry that is public because
// the configuration declares it as a mirror; see [Mirrors].
const IssueMirror = "public_mirror"

// Reasons why the registry of an internal package is not known, besides
// [GapNotRecorded], [GapBundled] and [GapEnvironment].
const (
	// GapManifest: the file states what is wanted, not which registry is
	// asked for it.
	GapManifest = "manifest"
	// GapNotConfigured: the registry is neither a known public one nor
	// listed in the configuration.
	GapNotConfigured = "registry_not_configured"
	// GapUnreadable: the source cannot be read with certainty.
	GapUnreadable = "source_unreadable"
)

// publicRegistries are the registries where anybody can publish, and
// well-known public mirrors of them. They are public whatever the project
// configures.
var publicRegistries = map[domain.Ecosystem][]registryurl.URL{
	domain.EcosystemNPM: {
		{Host: "registry.npmjs.org"},
		{Host: "registry.npmjs.com"},
		{Host: "registry.yarnpkg.com"},
		{Host: "registry.npmmirror.com"},
		{Host: "registry.npm.taobao.org"},
	},
	domain.EcosystemPyPI: {
		{Host: "pypi.org"},
		{Host: "files.pythonhosted.org"},
		{Host: "pypi.python.org"},
		{Host: "test.pypi.org"},
		{Host: "test-files.pythonhosted.org"},
		{Host: "pypi.tuna.tsinghua.edu.cn"},
		{Host: "mirrors.aliyun.com", Path: "/pypi"},
	},
	domain.EcosystemCratesIO: {
		{Host: "github.com", Path: "/rust-lang/crates.io-index"},
		{Host: "github.com", Path: "/rust-lang/crates.io-index.git"},
		{Host: "index.crates.io"},
		{Host: "crates.io"},
		{Host: "static.crates.io"},
	},
}

// pipDefaultIndex is searched by pip when a file declares no main index.
const pipDefaultIndex = "https://pypi.org/simple"

// maxSearched bounds the registries listed in one evidence item.
const maxSearched = 10

// ConfusionInput is what [CheckConfusion] examines.
type ConfusionInput struct {
	Input
	// Internal holds the declared names.
	Internal []pkgpattern.Pattern
}

// InternalPattern is a declared pattern and how many distinct package names
// of the scan it covers.
type InternalPattern struct {
	Pattern pkgpattern.Pattern
	Names   int
}

// ConfusionGap is a record of an internal package whose registry is not
// known. It is neither a finding nor a pass.
type ConfusionGap struct {
	Location domain.Location
	Name     string
	// Version is empty when it is not known.
	Version string
	Reason  string
}

// ConfusionResult is the outcome of [CheckConfusion]. Every examined record
// is reported by a finding or a gap or counted in Private or Other.
type ConfusionResult struct {
	Patterns []InternalPattern
	// Findings are ordered by [domain.SortFindings].
	Findings []domain.Finding
	Gaps     []ConfusionGap
	// Records counts the entries of internal packages.
	Records int
	// Private counts the entries from a configured registry that is not
	// known to be public.
	Private int
	// Other counts the entries that do not come from a registry: git
	// repositories and local files.
	Other int
}

// verdict is what is known about the registry of one record.
type verdict int

const (
	verdictGap verdict = iota
	verdictPrivate
	verdictOther
	verdictPublic
	verdictSearched
)

// judgement is the verdict on one record.
type judgement struct {
	verdict verdict
	reason  string            // of a gap
	facts   map[string]string // of a finding
}

func unknownRegistry(reason string) judgement { return judgement{verdict: verdictGap, reason: reason} }

func publicRegistry(u registryurl.URL) judgement {
	return judgement{verdict: verdictPublic, facts: map[string]string{"issue": issuePublic, "source": u.String(), "host": u.HostPort()}}
}

// CheckConfusion reports the packages with a declared internal name that a
// file takes from a public registry. now is recorded as the evaluation
// time.
func CheckConfusion(in ConfusionInput, now time.Time) (*ConfusionResult, error) {
	c := &confusion{
		checker:  checker{in: in.Input, now: now.UTC(), findings: map[string]*domain.Finding{}},
		patterns: map[domain.Ecosystem][]int{}, internal: in.Internal, matched: map[string]int{},
		names: make([]int, len(in.Internal)), refs: indexesByFile(in.Registries), asked: map[string][]string{},
	}
	for i := range in.Requirements {
		if r := &in.Requirements[i]; r.Resolved() {
			key := askedKey(r.Location.Path, r.Package)
			if regs, ok := c.asked[key]; ok {
				c.asked[key] = domain.MergeRegistries(regs, r.Registries)
			} else {
				c.asked[key] = r.Registries
			}
		}
	}
	for i, p := range in.Internal {
		c.patterns[p.Ecosystem()] = append(c.patterns[p.Ecosystem()], i)
	}
	for i := range in.Packages {
		p := &in.Packages[i]
		pat := c.match(p.Ecosystem, p.Name)
		if pat < 0 {
			continue
		}
		for j := range p.Origins {
			o := &p.Origins[j]
			version := p.Version
			if p.Unresolved {
				version = ""
			}
			s := subject{eco: p.Ecosystem, loc: o.Location, pkg: p, name: p.Name}
			c.record(s, version, pat, c.origin(p, o))
		}
	}
	for i := range in.Requirements {
		r := &in.Requirements[i]
		if r.Resolved() || r.Name == "" {
			continue // resolved ones are packages
		}
		pat := c.match(r.Ecosystem, r.Name)
		if pat < 0 {
			continue
		}
		s := subject{eco: r.Ecosystem, loc: r.Location, name: pkgpattern.Normalize(r.Ecosystem, r.Name)}
		c.record(s, "", pat, c.requirement(r))
	}
	return c.result()
}

type confusion struct {
	checker
	internal []pkgpattern.Pattern
	patterns map[domain.Ecosystem][]int // indexes into internal
	matched  map[string]int             // ecosystem and name to pattern, -1 for none
	names    []int                      // distinct names per pattern
	refs     map[string][]domain.RegistryRef
	asked    map[string][]string // registries that a manifest names for a pinned package, by askedKey
	res      ConfusionResult
}

func fileKey(e domain.Ecosystem, file string) string { return string(e) + "\x00" + file }

func askedKey(file, pkg string) string { return file + "\x00" + pkg }

// match returns the index of the most specific pattern that covers a name,
// or -1.
func (c *confusion) match(e domain.Ecosystem, name string) int {
	idx := c.patterns[e]
	if len(idx) == 0 {
		return -1
	}
	name = pkgpattern.Normalize(e, name)
	key := string(e) + "\x00" + name
	if best, ok := c.matched[key]; ok {
		return best
	}
	best := -1
	for _, i := range idx {
		if !c.internal[i].MatchNormalized(name) {
			continue
		}
		c.names[i]++
		if best < 0 || len(c.internal[i].String()) > len(c.internal[best].String()) {
			best = i
		}
	}
	c.matched[key] = best
	return best
}

// record files the judgement on one record.
func (c *confusion) record(s subject, version string, pat int, o judgement) {
	c.res.Records++
	rule := RulePublic
	switch o.verdict {
	case verdictPrivate:
		c.res.Private++
		return
	case verdictOther:
		c.res.Other++
		return
	case verdictGap:
		name := s.name
		if s.pkg != nil {
			name = s.pkg.Name
		}
		c.res.Gaps = append(c.res.Gaps, ConfusionGap{Location: s.loc, Name: name, Version: version, Reason: o.reason})
		return
	case verdictSearched:
		rule = RuleSearched
	}
	o.facts["name"] = s.name
	o.facts["pattern"] = c.internal[pat].String()
	// The public registry is not part of the identity: which of its hosts a
	// file names does not make another finding.
	what := ""
	if s.pkg == nil {
		what = "requirement"
	}
	c.add(s, rule, domain.RiskHigh, what, o.facts)
}

// registryURL judges the URL of a registry or of a package file.
func (c *confusion) registryURL(e domain.Ecosystem, u registryurl.URL) judgement {
	if within(u, publicRegistries[e]) {
		return publicRegistry(u)
	}
	// What the public registry has can be installed from its mirrors, so an
	// internal name must not come from there either.
	if _, ok := c.in.Mirrors.find(e, u); ok {
		j := publicRegistry(u)
		j.facts["issue"] = IssueMirror
		return j
	}
	if within(u, c.in.Allowed[e]) {
		return judgement{verdict: verdictPrivate}
	}
	return unknownRegistry(GapNotConfigured)
}

// registryText judges the registry URL a file names.
func (c *confusion) registryText(e domain.Ecosystem, raw string) judgement {
	raw = envUserRe.ReplaceAllString(raw, "$1")
	switch {
	case strings.Contains(raw, "$"):
		return unknownRegistry(GapEnvironment)
	case localRe.MatchString(raw) || !strings.Contains(raw, ":") && !strings.HasPrefix(raw, "//"):
		return judgement{verdict: verdictOther}
	}
	u, err := registryurl.Parse(raw)
	if err != nil {
		return unknownRegistry(GapUnreadable)
	}
	return c.registryURL(e, u)
}

func (c *confusion) source(e domain.Ecosystem, src source) judgement {
	switch src.kind {
	case sourceNone, sourceImplied:
		return unknownRegistry(GapNotRecorded)
	case sourceURL:
		return c.registryURL(e, src.url)
	case sourceGit, sourceLocal:
		return judgement{verdict: verdictOther}
	}
	return unknownRegistry(GapUnreadable)
}

// origin judges one record of a package.
func (c *confusion) origin(p *domain.Package, o *domain.Origin) judgement {
	f := formatOf(p.Ecosystem, o.Location.Path)
	switch f {
	case formatNone:
		return c.manifest(p.Ecosystem, c.asked[askedKey(o.Location.Path, p.Key())])
	case formatCargo:
		for _, prefix := range []string{"registry+", "sparse+"} {
			if raw, ok := strings.CutPrefix(o.Resolved, prefix); ok {
				return c.registryText(p.Ecosystem, raw)
			}
		}
		if o.Resolved == "" {
			return judgement{verdict: verdictOther} // a crate of the workspace
		}
		return c.source(p.Ecosystem, classify(o.Resolved, "", o.VCS))
	case formatPython, formatPixi, formatPipfile, formatRequirements:
		return c.python(p.Ecosystem, o)
	}
	if o.Bundled && o.Resolved == "" {
		return unknownRegistry(GapBundled)
	}
	name := ""
	if f == formatYarn1 && strings.HasPrefix(o.Resolved, p.Name+"@") {
		name = p.Name // a Yarn 2 locator
	}
	return c.source(p.Ecosystem, classify(o.Resolved, name, o.VCS))
}

// python judges a record of a Python lockfile or requirements file.
func (c *confusion) python(e domain.Ecosystem, o *domain.Origin) judgement {
	if o.Resolved != "" {
		return c.source(e, classify(o.Resolved, "", o.VCS))
	}
	// The file URLs count too: a private index can pass on the files of the
	// public one.
	all := []judgement{}
	for _, a := range o.Artifacts {
		if a.URL != "" {
			all = append(all, c.source(e, classify(a.URL, "", false)))
		}
	}
	reg := cmp.Or(o.Registry, o.Index)
	if reg != "" {
		all = append([]judgement{c.registryText(e, reg)}, all...)
	}
	for _, r := range all {
		if r.verdict == verdictPublic {
			return r
		}
	}
	if reg == "" && len(all) == 0 {
		return c.declared(e, o.Location.Path)
	}
	// The index decides where a name is looked up; without one, a single
	// file of unknown origin leaves the question open.
	if reg == "" {
		for _, r := range all {
			if r.verdict == verdictGap {
				return r
			}
		}
	}
	return all[0]
}

// declared judges a package by the registries its file declares for all
// packages. Package managers ask every one of them, or did so in some
// versions, so one public registry is enough.
func (c *confusion) declared(e domain.Ecosystem, file string) judgement {
	refs := c.refs[fileKey(e, file)]
	if len(refs) == 0 {
		return unknownRegistry(GapNotRecorded)
	}
	return c.searched(e, refs)
}

// manifest judges a dependency by the registries that a manifest names for
// it. One public registry among them is enough, as for the indexes of a file.
func (c *confusion) manifest(e domain.Ecosystem, urls []string) judgement {
	refs := make([]domain.RegistryRef, 0, len(urls))
	for _, u := range urls {
		if u != "" {
			refs = append(refs, domain.RegistryRef{Ecosystem: e, Kind: domain.RegistryIndex, URL: u})
		}
	}
	if len(refs) == 0 {
		return unknownRegistry(GapManifest)
	}
	j := c.searched(e, refs)
	if len(refs) < len(urls) && j.verdict != verdictPublic && j.verdict != verdictSearched {
		return unknownRegistry(GapManifest)
	}
	return j
}

// searched judges a package that can come from any of the given registries.
func (c *confusion) searched(e domain.Ecosystem, refs []domain.RegistryRef) judgement {
	var (
		public, gap *judgement
		private     bool
		others      bool
		mainIndex   bool
		searched    []string
	)
	for _, r := range refs {
		mainIndex = mainIndex || r.Kind == domain.RegistryIndex
		o := c.registryText(e, r.URL)
		if u, err := registryurl.Parse(envUserRe.ReplaceAllString(r.URL, "$1")); err == nil && !strings.Contains(u.String(), "$") {
			searched = append(searched, u.String())
		}
		switch {
		case o.verdict == verdictPublic && public == nil:
			public = &o
		case o.verdict == verdictGap && gap == nil:
			gap = &o
		case o.verdict == verdictPrivate:
			private = true
		}
		others = others || o.verdict != verdictPublic
	}
	implied := !mainIndex && public == nil
	if implied {
		public = &judgement{verdict: verdictPublic, facts: map[string]string{"source": pipDefaultIndex, "host": "pypi.org"}}
		searched = append(searched, pipDefaultIndex)
	}
	switch {
	case public == nil && gap != nil:
		return *gap
	case public == nil && !private:
		return judgement{verdict: verdictOther} // local directories only
	case public == nil:
		return judgement{verdict: verdictPrivate}
	case !others:
		return *public
	}
	slices.Sort(searched)
	searched = slices.Compact(searched)
	if n := len(searched); n > maxSearched {
		searched = append(searched[:maxSearched:maxSearched], "...")
	}
	public.verdict = verdictSearched
	public.facts["issue"] = issueSearched
	if implied {
		public.facts["issue"] = issueImplied
	}
	public.facts["searched"] = strings.Join(searched, ", ")
	return *public
}

// requirement judges a declared dependency without a known version.
func (c *confusion) requirement(r *domain.Requirement) judgement {
	switch r.Kind {
	case domain.RequirementPath, domain.RequirementVCS:
		return judgement{verdict: verdictOther}
	case domain.RequirementURL:
		return c.source(r.Ecosystem, classify(r.Source, "", false))
	}
	if formatOf(r.Ecosystem, r.Location.Path) != formatRequirements {
		return c.manifest(r.Ecosystem, r.Registries)
	}
	return c.declared(r.Ecosystem, r.Location.Path)
}

func (c *confusion) result() (*ConfusionResult, error) {
	for _, f := range c.findings {
		f.Risk.Model = ConfusionModel
		for i := range f.Evidence {
			f.Evidence[i].Source = confusionSource
		}
	}
	base, err := c.checker.result()
	if err != nil {
		return nil, err
	}
	c.res.Findings = base.Findings
	for i, p := range c.internal {
		c.res.Patterns = append(c.res.Patterns, InternalPattern{Pattern: p, Names: c.names[i]})
	}
	slices.SortFunc(c.res.Gaps, func(a, b ConfusionGap) int {
		return cmp.Or(
			strings.Compare(a.Location.Path, b.Location.Path), cmp.Compare(a.Location.Line, b.Location.Line),
			strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version), strings.Compare(a.Reason, b.Reason),
		)
	})
	return &c.res, nil
}
