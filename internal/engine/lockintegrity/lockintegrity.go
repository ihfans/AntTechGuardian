// SPDX-License-Identifier: AGPL-3.0-or-later

// Package lockintegrity checks what lockfiles record about the source and
// the integrity of packages.
//
// A lockfile is reviewed less carefully than the manifest next to it, yet it
// decides what is installed. "Lockfile injection" changes an entry so that a
// known name and version is downloaded from somewhere else. The rules of
// this package report entries whose source is not a configured registry,
// is not encrypted, does not match the package it is recorded for, or has
// no hash although the format records one.
//
// The checks read the files only and never use the network. What a format
// does not record is returned as [Gap], never counted as passed.
package lockintegrity

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// Rule identifiers. They are stable and part of the report format.
const (
	// RuleHost: a package file is downloaded from a host that is not a
	// configured registry, or from a source that cannot be read with
	// certainty.
	RuleHost = "AG-LOCK-001"
	// RuleGit: a package is installed from a version control repository.
	RuleGit = "AG-LOCK-002"
	// RuleInsecure: a package is fetched without encryption or without
	// verifying the server.
	RuleInsecure = "AG-LOCK-003"
	// RuleHash: the entry has no usable integrity hash although the format
	// records one for this kind of source.
	RuleHash = "AG-LOCK-004"
	// RuleRegistry: the file names a registry that is not configured.
	RuleRegistry = "AG-LOCK-005"
	// RuleIdentity: the URL or file name belongs to another package or
	// version than the entry it is recorded for.
	RuleIdentity = "AG-LOCK-006"
)

// Rules lists every rule in order.
var Rules = []string{RuleHost, RuleGit, RuleInsecure, RuleHash, RuleRegistry, RuleIdentity}

// Model names the fixed rule levels in [domain.Risk.Model].
const Model = "lockfile-integrity/v1"

// source names this package in evidence.
const evidenceSource = "lockfile-integrity"

// Issues that no other constant covers.
const (
	issueNotRegistry   = "host_not_a_registry"
	issueNotConfigured = "registry_not_configured"
	issueVCS           = "version_control_source"
	issueNoTLSCheck    = "tls_verification_disabled"
	issueNoHash        = "hash_missing"
	issueBadHash       = "hash_not_usable"
	issueOtherPackage  = "different_package"
	// IssueAlias: a package is installed under a name for which a
	// declaration asks for another package.
	IssueAlias = "undeclared_alias"
	// IssueUnhashedFile: one finding for a file without most of its hashes.
	IssueUnhashedFile = "file_without_hashes"
)

// Checks a [Gap] can name.
const (
	// CheckHost: whether the package comes from a configured registry.
	CheckHost = "host"
	// CheckHash: whether the package has an integrity hash.
	CheckHash = "integrity"
	// CheckIdentity: whether the URL belongs to the package.
	CheckIdentity = "identity"
	// CheckAll: none of the checks ran.
	CheckAll = "all"
)

// Reasons why a check could not be made.
const (
	// GapNotRecorded: the format, or this entry, does not record the
	// value.
	GapNotRecorded = "not_recorded"
	// GapPlatform: Yarn records no checksum for packages of other
	// platforms that it did not download.
	GapPlatform = "platform_specific"
	// GapBundled: the package ships inside another package.
	GapBundled = "bundled"
	// GapLocal: the source is a file on the machine.
	GapLocal = "local_file"
	// GapURLShape: the registry uses URLs that do not name the package.
	GapURLShape = "url_shape_unknown"
	// GapAlias: the package is installed under another name, and only the
	// lockfile says so. Published packages declare such aliases too.
	GapAlias = "alias_not_confirmed"
	// GapEnvironment: the registry URL depends on an environment variable.
	GapEnvironment = "environment_variable"
	// GapFormat: the file is not a lockfile these checks support.
	GapFormat = "format_not_covered"
)

// Gap counts the packages of one file for which one check could not be
// made.
type Gap struct {
	Path     string
	Check    string
	Reason   string
	Packages int
}

// OpenAlias is a package that is installed under another name, which only
// the lockfile declares. The values are untrusted text of the lockfile, with
// credentials in URLs removed.
type OpenAlias struct {
	// Name is the name the package is installed under.
	Name string
	// Package and Version are what is installed.
	Package string
	Version string
	Line    int
}

// redactName hides what can be a credential in a package name or version. A
// valid one has no "@" except at the start, before a scope.
func redactName(s string) string {
	s = registryurl.RedactText(s)
	if i := strings.LastIndexByte(s, '@'); i > 0 {
		return "..." + s[i:]
	}
	return s
}

// Input is what [Check] examines.
type Input struct {
	Packages     []domain.Package
	Requirements []domain.Requirement
	Registries   []domain.RegistryRef
	// Allowed holds the configured registries by ecosystem. An ecosystem
	// without an entry uses [DefaultRegistries].
	Allowed map[domain.Ecosystem][]registryurl.URL
	// Mirrors holds the declared mirrors of the public registries. They are
	// not allowed because of that, and [CheckConfusion] treats them as
	// public.
	Mirrors Mirrors
}

// Result is the outcome of [Check].
type Result struct {
	// Findings are ordered by [domain.SortFindings].
	Findings []domain.Finding
	// Gaps lists what could not be checked, ordered by path.
	Gaps []Gap
	// Aliases names the packages behind the gaps with [GapAlias], by the
	// path of the lockfile, ordered by name.
	Aliases map[string][]OpenAlias
	// Records counts the lockfile entries that were examined.
	Records int
}

var defaultRegistries = map[domain.Ecosystem][]registryurl.URL{
	domain.EcosystemNPM: {
		{Scheme: "https", Host: "registry.npmjs.org"},
		{Scheme: "https", Host: "registry.yarnpkg.com"},
	},
	domain.EcosystemPyPI: {
		{Scheme: "https", Host: "pypi.org"},
		{Scheme: "https", Host: "files.pythonhosted.org"},
	},
	domain.EcosystemCratesIO: {
		{Scheme: "https", Host: "github.com", Path: "/rust-lang/crates.io-index"},
		{Scheme: "https", Host: "index.crates.io"},
	},
}

// DefaultRegistries returns the public registry of an ecosystem, used when
// none is configured.
func DefaultRegistries(e domain.Ecosystem) []registryurl.URL {
	return slices.Clone(defaultRegistries[e])
}

// format is a lockfile format, as far as the checks differ.
type format int

const (
	formatNone format = iota
	formatNPM
	formatYarn1
	formatBerry
	formatPNPM
	formatBun
	formatPython // poetry.lock, uv.lock, pdm.lock, pylock.toml
	formatPixi
	formatPipfile
	formatRequirements
	formatCargo
)

// formatOf returns the format of a file. Manifests are not lockfiles: they
// state what the project asks for, not what is installed.
func formatOf(e domain.Ecosystem, file string) format {
	base := path.Base(file)
	switch e {
	case domain.EcosystemNPM:
		switch base {
		case "package-lock.json", "npm-shrinkwrap.json":
			return formatNPM
		case "yarn.lock":
			return formatYarn1
		case "pnpm-lock.yaml":
			return formatPNPM
		case "bun.lock":
			return formatBun
		}
	case domain.EcosystemPyPI:
		switch base {
		case "poetry.lock", "uv.lock", "pdm.lock":
			return formatPython
		case "Pipfile.lock":
			return formatPipfile
		case "pixi.lock":
			return formatPixi
		case "Pipfile", "pyproject.toml", "setup.cfg", "setup.py",
			"hatch.toml", "pixi.toml", "uv.toml", "tox.ini", "tox.toml", "noxfile.py":
			return formatNone
		}
		if domain.IsPylock(base) {
			return formatPython
		}
		return formatRequirements // any name, by "-r" and "-c"
	case domain.EcosystemCratesIO:
		if base == "Cargo.lock" {
			return formatCargo
		}
	}
	return formatNone
}

// Check applies every rule. now is recorded as the evaluation time.
func Check(in Input, now time.Time) (*Result, error) {
	c := &checker{in: in, now: now.UTC(), findings: map[string]*domain.Finding{}, gaps: map[Gap]int{}, hashMode: map[string]bool{}, hashes: map[string]*fileHashes{}}
	for i := range in.Packages {
		for _, o := range in.Packages[i].Origins {
			if o.Integrity != "" {
				c.hashMode[o.Location.Path] = true
			}
		}
	}
	for i := range in.Packages {
		p := &in.Packages[i]
		for j := range p.Origins {
			c.origin(p, &p.Origins[j])
		}
	}
	for i := range in.Requirements {
		c.requirement(&in.Requirements[i])
	}
	configured := map[domain.RegistryRef]bool{}
	for _, r := range in.Registries {
		if r.Kind == domain.RegistryConfig {
			// One line can name a registry for several scopes.
			line := r
			line.Scope = ""
			if configured[line] {
				continue
			}
			configured[line] = true
		}
		c.declared(r)
	}
	c.reportHashes()
	return c.result()
}

type checker struct {
	aliasesOpen map[string][]OpenAlias
	in          Input
	now         time.Time
	findings    map[string]*domain.Finding
	gaps        map[Gap]int // keyed with Packages zero
	// hashMode holds the files with at least one hash: pip then wants one
	// for every requirement.
	hashMode map[string]bool
	hashes   map[string]*fileHashes // by file
	records  int
}

// fileHashes says how the entries of one file for which the format records a
// hash fare.
type fileHashes struct {
	eco     domain.Ecosystem
	present int
	missing []missingHash
}

// missingHash is an entry without a usable hash.
type missingHash struct {
	subject subject
	facts   map[string]string
}

func (c *checker) fileHashes(s subject) *fileHashes {
	h := c.hashes[s.loc.Path]
	if h == nil {
		h = &fileHashes{eco: s.eco}
		c.hashes[s.loc.Path] = h
	}
	return h
}

// subject is what a record is about.
type subject struct {
	eco domain.Ecosystem
	loc domain.Location
	pkg *domain.Package // nil for a requirement or a declared registry
	// name distinguishes subjects without a package.
	name string
}

func (c *checker) allowed(e domain.Ecosystem) (list []registryurl.URL, configured bool) {
	if l, ok := c.in.Allowed[e]; ok {
		return l, true
	}
	return defaultRegistries[e], false
}

// permits reports whether u lies below a configured registry.
func (c *checker) permits(e domain.Ecosystem, u registryurl.URL) bool {
	bases, _ := c.allowed(e)
	return within(currentAddress(e, u), bases)
}

// currentAddress returns u with the present host of PyPI in place of its
// former one, pypi.python.org. That host belongs to PyPI and redirects every
// path to pypi.org. It refuses requests without encryption, so there is
// nothing to be equal to for those.
func currentAddress(e domain.Ecosystem, u registryurl.URL) registryurl.URL {
	if e == domain.EcosystemPyPI && u.Host == "pypi.python.org" && u.Port == "" && u.Scheme == "https" {
		u.Host = "pypi.org"
	}
	return u
}

func within(u registryurl.URL, bases []registryurl.URL) bool {
	return slices.ContainsFunc(bases, u.Within)
}

func (c *checker) gap(file, check, reason string) {
	c.gaps[Gap{Path: file, Check: check, Reason: reason}]++
}

// origin checks one record of a package.
func (c *checker) origin(p *domain.Package, o *domain.Origin) {
	s := subject{eco: p.Ecosystem, loc: o.Location, pkg: p, name: p.Name}
	f := formatOf(p.Ecosystem, o.Location.Path)
	if f == formatYarn1 && strings.HasPrefix(o.Resolved, p.Name+"@") {
		f = formatBerry
	}
	switch f {
	case formatNone:
		c.gap(o.Location.Path, CheckAll, GapFormat)
		return
	case formatPython, formatPixi, formatPipfile, formatRequirements:
		c.records++
		c.python(s, o, f)
		return
	case formatCargo:
		c.records++
		c.cargo(s, o)
		return
	}
	c.records++
	c.npm(s, o, f)
	c.aliases(s, o)
}

// aliases reports a package that is installed under the name of another one
// although a declaration asks for that one.
func (c *checker) aliases(s subject, o *domain.Origin) {
	open := false
	for _, a := range o.Aliases {
		if !a.Refuted {
			open = true
			if c.aliasesOpen == nil {
				c.aliasesOpen = map[string][]OpenAlias{}
			}
			c.aliasesOpen[o.Location.Path] = append(c.aliasesOpen[o.Location.Path], OpenAlias{
				Name: redactName(a.Name), Package: redactName(s.pkg.Name),
				Version: redactName(s.pkg.Version), Line: a.Location.Line,
			})
			continue
		}
		declared := a.Declared.Path
		if a.Declared.Line > 0 {
			declared += ":" + strconv.Itoa(a.Declared.Line)
		}
		at := s
		at.loc = a.Location
		c.add(at, RuleIdentity, domain.RiskCritical, "alias "+a.Name, map[string]string{
			"issue": IssueAlias, "installed_as": a.Name, "declared_in": declared,
		})
	}
	if open {
		c.gap(o.Location.Path, CheckIdentity, GapAlias)
	}
}

// npm checks a record of an npm, Yarn, pnpm or Bun lockfile.
func (c *checker) npm(s subject, o *domain.Origin, f format) {
	file := o.Location.Path
	if o.Bundled && o.Resolved == "" && o.Integrity == "" {
		c.gap(file, CheckHost, GapBundled)
		c.gap(file, CheckHash, GapBundled)
		return
	}
	name := ""
	if f == formatBerry {
		name = s.pkg.Name
	}
	src := classify(o.Resolved, name, o.VCS)
	switch src.kind {
	case sourceNone, sourceImplied:
		c.gap(file, CheckHost, GapNotRecorded)
	case sourceLocal:
		c.gap(file, CheckHost, GapLocal)
	default:
		c.source(s, src)
	}

	usable, weak := false, o.Integrity != ""
	switch {
	case f == formatBerry:
		usable = o.Integrity != "" // "<cache key>/<hex>" or hex
	case usableSRI(o.Integrity):
		usable = true
	case f == formatYarn1 && src.kind == sourceURL && len(src.url.Fragment) == 40 && hexRe.MatchString(src.url.Fragment):
		usable = true // the SHA-1 Yarn 1 writes after the URL and checks
	}
	bases, _ := c.allowed(s.eco)
	switch {
	case usable:
		c.fileHashes(s).present++
	case src.kind == sourceGit && f != formatBerry:
		// A commit identifies the content of a checkout; formats other
		// than Yarn 2 record no hash for it, or only since recently.
	case src.kind == sourceLocal:
		c.gap(file, CheckHash, GapLocal)
	case o.Conditional:
		c.gap(file, CheckHash, GapPlatform)
	case (f == formatPNPM || f == formatBun) && s.pkg.Unresolved,
		f == formatPNPM && src.kind == sourceURL && !within(src.url, bases):
		// Hashes of packages from a plain URL are only recorded by recent
		// releases of pnpm (10.26) and Bun.
		c.gap(file, CheckHash, GapNotRecorded)
	default:
		c.hash(s, weak, nil)
	}
}

// usableSRI reports whether a Subresource Integrity value has at least one
// hash package managers check. Unknown algorithms are ignored by them, so a
// value with nothing else verifies nothing.
func usableSRI(v string) bool {
	for h := range strings.FieldsSeq(v) {
		algo, digest, _ := strings.Cut(h, "-")
		digest, _, _ = strings.Cut(digest, "?")
		switch algo {
		case "sha1", "sha256", "sha384", "sha512":
			if raw, err := base64.StdEncoding.DecodeString(digest); err == nil && len(raw) > 0 {
				return true
			}
		}
	}
	return false
}

// usablePythonHash reports whether an "algorithm:hex" value uses an
// algorithm pip accepts for hash checking.
func usablePythonHash(v string) bool {
	algo, digest, _ := strings.Cut(v, ":")
	switch algo {
	case "sha256", "sha384", "sha512":
		return digest != "" && hexRe.MatchString(strings.ToLower(digest))
	}
	return false
}

// source checks a URL or version control source.
func (c *checker) source(s subject, src source) {
	switch src.kind {
	case sourceUnknown:
		c.add(s, RuleHost, domain.RiskHigh, src.shown, map[string]string{"issue": src.issue, "source": src.shown})
	case sourceGit:
		facts := map[string]string{"issue": issueVCS, "source": src.shown, "pinned": src.pin}
		if src.issue != "" {
			facts["issue"] = src.issue
		} else {
			facts["host"] = src.url.HostPort()
		}
		if src.pin != pinNone {
			facts["commit"] = src.commit
		}
		level := domain.RiskMedium
		if src.pin == pinNone {
			level = domain.RiskHigh // the content can change at any time
		}
		c.add(s, RuleGit, level, src.shown, facts)
	case sourceURL:
		c.url(s, src.url)
	default:
		return
	}
	if src.insecure() {
		c.insecure(s, src.url, issueInsecure)
	}
}

func (c *checker) insecure(s subject, u registryurl.URL, issue string) {
	c.add(s, RuleInsecure, domain.RiskHigh, u.Origin(), map[string]string{"issue": issue, "source": u.String(), "host": u.HostPort()})
}

// url checks the URL of a package file against the configured registries
// and, on a registry, against the package. The caller reports an insecure
// scheme.
func (c *checker) url(s subject, u registryurl.URL) {
	bases, _ := c.allowed(s.eco)
	if !c.permits(s.eco, u) {
		c.notAllowed(s, RuleHost, u)
		return
	}
	if s.pkg == nil || s.pkg.Unresolved {
		c.gap(s.loc.Path, CheckIdentity, GapNotRecorded) // no version to compare with
		return
	}
	switch s.eco {
	case domain.EcosystemNPM:
		best, expected := identityUnknown, ""
		for _, b := range bases {
			if !u.Within(b) {
				continue
			}
			id, want := npmIdentity(u, b, s.pkg.Name, s.pkg.Version, within(b, defaultRegistries[s.eco]))
			if id == identityMatch {
				return
			}
			if id == identityMismatch {
				best = id
			}
			expected = want
		}
		c.identity(s, best, u.String(), expected)
	case domain.EcosystemPyPI:
		c.identity(s, pythonIdentity(path.Base(u.Path), s.pkg.Name, s.pkg.Version), u.String(), s.pkg.Name+" "+s.pkg.Version)
	}
}

func (c *checker) identity(s subject, id identity, shown, expected string) {
	switch id {
	case identityUnknown:
		c.gap(s.loc.Path, CheckIdentity, GapURLShape)
	case identityMismatch:
		c.add(s, RuleIdentity, domain.RiskCritical, shown, map[string]string{"issue": issueOtherPackage, "source": shown, "expected": expected})
	}
}

// notAllowed reports a host or registry outside the configured ones.
func (c *checker) notAllowed(s subject, rule string, u registryurl.URL) {
	bases, configured := c.allowed(s.eco)
	facts := map[string]string{"issue": issueNotRegistry, "source": u.String(), "host": u.HostPort(), "allowed": join(bases)}
	if u.Userinfo {
		facts["userinfo"] = "true"
	}
	if rule == RuleHost && configured && within(currentAddress(s.eco, u), defaultRegistries[s.eco]) {
		rule = RuleRegistry // the public registry, but the project uses another
	}
	level := domain.RiskHigh
	if rule == RuleRegistry {
		facts["issue"] = issueNotConfigured
		if !configured {
			level = domain.RiskMedium // private registries are common
		}
	}
	c.add(s, rule, level, u.Origin(), facts)
}

func join(us []registryurl.URL) string {
	out := make([]string, len(us))
	for i, u := range us {
		out[i] = u.String()
	}
	return strings.Join(out, ", ")
}

var (
	// envUserRe matches user information that depends on an environment
	// variable, as Pipenv and pip expand them.
	envUserRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*://)[^/\\?#@]*\$[^/\\?#@]*@`)
	// localRe matches paths, which are not registries.
	localRe = regexp.MustCompile(`^(file:(///|/?[^/])|\.{0,2}/[^/]|\.{1,2}$|[A-Za-z]:[\\/])`)
)

// registry checks the URL of a registry a file names. It returns the URL
// and whether it was reported as not configured.
func (c *checker) registry(s subject, raw string) (u registryurl.URL, reported bool) {
	raw = envUserRe.ReplaceAllString(raw, "$1")
	switch {
	case strings.Contains(raw, "$"):
		c.gap(s.loc.Path, CheckHost, GapEnvironment)
		return registryurl.URL{}, false
	case localRe.MatchString(raw) || !strings.Contains(raw, ":") && !strings.HasPrefix(raw, "//"):
		c.gap(s.loc.Path, CheckHost, GapLocal)
		return registryurl.URL{}, false
	}
	u, err := registryurl.Parse(raw)
	if err != nil {
		shown := show(raw)
		c.add(s, RuleRegistry, domain.RiskHigh, shown, map[string]string{"issue": issueOf(err), "source": shown})
		return u, true
	}
	if insecureScheme(u.Scheme) {
		c.insecure(s, u, issueInsecure)
	}
	if !c.permits(s.eco, u) {
		c.notAllowed(s, RuleRegistry, u)
		return u, true
	}
	return u, false
}

// cargo checks a record of a Cargo.lock.
func (c *checker) cargo(s subject, o *domain.Origin) {
	for _, prefix := range []string{"registry+", "sparse+"} {
		if raw, ok := strings.CutPrefix(o.Resolved, prefix); ok {
			c.registry(s, raw)
			if o.Integrity == "" {
				c.hash(s, false, nil)
			} else {
				c.fileHashes(s).present++
			}
			return
		}
	}
	src := classify(o.Resolved, "", false)
	if src.kind == sourceLocal || src.kind == sourceNone {
		c.gap(o.Location.Path, CheckAll, GapLocal)
		return
	}
	c.source(s, src)
}

// python checks a record of a Python lockfile or requirements file.
func (c *checker) python(s subject, o *domain.Origin, f format) {
	file := o.Location.Path
	src := classify(o.Resolved, "", o.VCS)
	var reg registryurl.URL
	reported := false
	switch {
	case o.Registry != "":
		reg, reported = c.registry(s, o.Registry)
	case src.kind == sourceLocal:
		c.gap(file, CheckHost, GapLocal)
	case src.kind != sourceNone:
		c.source(s, src)
	default:
		if !slices.ContainsFunc(o.Artifacts, func(a domain.Artifact) bool { return a.URL != "" }) {
			c.gap(file, CheckHost, GapNotRecorded)
		}
	}
	missing, weak := 0, false
	for _, a := range o.Artifacts {
		if !usablePythonHash(a.Integrity) {
			missing++
			weak = weak || a.Integrity != ""
		}
		if a.URL == "" {
			if a.File != "" && src.kind != sourceGit {
				c.identity(s, pythonIdentity(a.File, s.pkg.Name, s.pkg.Version), show(a.File), s.pkg.Name+" "+s.pkg.Version)
			}
			continue
		}
		as := classify(a.URL, "", false)
		if as.kind == sourceLocal || reported && as.issue == "" && as.kind == sourceURL && as.url.Host == reg.Host && as.url.Port == reg.Port {
			// The registry of the file is already reported.
			continue
		}
		c.source(s, as)
	}
	switch {
	case src.kind == sourceGit:
	case src.kind == sourceLocal:
		c.gap(file, CheckHash, GapLocal)
	case f == formatPython:
		if len(o.Artifacts) == 0 || missing > 0 {
			c.hash(s, weak, map[string]string{"files": strconv.Itoa(len(o.Artifacts)), "files_without_hash": strconv.Itoa(missing)})
		} else {
			c.fileHashes(s).present++
		}
	case f == formatPixi && o.Integrity == "" && len(o.Artifacts) == 0:
		// Pixi has no hash for a package from a plain URL.
		c.gap(file, CheckHash, GapNotRecorded)
	case f == formatRequirements && !c.hashMode[file]:
		// Hashes are optional in a requirements file.
		c.gap(file, CheckHash, GapNotRecorded)
	default:
		if !slices.ContainsFunc(strings.Fields(o.Integrity), usablePythonHash) {
			c.hash(s, o.Integrity != "", nil)
		} else {
			c.fileHashes(s).present++
		}
	}
}

func (c *checker) hash(s subject, present bool, facts map[string]string) {
	if facts == nil {
		facts = map[string]string{}
	}
	facts["issue"] = issueNoHash
	if present {
		facts["issue"] = issueBadHash
	}
	h := c.fileHashes(s)
	h.missing = append(h.missing, missingHash{s, facts})
}

// maxExamples bounds the entries that the finding about a whole file names.
const maxExamples = 5

// reportHashes adds the findings about hashes. One entry without a hash in a
// file that has them otherwise is what an attack looks like, so it is a
// finding of its own. A file in which most entries have none was written that
// way, and is one finding.
func (c *checker) reportHashes() {
	for file, h := range c.hashes {
		packages := map[string]bool{}
		for _, m := range h.missing {
			packages[m.subject.pkg.Key()] = true
		}
		if len(packages) < 2 || len(h.missing) <= h.present {
			for _, m := range h.missing {
				c.add(m.subject, RuleHash, domain.RiskMedium, "", m.facts)
			}
			continue
		}
		unusable := 0
		for _, m := range h.missing {
			if m.facts["issue"] == issueBadHash {
				unusable++
			}
		}
		s := subject{eco: h.eco, loc: domain.Location{Path: file}}
		c.add(s, RuleHash, domain.RiskMedium, "file", map[string]string{
			"issue": IssueUnhashedFile, "packages": strconv.Itoa(len(packages)), "entries": strconv.Itoa(len(h.missing)),
			"entries_examined": strconv.Itoa(len(h.missing) + h.present), "entries_hash_not_usable": strconv.Itoa(unusable),
		})
		slices.SortStableFunc(h.missing, func(a, b missingHash) int {
			return cmp.Or(cmp.Compare(a.subject.loc.Line, b.subject.loc.Line), strings.Compare(a.subject.pkg.Key(), b.subject.pkg.Key()))
		})
		named := map[string]bool{}
		for _, m := range h.missing {
			key := m.subject.pkg.Key()
			if named[key] {
				continue
			}
			if named[key] = true; len(named) > maxExamples {
				break
			}
			s.loc.Line = m.subject.loc.Line
			m.facts["package"] = m.subject.pkg.Name + " " + m.subject.pkg.Version
			c.add(s, RuleHash, domain.RiskMedium, "file", m.facts)
		}
	}
}

// requirement checks a declared dependency that resolves to no package,
// such as a git URL in a requirements file or a Pipfile.lock.
func (c *checker) requirement(r *domain.Requirement) {
	if r.Resolved() || (r.Kind != domain.RequirementVCS && r.Kind != domain.RequirementURL) ||
		formatOf(r.Ecosystem, r.Location.Path) == formatNone {
		return
	}
	c.records++
	s := subject{eco: r.Ecosystem, loc: r.Location, name: r.Name}
	src := classify(r.Source, "", r.Kind == domain.RequirementVCS)
	if src.kind == sourceLocal || src.kind == sourceNone {
		c.gap(r.Location.Path, CheckHost, GapLocal)
		return
	}
	c.source(s, src)
	if src.kind == sourceGit || slices.ContainsFunc(r.Hashes, usablePythonHash) {
		return
	}
	if algo, digest, ok := strings.Cut(src.url.Fragment, "="); ok && usablePythonHash(algo+":"+digest) {
		return
	}
	c.gap(r.Location.Path, CheckHash, GapNotRecorded)
}

// declared checks a registry a file declares for all of its packages.
func (c *checker) declared(r domain.RegistryRef) {
	if r.Kind == domain.RegistryConfig {
		c.configured(r)
		return
	}
	if r.Covers != "" || r.Kind != domain.RegistryTrustedHost && formatOf(r.Ecosystem, r.Location.Path) == formatNone {
		return
	}
	s := subject{eco: r.Ecosystem, loc: r.Location}
	if r.Kind != domain.RegistryTrustedHost {
		c.registry(s, r.URL)
		return
	}
	raw := envUserRe.ReplaceAllString(r.URL, "$1")
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := registryurl.Parse(raw)
	if err != nil {
		shown := show(raw)
		c.add(s, RuleInsecure, domain.RiskHigh, shown, map[string]string{"issue": issueNoTLSCheck, "source": shown})
		return
	}
	c.add(s, RuleInsecure, domain.RiskHigh, u.HostPort()+" "+issueNoTLSCheck,
		map[string]string{"issue": issueNoTLSCheck, "source": u.HostPort(), "host": u.HostPort()})
}

// foreignHost reports whether a URL with a variable names, in front of the
// variable, a host that has no configured registry. The value of the variable
// does not change that, so it must not hide the host.
func (c *checker) foreignHost(e domain.Ecosystem, raw string) bool {
	fixed, rest, _ := strings.Cut(raw, "$")
	scheme := strings.Index(fixed, "://")
	if scheme < 0 || !strings.Contains(fixed[scheme+3:], "/") || strings.Contains(rest, "@") {
		return false // the variable can be a part of the host
	}
	u, err := registryurl.Parse(fixed)
	if err != nil {
		return false
	}
	bases, _ := c.allowed(e)
	return !slices.ContainsFunc(bases, func(b registryurl.URL) bool { return b.Host == u.Host && b.Port == u.Port })
}

// configured checks a registry that a configuration file of a package manager
// names. Such a file often holds credentials and some registries have a token
// in the path, so only the scheme and the host are shown.
func (c *checker) configured(r domain.RegistryRef) {
	s := subject{eco: r.Ecosystem, loc: r.Location}
	switch {
	case r.URL == "":
		c.gap(r.Location.Path, CheckHost, GapUnreadable)
		return
	case strings.Contains(r.URL, "$") && !c.foreignHost(s.eco, r.URL):
		c.gap(r.Location.Path, CheckHost, GapEnvironment)
		return
	}
	u, err := registryurl.Parse(r.URL)
	if at := strings.IndexByte(u.Path, '@'); err == nil && at > 0 && u.Path[at-1] != '/' {
		// The "host" can be a password that has a "/".
		err = &registryurl.Error{Issue: registryurl.IssueAmbiguous}
	}
	if err != nil {
		const hidden = "..."
		c.add(s, RuleRegistry, domain.RiskHigh, hidden, map[string]string{"issue": issueOf(err), "source": hidden})
		return
	}
	permitted := c.permits(s.eco, u)
	u.Path = ""
	if insecureScheme(u.Scheme) {
		c.insecure(s, u, issueInsecure)
	}
	if !permitted {
		c.notAllowed(s, RuleRegistry, u)
	}
}

// add records a finding. what identifies the reported source, so that a
// finding accepted for one source does not cover another one; records of
// the same package, file, rule and source are one finding with one evidence
// item each.
func (c *checker) add(s subject, rule string, level domain.RiskLevel, what string, facts map[string]string) {
	loc := s.loc
	ev := domain.Evidence{Kind: domain.EvidenceLockfileSource, Source: evidenceSource, Location: &loc, Facts: facts}
	purl := ""
	if s.pkg != nil {
		// The identity of a finding leaves out the qualifiers too.
		id := s.pkg.PURL
		id.Qualifiers, id.Subpath = nil, ""
		purl = id.ToString()
	} else if s.name != "" {
		what = s.name + " " + what
	}
	key := strings.Join([]string{rule, loc.Path, purl, what}, "\x00")
	if f, ok := c.findings[key]; ok {
		f.Evidence = append(f.Evidence, ev)
		f.Risk.Level = max(f.Risk.Level, level)
		return
	}
	f := &domain.Finding{
		Kind: domain.FindingRule, RuleID: rule, Location: loc, Discriminator: what,
		Evidence: []domain.Evidence{ev},
		Risk:     domain.Risk{Level: level, Model: Model, Rules: []string{rule}, EvaluatedAt: c.now},
	}
	if s.pkg != nil {
		p := *s.pkg
		f.Package = &p
		f.Confidence.PackageIdentification = domain.ConfidenceHigh
		if p.Unresolved {
			f.Confidence.PackageIdentification = domain.ConfidenceLow
		}
	}
	c.findings[key] = f
}

func (c *checker) result() (*Result, error) {
	res := &Result{Records: c.records}
	for _, f := range c.findings {
		if err := f.AssignID(); err != nil {
			return nil, fmt.Errorf("%s %s: %w", f.RuleID, f.Location.Path, err)
		}
		if err := f.Validate(); err != nil {
			return nil, fmt.Errorf("%s %s: %w", f.RuleID, f.Location.Path, err)
		}
		res.Findings = append(res.Findings, *f)
	}
	domain.SortFindings(res.Findings)
	for g, n := range c.gaps {
		g.Packages = n
		res.Gaps = append(res.Gaps, g)
	}
	for _, list := range c.aliasesOpen {
		slices.SortFunc(list, func(a, b OpenAlias) int {
			return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Package, b.Package),
				strings.Compare(a.Version, b.Version), cmp.Compare(a.Line, b.Line))
		})
	}
	res.Aliases = c.aliasesOpen
	slices.SortFunc(res.Gaps, func(a, b Gap) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Check, b.Check), strings.Compare(a.Reason, b.Reason))
	})
	return res, nil
}
