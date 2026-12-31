// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/freshness"
	"github.com/ihfans/AntTechGuardian/internal/registrylookup"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// Test hook: a source of provenance for the emergency exemption. The sources
// of antguard verify no signature, so the exemption is never granted outside
// tests.
var provenanceSource cooldown.ProvenanceSource

// cooldownOutcome is the release cooldown of one scan.
type cooldownOutcome struct {
	setting config.ReleaseAge
	now     time.Time
	// enforced is set when a stale index fails the run.
	enforced bool
	// result is nil when the cooldown is turned off.
	result *cooldown.Result
	// check applies the cooldown to a version that is not in the project;
	// nil when it is turned off. It reads the open database.
	check   func(context.Context, domain.Package) (cooldown.Check, error)
	indexes []cooldownIndex
	// lookup is the npm registry that was asked; nil when none was.
	lookup *registrylookup.Source
	// saveLookup stores its answers. It is called after the last use of
	// check, and may be nil.
	saveLookup func()
	// provenance asked the registries for attestations; nil when none was
	// allowed.
	provenance *registrylookup.ProvenanceSource
	// reasons make a scan incomplete. They are kept apart from the matching reasons
	// because commands that only look up advisories ignore the cooldown.
	reasons []domain.ExitReason
}

// cooldownIndex is the release index of one ecosystem in use.
type cooldownIndex struct {
	Ecosystem     string     `json:"ecosystem"`
	Source        string     `json:"source"`
	CoveredFrom   time.Time  `json:"covered_from"`
	CoveredTo     time.Time  `json:"covered_to"`
	FetchedAt     *time.Time `json:"fetched_at,omitempty"`
	AgeSeconds    int64      `json:"age_seconds"`
	MaxAgeSeconds int64      `json:"max_age_seconds"`
	Stale         bool       `json:"stale"`
}

// scanCooldown applies the release cooldown to the scanned packages and
// stores the outcome in mo, with the reasons that make the scan
// incomplete: a stale index of an ecosystem in use when freshness is
// enforced. Violations are judged by the policy. st is nil when no database is open.
func (a *app) scanCooldown(ctx context.Context, res *scanner.Result, mo *matchOutcome, st *storage.Store) error {
	policy := a.freshnessPolicy()
	out := &cooldownOutcome{setting: a.cfg.MinimumReleaseAge, now: clock(), enforced: policy.Enforced()}
	if out.setting.Age == 0 {
		mo.cooldown = out
		return nil
	}
	opts := cooldown.Options{
		MinAge: out.setting.Age, Now: out.now, Match: mo.result,
		AdvisoriesCurrent: mo.db.Status == dbFresh, Provenance: provenanceSource,
		FetchedAt: map[string]time.Time{}, Sources: mo.sources,
	}
	if st != nil {
		used := usedEcosystems(res)
		covs, err := st.ReleaseCoverages(ctx)
		if err != nil {
			return err
		}
		meta, err := st.Metadata(ctx)
		if err != nil {
			return err
		}
		for _, s := range meta.Sources {
			if strings.HasPrefix(s.Source, dbupdate.ReleaseSourcePrefix) {
				opts.FetchedAt[s.Source] = s.FetchedAt
			}
		}
		var sources []storage.SourceFreshness
		for _, c := range covs {
			if !slices.Contains(used, domain.Ecosystem(c.Ecosystem)) {
				continue
			}
			fetched := opts.FetchedAt[c.Source]
			sources = append(sources, storage.SourceFreshness{Source: c.Source, FetchedAt: fetched})
			out.indexes = append(out.indexes, cooldownIndex{
				Ecosystem: c.Ecosystem, Source: c.Source,
				CoveredFrom: c.From.UTC(), CoveredTo: c.To.UTC(), FetchedAt: optTime(fetched),
			})
		}
		if len(sources) > 0 {
			fr := freshness.Evaluate(sources, policy, out.now)
			for i := range out.indexes {
				ix := &out.indexes[i]
				for _, s := range fr.Sources {
					if s.Source == ix.Source {
						ix.AgeSeconds, ix.MaxAgeSeconds, ix.Stale = int64(s.Age/time.Second), int64(s.MaxAge/time.Second), s.Stale
					}
				}
			}
			out.reasons = append(out.reasons, fr.Failing()...)
		}
		opts.Lookup = func(ctx context.Context, eco domain.Ecosystem, name, version string, since time.Time) (releaseindex.Result, error) {
			return releaseindex.Lookup(ctx, st, eco, name, version, since)
		}
		var kev matching.KEVSource
		if _, ok, err := st.KEVCatalog(ctx); err != nil {
			return err
		} else if ok {
			kev = kevAdapter{st}
		}
		opts.Fixes = func(ctx context.Context, p domain.Package) ([]matching.Fix, error) {
			return matching.Fixes(ctx, st, kev, p)
		}
	}
	var err error
	if a.lookup {
		rules, err := a.lookupRules(res, mo)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(out.indexes, func(ix cooldownIndex) bool { return ix.Ecosystem == string(domain.EcosystemNPM) }) {
			if out.lookup, out.saveLookup, err = a.askNPM(ctx, res, mo, rules, &opts); err != nil {
				return err
			}
		}
		if opts.Provenance == nil {
			out.provenance = a.askProvenance(rules)
			opts.Provenance = out.provenance
		}
	}
	if out.result, err = cooldown.Evaluate(ctx, res.Graph, res.Requirements, opts); err != nil {
		return err
	}
	out.check = func(ctx context.Context, p domain.Package) (cooldown.Check, error) {
		return cooldown.CheckVersion(ctx, p, opts)
	}
	mo.cooldown = out
	a.logger.Info("release cooldown finished", "minimum_release_age", out.setting.Text,
		"violations", out.result.Count(cooldown.Violation), "exempt", out.result.Count(cooldown.Exempt),
		"unknown", out.result.Count(cooldown.Unknown))
	return nil
}

// scanCooldownReport is the "release_cooldown" object of the JSON report.
type scanCooldownReport struct {
	// Enabled is false when minimum_release_age is 0.
	Enabled bool   `json:"enabled"`
	RuleID  string `json:"rule_id"`
	// MinimumReleaseAge is the setting as written.
	MinimumReleaseAge        string    `json:"minimum_release_age"`
	MinimumReleaseAgeSeconds int64     `json:"minimum_release_age_seconds"`
	EvaluatedAt              time.Time `json:"evaluated_at"`
	// Enforced is true when a stale index fails the scan.
	Enforced bool `json:"enforced"`
	// Indexes are the release indexes of the ecosystems in use.
	Indexes []cooldownIndex `json:"indexes"`
	// RegistryLookup is absent when no registry was asked.
	RegistryLookup *scanRegistryLookup `json:"registry_lookup,omitempty"`
	// ProvenanceLookups has an entry for each registry that there was
	// something to ask about provenance; absent when there is none.
	ProvenanceLookups []scanProvenanceLookup `json:"provenance_lookups,omitempty"`
	Summary           scanCooldownSummary    `json:"summary"`
	// NotCheckedCounts groups NotChecked by ecosystem and reason.
	NotCheckedCounts []scanCooldownCount `json:"not_checked_counts"`
	// NotChecked lists the dependencies whose age is unknown. They did not
	// pass the cooldown.
	NotChecked []scanCooldownItem `json:"not_checked"`
	// NotApplicable lists git, URL and path dependencies.
	NotApplicable []scanCooldownItem `json:"not_applicable"`
}

type scanCooldownSummary struct {
	// Violations fail the scan; Exempt are warnings; Excepted are
	// violations accepted by a policy exception. They count package
	// versions; a version found in several files has one finding per file.
	Violations int `json:"violations"`
	Exempt     int `json:"exempt"`
	Excepted   int `json:"excepted"`
	// Older counts versions published before the cooldown period.
	Older         int `json:"older"`
	NotChecked    int `json:"not_checked"`
	NotApplicable int `json:"not_applicable"`
}

// Outcomes of a cooldown finding.
const (
	releaseViolation = "violation"
	releaseExempt    = "exempt"
	releaseExcepted  = "excepted"
)

// scanRelease is what the release cooldown adds to its findings.
type scanRelease struct {
	// Status is violation, exempt (emergency exemption) or excepted
	// (policy exception).
	Status    string    `json:"status"`
	Label     string    `json:"label,omitempty"`
	Published time.Time `json:"published"`
	Age       int64     `json:"age_seconds"`
	// Exemption is set when the version fixes a KEV-listed or critical
	// vulnerability; blockers say why it is not exempt.
	Exemption *scanCooldownExemption `json:"emergency_exemption"`
}

type scanCooldownExemption struct {
	Granted    bool          `json:"granted"`
	AdvisoryID string        `json:"advisory_id"`
	Aliases    []string      `json:"aliases"`
	FixedIn    string        `json:"fixed_in"`
	Rating     domain.Rating `json:"cvss_rating"`
	KEV        bool          `json:"kev"`
	Provenance string        `json:"provenance"`
	// ProvenanceReason explains the provenance "unknown" and "unverified".
	ProvenanceReason string `json:"provenance_reason,omitempty"`
	// ProvenanceClaim is set for the provenance "claimed".
	ProvenanceClaim *scanProvenanceClaim `json:"provenance_claim,omitempty"`
	Blockers        []string             `json:"blockers"`
}

// scanProvenanceClaim is what the attestations of a version say. Their
// signatures were not verified.
type scanProvenanceClaim struct {
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Workflow   string `json:"workflow,omitempty"`
	Commit     string `json:"commit,omitempty"`
	// Files counts the files whose recorded hash the attestations name.
	Files int `json:"files"`
}

type scanCooldownCount struct {
	Ecosystem string `json:"ecosystem"`
	Reason    string `json:"reason"`
	Count     int    `json:"count"`
}

type scanCooldownItem struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name,omitempty"`
	Version   string `json:"version,omitempty"`
	PURL      string `json:"purl,omitempty"`
	Path      string `json:"path"`
	Line      int    `json:"line,omitempty"`
	Reason    string `json:"reason"`
}

func newCooldownReport(o *cooldownOutcome, pol *policyOutcome) scanCooldownReport {
	rep := scanCooldownReport{
		Enabled: o.result != nil, RuleID: cooldown.RuleID,
		MinimumReleaseAge: o.setting.Text, MinimumReleaseAgeSeconds: int64(o.setting.Age / time.Second),
		EvaluatedAt: o.now.UTC(), Enforced: o.enforced,
		Indexes: append([]cooldownIndex{}, o.indexes...), RegistryLookup: newLookupReport(o.lookup),
		ProvenanceLookups: newProvenanceReport(o.provenance),
		NotCheckedCounts:  []scanCooldownCount{}, NotChecked: []scanCooldownItem{}, NotApplicable: []scanCooldownItem{},
	}
	if o.result == nil {
		return rep
	}
	rep.Summary = scanCooldownSummary{
		Exempt: o.result.Count(cooldown.Exempt),
		Older:  o.result.Count(cooldown.Older), NotChecked: o.result.Count(cooldown.Unknown),
		NotApplicable: o.result.Count(cooldown.NotApplicable),
	}
	counts := map[scanCooldownCount]int{}
	for i := range o.result.Checks {
		c := &o.result.Checks[i]
		item := scanCooldownItem{
			Ecosystem: string(c.Ecosystem), Name: c.Name, Version: c.Version, PURL: c.PURL,
			Path: c.Location.Path, Line: c.Location.Line, Reason: string(c.Reason),
		}
		switch c.Status {
		case cooldown.Violation:
			if cooldownStatus(c, pol) == releaseExcepted {
				rep.Summary.Excepted++
			} else {
				rep.Summary.Violations++
			}
		case cooldown.Unknown:
			rep.NotChecked = append(rep.NotChecked, item)
			counts[scanCooldownCount{Ecosystem: item.Ecosystem, Reason: item.Reason}]++
		case cooldown.NotApplicable:
			rep.NotApplicable = append(rep.NotApplicable, item)
		}
	}
	for k, n := range counts {
		k.Count = n
		rep.NotCheckedCounts = append(rep.NotCheckedCounts, k)
	}
	slices.SortFunc(rep.NotCheckedCounts, func(a, b scanCooldownCount) int {
		return cmp.Or(strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Reason, b.Reason))
	})
	return rep
}

// cooldownStatus is the outcome of a check that has findings. Every file with
// the version has the same verdict.
func cooldownStatus(c *cooldown.Check, pol *policyOutcome) string {
	if c.Status == cooldown.Exempt {
		return releaseExempt
	}
	if len(c.Findings) > 0 {
		if v := pol.verdict(c.Findings[0].ID); v != nil && v.Action == domain.PolicyIgnore {
			return releaseExcepted
		}
	}
	return releaseViolation
}

func releaseJSON(c *cooldown.Check, now time.Time, pol *policyOutcome) *scanRelease {
	out := &scanRelease{
		Status: cooldownStatus(c, pol), Published: c.Published.UTC(), Age: int64(now.Sub(c.Published) / time.Second),
	}
	if out.Status == releaseExempt {
		out.Label = cooldown.ExemptLabel
	}
	if x := c.Exemption; x != nil {
		out.Exemption = &scanCooldownExemption{
			Granted: c.Status == cooldown.Exempt, AdvisoryID: string(x.Fix.AdvisoryID), Aliases: ids(x.Fix.Aliases),
			FixedIn: x.Fix.FixedIn, Rating: x.Fix.Rating, KEV: x.Fix.KEV != nil,
			Provenance: string(x.Provenance.Status), ProvenanceReason: string(x.Provenance.Reason), Blockers: []string{},
		}
		if cl := x.Provenance.Claim; cl != nil {
			c := scanProvenanceClaim(*cl)
			out.Exemption.ProvenanceClaim = &c
		}
		for _, b := range x.Blockers {
			out.Exemption.Blockers = append(out.Exemption.Blockers, string(b))
		}
	}
	return out
}

// cooldownText is the "Release cooldown" line of the text summary.
func (a *app) cooldownText(c scanCooldownReport) string {
	if !c.Enabled {
		return a.loc.T("cooldown_off")
	}
	s := c.Summary
	text := a.loc.T("cooldown_value", map[string]any{
		"Age": c.MinimumReleaseAge, "Violations": s.Violations, "Exempt": s.Exempt,
		"Older": s.Older, "NotChecked": s.NotChecked,
	})
	if s.Excepted > 0 {
		text += "; " + a.loc.T("cooldown_excepted", map[string]any{"Count": s.Excepted})
	}
	var stale []string
	for _, ix := range c.Indexes {
		if ix.Stale {
			stale = append(stale, ix.Source)
		}
	}
	if len(stale) > 0 {
		data := map[string]any{"Sources": strings.Join(stale, ", ")}
		if c.Enforced {
			text += "; " + a.updateText("cooldown_stale", data)
		} else {
			text += "; " + a.loc.T("cooldown_stale_warning", data)
		}
	}
	return text
}

// writeCooldownText lists the violations, the exempt versions, and what
// the cooldown could not check.
func (a *app) writeCooldownText(b *strings.Builder, rep *scanReport) {
	c := rep.Cooldown
	verbose := a.cfg.LogLevel == config.LogInfo || a.cfg.LogLevel == config.LogDebug
	list := func(heading, status, tag string, paint func(string) string) {
		var fs []*scanFinding
		for _, f := range rep.findingsOf(checkCooldown) {
			if f.Release.Status == status {
				fs = append(fs, f)
			}
		}
		if len(fs) == 0 {
			return
		}
		b.WriteString("\n" + heading + "\n")
		n := len(fs)
		if !verbose {
			n = min(n, maxListedGaps)
		}
		if a.colorOut {
			tag = paint(tag)
		}
		for _, f := range fs[:n] {
			fmt.Fprintf(b, "  [%s] %s  %s %s (%s)\n", tag, f.RuleID, quote(f.Package.Name), quote(f.Package.Version), f.Package.Ecosystem)
			b.WriteString("      " + a.loc.T("cooldown_published", map[string]any{
				"Published": f.Release.Published.Format(time.RFC3339), "Age": formatAge(max(0, time.Duration(f.Release.Age)*time.Second)),
			}) + "\n")
			where := f.Location.Path
			if f.Location.Line > 0 {
				where += ":" + strconv.Itoa(f.Location.Line)
			}
			b.WriteString("      " + a.loc.T("scan_finding_file", map[string]any{"Path": quote(where)}) + a.inFileText(f) + "\n")
			if len(f.Paths) > 0 && len(f.Paths[0]) > 1 {
				b.WriteString("      " + a.loc.T("scan_finding_path", map[string]any{"Path": quote(strings.Join(f.Paths[0], " > "))}) + "\n")
			}
			b.WriteString(a.verdictText(f.Policy))
			if x := f.Release.Exemption; x != nil {
				fix := "cooldown_fixes_critical"
				if x.KEV {
					fix = "cooldown_fixes_kev"
				}
				b.WriteString("      " + a.loc.T(fix, map[string]any{"Advisory": x.AdvisoryID, "Version": quote(x.FixedIn)}) + "\n")
				if x.Granted {
					b.WriteString("      " + a.loc.T("cooldown_granted", map[string]any{"Label": f.Release.Label}) + "\n")
				}
				for _, bl := range x.Blockers {
					b.WriteString("      " + a.loc.T("cooldown_not_exempt", map[string]any{
						"Reason": a.blockerText(cooldown.Blocker(bl), x),
					}) + "\n")
				}
			}
		}
		if rest := len(fs) - n; rest > 0 {
			b.WriteString("  " + a.loc.T("scan_gaps_more", map[string]any{"Count": rest}) + "\n")
		}
	}
	list(a.loc.T("cooldown_violations_heading", map[string]any{"Age": c.MinimumReleaseAge}),
		releaseViolation, a.loc.T("cooldown_tag_fail"), console.Red)
	list(a.loc.T("cooldown_excepted_heading"), releaseExcepted, a.loc.T("cooldown_tag_excepted"), console.Yellow)
	list(a.loc.T("cooldown_exempt_heading"), releaseExempt, a.loc.T("cooldown_tag_warn"), console.Yellow)

	if len(c.NotCheckedCounts) > 0 {
		b.WriteString("\n" + a.loc.T("cooldown_not_checked_heading") + "\n")
		for _, n := range c.NotCheckedCounts {
			b.WriteString("  " + a.loc.T("cooldown_not_checked_item", map[string]any{
				"Ecosystem": n.Ecosystem, "Count": n.Count, "Reason": a.loc.T(cooldownReasonKeys[cooldown.Reason(n.Reason)]),
			}) + "\n")
			if !verbose {
				continue
			}
			for _, i := range c.NotChecked {
				if i.Ecosystem == n.Ecosystem && i.Reason == n.Reason {
					fmt.Fprintf(b, "      %s (%s)\n", quote(strings.TrimSpace(i.Name+" "+i.Version)), quote(i.Path))
				}
			}
		}
	}
	if n := len(c.NotApplicable); n > 0 {
		b.WriteString("\n" + a.loc.T("cooldown_not_applicable", map[string]any{"Count": n}) + "\n")
	}
}

// blockerText says why a version is not exempt from the cooldown.
func (a *app) blockerText(bl cooldown.Blocker, x *scanCooldownExemption) string {
	data := map[string]any{}
	if key := provenanceReasonKeys[cooldown.ProvenanceReason(x.ProvenanceReason)]; key != "" {
		data["Why"] = a.loc.T(key)
	}
	if c := x.ProvenanceClaim; c != nil {
		data["Registry"], data["Repository"], data["Commit"] = c.Registry, quote(c.Repository), c.Commit
	}
	return a.loc.T(cooldownBlockerKeys[bl], data)
}

// provenanceReasonKeys names the message of each provenance reason.
var provenanceReasonKeys = map[cooldown.ProvenanceReason]string{
	cooldown.ProvenanceNotAsked:        "provenance_reason_lookup_off",
	cooldown.ProvenanceNotSupported:    "provenance_reason_not_supported",
	cooldown.ProvenanceNoHash:          "provenance_reason_hash_not_recorded",
	cooldown.ProvenanceFailed:          "provenance_reason_lookup_failed",
	cooldown.ProvenanceLimit:           "provenance_reason_lookup_limit",
	cooldown.ProvenanceNone:            "provenance_reason_no_attestation",
	cooldown.ProvenanceOtherFile:       "provenance_reason_other_file",
	cooldown.ProvenanceOtherRepository: "provenance_reason_repository_mismatch",
	cooldown.ProvenanceInvalid:         "provenance_reason_invalid_attestation",

	// Why a name was not sent.
	cooldown.ProvenanceReason(cooldown.InternalPackage):     "provenance_reason_internal_package",
	cooldown.ProvenanceReason(cooldown.OtherRegistry):       "provenance_reason_other_registry",
	cooldown.ProvenanceReason(cooldown.RegistryNotRecorded): "provenance_reason_registry_not_recorded",
}

// cooldownReasonKeys and cooldownBlockerKeys name the message of each
// reason.
var (
	cooldownReasonKeys = map[cooldown.Reason]string{
		cooldown.NoIndex:           "cooldown_reason_no_index",
		cooldown.OutOfScope:        "cooldown_reason_out_of_scope",
		cooldown.WindowTooShort:    "cooldown_reason_window_too_short",
		cooldown.NotListed:         "cooldown_reason_not_listed",
		cooldown.IndexOutdated:     "cooldown_reason_index_outdated",
		cooldown.UnresolvedVersion: "cooldown_reason_unresolved_version",
		cooldown.OtherRegistry:     "cooldown_reason_other_registry",

		cooldown.InternalPackage:     "cooldown_reason_internal_package",
		cooldown.RegistryNotRecorded: "cooldown_reason_registry_not_recorded",
		cooldown.NotInRegistry:       "cooldown_reason_not_in_registry",
		cooldown.LookupFailed:        "cooldown_reason_lookup_failed",
		cooldown.LookupLimit:         "cooldown_reason_lookup_limit",
	}
	cooldownBlockerKeys = map[cooldown.Blocker]string{
		cooldown.BlockerMalicious:            "cooldown_blocker_malicious",
		cooldown.BlockerUndetermined:         "cooldown_blocker_undetermined",
		cooldown.BlockerAdvisoryData:         "cooldown_blocker_advisory_data",
		cooldown.BlockerOlderFix:             "cooldown_blocker_older_fix",
		cooldown.BlockerProvenanceUnknown:    "cooldown_blocker_provenance_unknown",
		cooldown.BlockerProvenanceClaimed:    "cooldown_blocker_provenance_claimed",
		cooldown.BlockerProvenanceUnverified: "cooldown_blocker_provenance_unverified",
	}
)
