// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/remediation"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// Outcomes of a check of the suggested version.
const (
	checkPassed = "passed"
	// checkPassedStale: passed, with advisories older than allowed.
	checkPassedStale = "passed_stale"
	checkNotChecked  = "not_checked"
	// checkDisabled: the release cooldown is turned off.
	checkDisabled = "disabled"
)

// scanRemediation suggests an upgrade for one package version in one file.
type scanRemediation struct {
	Package  scanPackage  `json:"package"`
	Location scanLocation `json:"location"`
	// Relationship is that of the package in the file at Location; the one
	// in Package is for the whole project.
	Relationship string `json:"relationship,omitempty"`
	Status       string `json:"status"`
	// MinimumSafe is the lowest published fixed version that no advisory in
	// the database affects and that the release index does not show as
	// missing or yanked.
	MinimumSafe string `json:"minimum_safe_version,omitempty"`
	// Target is the version to upgrade to; absent when none is suggested.
	Target string `json:"target_version,omitempty"`
	Change string `json:"change,omitempty"`
	// AvailableAfter is when the first safe version leaves the cooldown.
	AvailableAfter *time.Time `json:"available_after,omitempty"`
	// Checks says what is known about the target.
	Checks *scanTargetChecks `json:"checks,omitempty"`
	// Manager and Directory say how and where to run Command, which is
	// ready to be pasted into a shell. NoCommand says why there is none.
	Manager   string   `json:"package_manager,omitempty"`
	Directory string   `json:"directory"`
	Command   string   `json:"command,omitempty"`
	NoCommand string   `json:"no_command_reason,omitempty"`
	Notes     []string `json:"notes"`
	// IntroducedBy are the direct dependencies that bring the package in.
	IntroducedBy []string `json:"introduced_by"`
	// Advisories and Findings are what the target settles, or what stays
	// open without one.
	Advisories []string `json:"advisory_ids"`
	Findings   []string `json:"finding_ids"`
	// Rejected are the lower fixed versions that were passed over.
	Rejected []scanRejected `json:"rejected_versions"`
}

type scanTargetChecks struct {
	// Advisories covers vulnerabilities and malicious packages.
	Advisories string `json:"advisories"`
	ReleaseAge string `json:"release_age"`
	// ReleaseAgeReason says why the age was not checked.
	ReleaseAgeReason string `json:"release_age_reason,omitempty"`
	// Exists says whether the registry has the version, as of ExistsAsOf.
	Exists     string     `json:"exists"`
	ExistsAsOf *time.Time `json:"exists_as_of,omitempty"`
	// ExistsReason says why that was not checked.
	ExistsReason string `json:"exists_reason,omitempty"`
	// Yanked says whether the version was yanked, as of ExistsAsOf. A
	// yanked version is never the target, so this is passed or not_checked.
	Yanked string `json:"yanked"`
	// YankedReason says why that was not checked.
	YankedReason  string `json:"yanked_reason,omitempty"`
	Provenance    string `json:"provenance"`
	Compatibility string `json:"compatibility"`
}

type scanRejected struct {
	Version    string     `json:"version"`
	Reason     string     `json:"reason"`
	Advisories []string   `json:"advisory_ids"`
	Published  *time.Time `json:"published,omitempty"`
}

// planRemediation chooses the versions to suggest for the findings of mo,
// using the open database.
func planRemediation(ctx context.Context, mo *matchOutcome, st *storage.Store) error {
	var err error
	mo.remediation, err = remediation.Plan(ctx, st, mo.result, remediation.Options{
		CheckAge: mo.cooldown.check, MinAge: mo.cooldown.setting.Age, Sources: mo.sources,
		Find: func(ctx context.Context, eco domain.Ecosystem, name, version string) (releaseindex.Existence, error) {
			return releaseindex.Find(ctx, st, eco, name, version)
		},
		Incomplete: func(e domain.Ecosystem) bool { return slices.Contains(mo.db.MissingEcosystems, string(e)) },
	})
	return err
}

// setCommands adds the commands, which depend on the manifests of target.
func (a *app) setCommands(target string, res *scanner.Result, advice []remediation.Advice) error {
	if len(advice) == 0 {
		return nil
	}
	root, err := os.OpenRoot(a.targetDir(target))
	if err != nil {
		return exitcode.New(domain.ReasonScanError, errors.New(a.loc.T("scan_err_failed", map[string]any{
			"Path": quote(target), "Error": err.Error(),
		})))
	}
	defer root.Close()
	fsys := withoutExcluded{scanner.NewFS(root, scanner.DefaultMaxFileSize), res.Exclusions}
	for i := range advice {
		advice[i].SetCommand(fsys, res.Graph)
	}
	return nil
}

// withoutExcluded hides the files that scope.exclude leaves out.
type withoutExcluded struct {
	fs.StatFS
	exclusions []scanner.ExclusionOutcome
}

func (f withoutExcluded) hidden(op, name string) error {
	if excluded(f.exclusions, name) {
		return &fs.PathError{Op: op, Path: name, Err: fs.ErrNotExist}
	}
	return nil
}

func (f withoutExcluded) Open(name string) (fs.File, error) {
	if err := f.hidden("open", name); err != nil {
		return nil, err
	}
	return f.StatFS.Open(name)
}

func (f withoutExcluded) Stat(name string) (fs.FileInfo, error) {
	if err := f.hidden("stat", name); err != nil {
		return nil, err
	}
	return f.StatFS.Stat(name)
}

// remediationsJSON is the JSON form of the advice that settles one of
// findings.
func remediationsJSON(mo *matchOutcome, findings []domain.Finding) []scanRemediation {
	wanted := map[domain.FindingID]bool{}
	for i := range findings {
		wanted[findings[i].ID] = true
	}
	out := []scanRemediation{}
	for i := range mo.remediation {
		r := &mo.remediation[i]
		if !slices.ContainsFunc(r.Findings, func(id domain.FindingID) bool { return wanted[id] }) {
			continue
		}
		j := scanRemediation{
			Package: packageJSON(&r.Package), Location: scanLocation{Path: r.Location.Path, Line: r.Location.Line},
			Relationship: string(r.Relationship), Status: string(r.Status), MinimumSafe: r.MinimumSafe, Target: r.Target, Change: string(r.Change),
			AvailableAfter: optTime(r.AvailableAfter), Manager: string(r.Manager), Directory: path.Dir(r.Location.Path),
			Command: r.Command, NoCommand: string(r.NoCommand), Notes: []string{},
			IntroducedBy: append([]string{}, r.IntroducedBy...), Advisories: ids(r.Advisories), Findings: []string{},
			Rejected: []scanRejected{},
		}
		for _, n := range r.Notes {
			j.Notes = append(j.Notes, string(n))
		}
		for _, id := range r.Findings {
			j.Findings = append(j.Findings, string(id))
		}
		for _, x := range r.Rejected {
			j.Rejected = append(j.Rejected, scanRejected{
				Version: x.Version, Reason: string(x.Reason), Advisories: ids(x.Advisories), Published: optTime(x.Published),
			})
		}
		if r.Target != "" {
			c := &scanTargetChecks{
				Advisories: checkPassed, ReleaseAge: checkNotChecked, ReleaseAgeReason: string(r.Age.Reason),
				Exists: checkNotChecked, ExistsReason: string(r.Existence.Reason),
				Yanked: checkNotChecked, YankedReason: string(r.Existence.YankedReason), Provenance: checkNotChecked, Compatibility: checkNotChecked,
			}
			if r.Existence.Presence == releaseindex.Present {
				c.Exists, c.ExistsAsOf = checkPassed, optTime(r.Existence.AsOf)
			}
			if r.Existence.Yanked == releaseindex.NotYanked {
				c.Yanked = checkPassed
			}
			if slices.ContainsFunc(mo.db.Sources, func(s scanDBSource) bool { return s.Stale }) {
				c.Advisories = checkPassedStale
			}
			switch r.Age.Status {
			case "":
				c.ReleaseAge = checkDisabled
			case cooldown.Older:
				c.ReleaseAge = checkPassed
			}
			j.Checks = c
		}
		out = append(out, j)
	}
	return out
}

// maxShownItems is how many advisories, direct dependencies or rejected
// versions the text names per package.
const maxShownItems = 5

// shortList joins the first items and counts the rest.
func (a *app) shortList(items []string) string {
	n := min(len(items), maxShownItems)
	shown := make([]string, n)
	for i := range shown {
		shown[i] = quote(items[i])
	}
	text := strings.Join(shown, ", ")
	if rest := len(items) - n; rest > 0 {
		text += " " + a.loc.T("remediation_more", map[string]any{"Count": rest})
	}
	return text
}

// writeRemediationText lists the suggested upgrades and, for the other
// packages, why there is none.
func (a *app) writeRemediationText(b *strings.Builder, rs []scanRemediation, minAge string) {
	if len(rs) == 0 {
		return
	}
	b.WriteString("\n" + a.loc.T("remediation_heading", map[string]any{"Count": len(rs)}) + "\n")
	n := a.listLimit(len(rs))
	for i := range rs[:n] {
		a.writeUpgradeText(b, &rs[i], minAge)
	}
	a.writeMore(b, "  ", len(rs)-n)

	// What was not checked is the same for most packages, so the reasons are
	// given once, also for the packages that the list leaves out.
	suggested, yankUnknown, stale := 0, 0, false
	unknown, unseen := map[string]int{}, map[string]int{}
	for i := range rs {
		c := rs[i].Checks
		if c == nil {
			continue
		}
		suggested++
		if c.Yanked != checkPassed {
			yankUnknown++
		}
		stale = stale || c.Advisories == checkPassedStale
		if c.Exists == checkNotChecked {
			key, ok := cooldownReasonKeys[cooldown.Reason(c.ExistsReason)]
			if !ok {
				key = "remediation_exists_only_recent"
			}
			unseen[a.loc.T(key)]++
		}
		switch c.ReleaseAge {
		case checkDisabled:
			unknown[a.loc.T("remediation_age_disabled")]++
		case checkNotChecked:
			key, ok := cooldownReasonKeys[cooldown.Reason(c.ReleaseAgeReason)]
			if !ok {
				key = "remediation_age_not_a_release"
			}
			unknown[a.loc.T(key)]++
		}
	}
	for _, reason := range slices.Sorted(maps.Keys(unknown)) {
		b.WriteString("  " + a.warn(a.loc.T("remediation_age_unknown", map[string]any{"Count": unknown[reason], "Reason": reason})) + "\n")
	}
	for _, reason := range slices.Sorted(maps.Keys(unseen)) {
		b.WriteString("  " + a.warn(a.loc.T("remediation_exists_unknown", map[string]any{"Count": unseen[reason], "Reason": reason})) + "\n")
	}
	if stale {
		b.WriteString("  " + a.warn(a.loc.T("remediation_stale")) + "\n")
	}
	if suggested > 0 {
		key := "remediation_limits_some_yanked"
		switch yankUnknown {
		case 0:
			key = "remediation_limits"
		case suggested:
			key = "remediation_limits_yanked"
		}
		b.WriteString("  " + a.loc.T(key, map[string]any{"Count": yankUnknown}) + "\n")
	}
}

func (a *app) writeUpgradeText(b *strings.Builder, r *scanRemediation, minAge string) {
	line := func(key string, data map[string]any) { b.WriteString("      " + a.loc.T(key, data) + "\n") }
	head := fmt.Sprintf("  %s %s", quote(r.Package.Name), quote(r.Package.Version))
	if r.Target != "" {
		head += " -> " + quote(r.Target)
	}
	head += fmt.Sprintf(" (%s) %s", r.Package.Ecosystem, location(r.Location.Path, r.Location.Line))
	if r.Checks != nil && r.Checks.ReleaseAge != checkPassed {
		head += " " + a.warn(a.loc.T("remediation_tag_age"))
	}
	b.WriteString(head + "\n")
	if r.Target == "" {
		data := map[string]any{"Age": minAge, "Version": quote(r.MinimumSafe)}
		if r.AvailableAfter != nil {
			data["After"] = r.AvailableAfter.Format("2006-01-02 15:04 UTC")
		}
		line(remediationStatusKeys[remediation.Status(r.Status)], data)
	} else {
		line("remediation_settles", map[string]any{"Count": len(r.Advisories), "IDs": a.shortList(r.Advisories)})
	}
	a.writeRejectedText(b, r.Rejected, minAge)
	if r.Command != "" {
		if r.Directory == "." {
			line("remediation_run", map[string]any{"Command": r.Command})
		} else {
			line("remediation_run_in", map[string]any{"Command": r.Command, "Directory": quote(r.Directory)})
		}
	}
	if r.NoCommand != "" {
		line(remediationNoCommandKeys[remediation.NoCommand(r.NoCommand)], map[string]any{"Path": quote(r.Location.Path)})
	}
	if len(r.IntroducedBy) > 0 {
		line("remediation_introduced_by", map[string]any{"Packages": a.shortList(r.IntroducedBy)})
	}
	for _, note := range r.Notes {
		line(remediationNoteKeys[remediation.Note(note)], map[string]any{"Path": location(r.Location.Path, r.Location.Line)})
	}
	if r.Change == string(remediation.ChangeMajor) {
		line("remediation_major", nil)
	}
}

// writeRejectedText names the fixed versions that were passed over, one line
// per reason.
func (a *app) writeRejectedText(b *strings.Builder, rejected []scanRejected, minAge string) {
	var reasons []string
	versions, advisories := map[string][]string{}, map[string][]string{}
	for _, x := range rejected {
		if versions[x.Reason] == nil {
			reasons = append(reasons, x.Reason)
		}
		versions[x.Reason] = append(versions[x.Reason], x.Version)
		for _, id := range x.Advisories {
			if !slices.Contains(advisories[x.Reason], id) {
				advisories[x.Reason] = append(advisories[x.Reason], id)
			}
		}
	}
	for _, reason := range reasons {
		b.WriteString("      " + a.loc.T(remediationRejectKeys[remediation.Rejection(reason)], map[string]any{
			"Versions": a.shortList(versions[reason]), "IDs": a.shortList(advisories[reason]), "Age": minAge,
		}) + "\n")
	}
}

// The messages of each status, rejection, reason and note.
var (
	remediationStatusKeys = map[remediation.Status]string{
		remediation.Waiting:        "remediation_status_waiting",
		remediation.NoFix:          "remediation_status_no_fix",
		remediation.CommitsOnly:    "remediation_status_commits_only",
		remediation.NoneUsable:     "remediation_status_none_usable",
		remediation.DataIncomplete: "remediation_status_data_incomplete",
		remediation.Undecided:      "remediation_status_undecided",
		remediation.OtherSource:    "remediation_status_other_source",
		remediation.Malicious:      "remediation_status_malicious",
	}
	remediationRejectKeys = map[remediation.Rejection]string{
		remediation.RejectAffected:     "remediation_reject_affected",
		remediation.RejectMalicious:    "remediation_reject_malicious",
		remediation.RejectUndetermined: "remediation_reject_undetermined",
		remediation.RejectCooldown:     "remediation_reject_cooldown",
		remediation.RejectNotListed:    "remediation_reject_not_listed",
		remediation.RejectYanked:       "remediation_reject_yanked",
		remediation.RejectAgeUnknown:   "remediation_reject_age_unknown",
		remediation.RejectPrerelease:   "remediation_reject_prerelease",
		remediation.RejectOtherModule:  "remediation_reject_other_module",
	}
	remediationNoCommandKeys = map[remediation.NoCommand]string{
		remediation.Transitive:          "remediation_none_transitive",
		remediation.RelationshipUnknown: "remediation_none_relationship",
		remediation.NotDeclared:         "remediation_none_not_declared",
		remediation.SpecialDeclaration:  "remediation_none_special",
		remediation.SeveralVersions:     "remediation_none_several",
		remediation.Replaced:            "remediation_none_replaced",
		remediation.Overridden:          "remediation_none_overridden",
		remediation.ManifestUnreadable:  "remediation_none_unreadable",
		remediation.EditManifest:        "remediation_none_edit_manifest",
		remediation.EditReference:       "remediation_none_edit_reference",
		remediation.UpgradeGo:           "remediation_none_upgrade_go",
		remediation.NotARelease:         "remediation_none_not_a_release",
		remediation.UnsafeText:          "remediation_none_unsafe",
		remediation.UnsupportedManager:  "remediation_none_unsupported",
	}
	remediationNoteKeys = map[remediation.Note]string{
		remediation.NoteLockOnly:     "remediation_note_lock_only",
		remediation.NoteConstraint:   "remediation_note_constraint",
		remediation.NoteEditPin:      "remediation_note_edit_pin",
		remediation.NoteMayBuild:     "remediation_note_may_build",
		remediation.NoteWorkspaces:   "remediation_note_workspaces",
		remediation.NoteManifestOnly: "remediation_note_manifest_only",
	}
)
