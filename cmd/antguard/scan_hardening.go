// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cihardening"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// scanHardening is the CI hardening part of the scan report.
type scanHardening struct {
	// Workflows and Actions count the examined files.
	Workflows int `json:"workflows"`
	Actions   int `json:"actions"`
	// NotChecked lists what the rules could not check, so that it is never
	// mistaken for a passed check.
	NotChecked []scanHardeningGap `json:"not_checked"`
}

type scanHardeningGap struct {
	RuleID    string         `json:"rule_id"`
	Reason    string         `json:"reason"`
	Locations []scanLocation `json:"locations"`
}

// checkHardening applies the CI hardening rules to the workflows and
// actions that the scan of target parsed.
func (a *app) checkHardening(ctx context.Context, target string, res *scanner.Result, mo *matchOutcome, now time.Time) (*cihardening.Result, error) {
	var in cihardening.Input
	for _, n := range res.Graph.Nodes() {
		in.Packages = append(in.Packages, n.Package)
	}
	if mo.result != nil && !slices.Contains(mo.db.MissingEcosystems, string(domain.EcosystemGitHubActions)) {
		in.Compared = true
		for _, n := range mo.result.NotChecked {
			if n.Ecosystem == domain.EcosystemGitHubActions && len(n.Advisories) > 0 {
				in.Undecided = append(in.Undecided, n.Location)
			}
		}
	}
	var paths []string
	for _, f := range res.Coverage.Files {
		if f.Ecosystem == domain.EcosystemGitHubActions && f.Status == domain.FileScanned {
			paths = append(paths, f.Path)
		}
	}
	if len(paths) > 0 {
		root, err := os.OpenRoot(a.targetDir(target))
		if err != nil {
			return nil, a.hardeningError(target, err)
		}
		defer root.Close()
		fsys := scanner.NewFS(root, scanner.DefaultMaxFileSize)
		for _, p := range paths {
			f, err := githubactions.Read(ctx, fsys, p)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil {
				// The scan parsed this file a moment ago.
				return nil, a.hardeningError(p, err)
			}
			in.Files = append(in.Files, f)
		}
		if in.Locks, err = actionLocks(ctx, fsys, in.Files, res.Exclusions); err != nil {
			return nil, err
		}
	}
	out, err := cihardening.Check(in, now)
	var complex *cihardening.TooComplexError
	if errors.As(err, &complex) {
		return nil, exitcode.New(domain.ReasonScanError, errors.New(a.loc.T("hardening_err_complex", map[string]any{"Path": quote(complex.Path)})))
	}
	return out, err
}

// excluded reports whether an exclusion in effect covers the file p.
func excluded(list []scanner.ExclusionOutcome, p string) bool {
	return slices.ContainsFunc(list, func(e scanner.ExclusionOutcome) bool {
		switch e.Status {
		case scanner.ExclusionExpired, scanner.ExclusionWrongType, scanner.ExclusionNotFound:
			return false
		}
		return e.Path == p || e.Dir && strings.HasPrefix(p, e.Path+"/")
	})
}

// actionLocks reads the lockfiles for actions next to the workflows. One
// that cannot be read hides nothing: it is nil, and the rules say so.
func actionLocks(ctx context.Context, fsys fs.FS, files []*githubactions.File, exclusions []scanner.ExclusionOutcome) (map[string]*githubactions.Lock, error) {
	out := map[string]*githubactions.Lock{}
	for _, f := range files {
		dir := path.Dir(f.Path)
		if _, done := out[dir]; done || !f.Workflow {
			continue
		}
		name := path.Join(dir, githubactions.LockName)
		if excluded(exclusions, name) {
			continue
		}
		lock, err := githubactions.ReadLock(ctx, fsys, name)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			lock = nil
		}
		out[dir] = lock
	}
	return out, nil
}

func (a *app) hardeningError(name string, err error) error {
	return exitcode.New(domain.ReasonScanError, errors.New(a.loc.T("hardening_err_read", map[string]any{
		"Path": quote(name), "Error": registryurl.RedactText(err.Error()),
	})))
}

func newHardeningReport(r *cihardening.Result) scanHardening {
	out := scanHardening{Workflows: r.Workflows, Actions: r.Actions, NotChecked: []scanHardeningGap{}}
	for _, g := range r.Gaps {
		gap := scanHardeningGap{RuleID: g.Rule, Reason: g.Reason, Locations: []scanLocation{}}
		for _, l := range g.Locations {
			gap.Locations = append(gap.Locations, scanLocation{Path: l.Path, Line: l.Line})
		}
		out.NotChecked = append(out.NotChecked, gap)
	}
	return out
}

// Messages by the "issue" and the "reason" of a finding, by rule and by the
// reason of a missing check.
var (
	hardeningIssueKeys = map[string]string{
		cihardening.IssueUnpinned:       "hardening_issue_unpinned",
		cihardening.IssueGitHubOwned:    "hardening_issue_github_owned",
		cihardening.IssueCheckout:       "hardening_issue_checkout",
		cihardening.IssuePermissionsNot: "hardening_issue_permissions_not_set",
		cihardening.IssuePermissionsAll: "hardening_issue_permissions_write_all",
		cihardening.IssueInjection:      "hardening_issue_injection",
	}
	hardeningPossibleKeys = map[string]string{
		cihardening.IssueCheckout:       "hardening_possible_checkout",
		cihardening.IssuePermissionsNot: "hardening_possible_permissions_not_set",
		cihardening.IssueInjection:      "hardening_possible_injection",
	}
	hardeningReasonKeys = map[string]string{
		cihardening.ReasonGuarded:         "hardening_reason_guarded",
		cihardening.ReasonExecution:       "hardening_reason_execution",
		cihardening.ReasonUpstream:        "hardening_reason_upstream",
		cihardening.ReasonTrigger:         "hardening_reason_trigger",
		cihardening.ReasonUnprivileged:    "hardening_reason_unprivileged",
		cihardening.ReasonMerge:           "hardening_reason_merge",
		cihardening.ReasonNoAccess:        "hardening_reason_no_access",
		cihardening.ReasonDefault:         "hardening_reason_default",
		cihardening.ReasonRefuses:         "hardening_reason_refuses",
		cihardening.ReasonCheckoutVersion: "hardening_reason_checkout_version",
		cihardening.ReasonComment:         "hardening_reason_comment",
		cihardening.ReasonLookup:          "hardening_reason_lookup",
	}
	hardeningFixKeys = map[string]string{
		cihardening.RuleUnpinned:          "hardening_fix_unpinned",
		cihardening.RuleUntrustedCheckout: "hardening_fix_checkout",
		cihardening.RulePermissions:       "hardening_fix_permissions",
		cihardening.RuleInjection:         "hardening_fix_injection",
	}
	hardeningGapKeys = map[string]string{
		cihardening.GapImpostor:        "hardening_gap_impostor",
		cihardening.GapLock:            "hardening_gap_lock",
		cihardening.GapAdvisoryVersion: "hardening_gap_advisory_version",
		cihardening.GapAdvisory:        "hardening_gap_advisory",
		cihardening.GapCheckoutRef:     "hardening_gap_checkout_ref",
		cihardening.GapCalled:          "hardening_gap_called",
		cihardening.GapCaller:          "hardening_gap_caller",
		cihardening.GapCallerAccess:    "hardening_gap_caller_access",
		cihardening.GapValue:           "hardening_gap_value",
		cihardening.GapExpression:      "hardening_gap_expression",
	}
)

// writeHardeningText adds the CI hardening section to the text report.
func (a *app) writeHardeningText(b *strings.Builder, rep *scanReport) {
	h, findings := rep.Hardening, rep.findingsOf(checkHardening)
	if h.Workflows+h.Actions == 0 && len(findings) == 0 {
		return
	}
	b.WriteString("\n" + a.loc.T("hardening_heading", map[string]any{
		"Workflows": h.Workflows, "Actions": h.Actions, "Count": len(findings),
	}) + "\n")
	limit := a.listLimit(len(findings))
	fixed := map[string]bool{}
	for _, f := range findings[:limit] {
		first := f.Evidence[0].Facts
		head := fmt.Sprintf("  %s %s", a.riskTag(f.Risk.Level), f.RuleID)
		if p := f.Package; p != nil {
			head += fmt.Sprintf("  %s@%s", quoteASCII(p.Name), quoteASCII(p.Version))
		}
		b.WriteString(head + "\n")
		key := hardeningIssueKeys[first["issue"]]
		if first["certainty"] == cihardening.CertaintyPossible {
			key = hardeningPossibleKeys[first["issue"]]
		}
		text := a.loc.T(key)
		if r := first["reason"]; r != "" {
			text += ": " + a.loc.T(hardeningReasonKeys[r])
		}
		b.WriteString("      " + text + "\n")
		places := a.listLimit(len(f.Evidence))
		for _, e := range f.Evidence[:places] {
			b.WriteString("      " + a.hardeningPlace(e) + "\n")
		}
		a.writeMore(b, "      ", len(f.Evidence)-places)
		if !fixed[f.RuleID] {
			fixed[f.RuleID] = true
			b.WriteString("      " + a.loc.T(hardeningFixKeys[f.RuleID]) + "\n")
		}
		b.WriteString(a.verdictText(f.Policy))
	}
	a.writeMore(b, "  ", len(findings)-limit)
	if len(h.NotChecked) == 0 {
		return
	}
	b.WriteString("  " + a.loc.T("hardening_not_checked_heading") + "\n")
	for _, g := range h.NotChecked {
		b.WriteString("    " + g.RuleID + ": " + a.loc.T(hardeningGapKeys[g.Reason], map[string]any{"Count": len(g.Locations)}) + "\n")
	}
}

// hardeningPlace is one evidence item: the place, the job and step, and the
// value that is reported.
func (a *app) hardeningPlace(e scanEvidence) string {
	where := fmt.Sprintf("%s:%d", e.Location.Path, e.Location.Line)
	out := a.loc.T("scan_finding_file", map[string]any{"Path": quote(where)})
	var parts []string
	if s := e.Facts["job"]; s != "" {
		parts = append(parts, a.loc.T("hardening_job", map[string]any{"Job": quoteASCII(s)}))
	}
	if s := e.Facts["step"]; s != "" {
		parts = append(parts, a.loc.T("hardening_step", map[string]any{"Step": quote(s)}))
	}
	if s := e.Facts["trigger"]; s != "" {
		parts = append(parts, a.loc.T("hardening_trigger", map[string]any{"Trigger": quoteASCII(s)}))
	}
	switch e.Facts["issue"] {
	case cihardening.IssueExecution:
		parts = append(parts, a.loc.T("hardening_place_execution"))
	case cihardening.IssueLaterStep:
		parts = append(parts, a.loc.T("hardening_place_later"))
	default:
		if s := e.Facts["context"]; s != "" {
			parts = append(parts, quoteASCII(s))
		}
	}
	if len(parts) == 0 {
		return out
	}
	return out + ": " + strings.Join(parts, ", ")
}
