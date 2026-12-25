// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cihardening checks GitHub Actions workflows and composite actions
// for settings that make an attack on the pipeline easier.
//
// A finding is a weakness of the configuration. It is not a known
// vulnerability, and it does not say that anybody used it. The rules read
// the files only and never use the network. A rule that cannot tell from
// the file says so: either the finding is marked [CertaintyPossible] and
// has a lower level, or the place is returned as a [Gap].
package cihardening

import (
	"cmp"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
)

// Rule identifiers. They are stable and part of the report format.
const (
	// RuleUnpinned: an action or a reusable workflow of somebody else is
	// not pinned to a full commit SHA.
	RuleUnpinned = "AG-CI-001"
	// RuleAdvisory: an action has an advisory. It has no findings of its
	// own: vulnerability matching reports the versions that are affected.
	// The actions it cannot decide are a [Gap].
	RuleAdvisory = "AG-CI-002"
	// RuleUntrustedCheckout: a workflow with access to secrets checks out
	// and runs the code of a pull request.
	RuleUntrustedCheckout = "AG-CI-003"
	// RulePermissions: the permissions of the workflow token are not
	// limited.
	RulePermissions = "AG-CI-004"
	// RuleInjection: text that an outsider controls is pasted into a
	// script.
	RuleInjection = "AG-CI-005"
)

// Rules lists every rule in order.
var Rules = []string{RuleUnpinned, RuleAdvisory, RuleUntrustedCheckout, RulePermissions, RuleInjection}

// Model names the fixed rule levels in [domain.Risk.Model].
const Model = "ci-hardening/v1"

const evidenceSource = "ci-hardening"

// Values of the evidence fact "certainty".
const (
	// CertaintyCertain: everything the rule describes is in the file.
	CertaintyCertain = "certain"
	// CertaintyPossible: whether it applies depends on something the file
	// does not show. The fact "reason" says on what.
	CertaintyPossible = "possible"
)

// Values of the evidence fact "issue".
const (
	IssueUnpinned       = "ref_can_move"
	IssueGitHubOwned    = "ref_can_move_github_owned"
	IssueCheckout       = "pull_request_code_checked_out"
	IssueExecution      = "pull_request_code_run"
	IssueLaterStep      = "step_after_checkout"
	IssuePermissionsNot = "permissions_not_set"
	IssuePermissionsAll = "permissions_write_all"
	IssueInjection      = "expression_in_script"
)

// Values of the evidence fact "reason" of a possible finding.
const (
	// ReasonGuarded: a condition, an environment or an earlier check may
	// keep outsiders out.
	ReasonGuarded = "guarded"
	// ReasonExecution: later steps are not known to run the code.
	ReasonExecution = "execution_not_shown"
	// ReasonUpstream: the scanned files do not show that the workflow that
	// starts this one runs for pull requests.
	ReasonUpstream = "upstream_not_known"
	// ReasonTrigger: the event is not known, as in a composite action.
	ReasonTrigger = "trigger_not_known"
	// ReasonUnprivileged: runs for pull requests from forks have no
	// secrets and a read-only token.
	ReasonUnprivileged = "fork_runs_have_no_secrets"
	// ReasonMerge: the text arrives with a push, so somebody with write
	// access accepted it.
	ReasonMerge = "arrives_with_a_push"
	// ReasonNoAccess: the job has a read-only token and names no secret.
	ReasonNoAccess = "job_has_no_secrets"
	// ReasonRefuses: the named release of actions/checkout refuses to check
	// out a pull request from a fork here, unless it is told otherwise.
	ReasonRefuses = "checkout_action_refuses_forks"
	// ReasonCheckoutVersion: a commit does not say which release of
	// actions/checkout it is, so whether it refuses is not known.
	ReasonCheckoutVersion = "checkout_version_not_known"
	// ReasonComment: a check may limit who can start the workflow with a
	// comment, but the pull request can get other code after the comment.
	ReasonComment = "code_can_change_after_comment"
	// ReasonLookup: the commit comes from an earlier step that seems to look
	// up the pull request.
	ReasonLookup = "ref_from_earlier_step"
	// ReasonDefault: the token gets the default permissions of the
	// repository, which are a setting and not part of the file.
	ReasonDefault = "repository_default_not_shown"
)

// Reasons why something could not be checked.
const (
	// GapImpostor: whether a commit belongs to the named repository and not
	// to a fork of it.
	GapImpostor = "impostor_commit"
	// GapLock: the lockfile for actions is not understood, so its
	// workflows are judged as if there were none.
	GapLock = "lockfile_not_understood"
	// GapAdvisory: there was no advisory data for actions.
	GapAdvisory = "advisories_not_compared"
	// GapAdvisoryVersion: the action has advisories, but its ref is a
	// commit or a name that moves, so the version is not known.
	GapAdvisoryVersion = "advisory_version_not_known"
	// GapCheckoutRef: which commit is checked out is only known when the
	// workflow runs.
	GapCheckoutRef = "checkout_ref_not_known"
	// GapCalled: the code of a pull request is passed to another workflow
	// or to a local action, which is not followed.
	GapCalled = "passed_to_other_file"
	// GapCallerAccess: a file that others call checks out a pull request;
	// the caller decides whether secrets are within reach.
	GapCallerAccess = "access_from_caller"
	// GapCaller: a reusable workflow gets its permissions from the caller.
	GapCaller = "permissions_from_caller"
	// GapValue: the script uses an output or an input whose origin is not
	// followed.
	GapValue = "value_not_followed"
	// GapExpression: an expression that is not understood.
	GapExpression = "expression_not_understood"
)

// Gap is what one rule could not check, for one reason.
type Gap struct {
	Rule   string
	Reason string
	// Locations are the places, ordered and without duplicates.
	Locations []domain.Location
}

// Input is what [Check] examines.
type Input struct {
	// Packages are the packages of the scan. Only GitHub Actions are used.
	Packages []domain.Package
	// Files are the parsed workflows and actions.
	Files []*githubactions.File
	// Locks are the lockfiles for actions by the directory of the
	// workflows, with a nil value for one that cannot be read.
	Locks map[string]*githubactions.Lock
	// Compared is true when the packages were matched with advisories for
	// actions. Undecided are then the uses whose action has advisories
	// although its version is not known.
	Compared  bool
	Undecided []domain.Location
}

// Result is the outcome of [Check].
type Result struct {
	// Findings are ordered by [domain.SortFindings].
	Findings []domain.Finding
	// Gaps are ordered by rule and reason.
	Gaps []Gap
	// Workflows and Actions count the examined files.
	Workflows, Actions int
}

// TooComplexError reports a file that would take too long to check, such as
// one whose env values multiply each other.
type TooComplexError struct{ Path string }

func (e *TooComplexError) Error() string {
	return e.Path + ": the jobs and expressions of the file are too complex to check"
}

// Check applies every rule. now is recorded as the evaluation time. It
// returns a [TooComplexError] rather than an incomplete result.
func Check(in Input, now time.Time) (*Result, error) {
	c := &checker{
		now: now.UTC(), findings: map[string]*domain.Finding{},
		gaps: map[[2]string]map[domain.Location]bool{}, files: in.Files, locks: in.Locks,
		called: map[domain.Location]bool{},
	}
	for dir, l := range in.Locks {
		if l == nil {
			c.gap(RuleUnpinned, GapLock, domain.Location{Path: path.Join(dir, githubactions.LockName), Line: 1})
		}
	}
	for _, f := range in.Files {
		for _, j := range f.Jobs {
			if f.Workflow && j.Uses.Text != "" {
				c.called[domain.Location{Path: f.Path, Line: j.Uses.Line}] = true
			}
		}
	}
	res := &Result{}
	c.compared = in.Compared
	for _, l := range in.Undecided {
		c.gap(RuleAdvisory, GapAdvisoryVersion, l)
	}
	for i := range in.Packages {
		c.pinning(&in.Packages[i])
	}
	for _, f := range in.Files {
		if f.Workflow {
			res.Workflows++
			c.permissions(f)
		} else {
			res.Actions++
		}
		w := newWorkflow(c, f)
		w.checkouts()
		w.injections()
		if w.meter.used > maxWork {
			return nil, &TooComplexError{Path: f.Path}
		}
	}
	return res, c.finish(res)
}

type checker struct {
	now      time.Time
	files    []*githubactions.File
	locks    map[string]*githubactions.Lock
	compared bool
	// called holds the places where a job calls a reusable workflow.
	called   map[domain.Location]bool
	findings map[string]*domain.Finding
	// gaps holds the locations by rule and reason.
	gaps map[[2]string]map[domain.Location]bool
}

func (c *checker) gap(rule, reason string, loc domain.Location) {
	k := [2]string{rule, reason}
	if c.gaps[k] == nil {
		c.gaps[k] = map[domain.Location]bool{}
	}
	c.gaps[k][loc] = true
}

// report is one place a rule fired at.
type report struct {
	rule  string
	level domain.RiskLevel
	loc   domain.Location
	pkg   *domain.Package
	// what tells findings of the same rule and file apart. It must not
	// change when lines move.
	what  []string
	facts map[string]string
}

// add records a finding. Places with the same identity are one finding with
// one evidence item each.
func (c *checker) add(r report) {
	// Names and references come from the file and can hold a URL with a
	// credential.
	quoted := make([]string, len(r.what))
	for i, w := range r.what {
		quoted[i] = strconv.Quote(registryurl.RedactText(w))
	}
	what := strings.Join(quoted, " ")
	purl := ""
	if r.pkg != nil {
		purl = r.pkg.PURL.ToString()
	}
	for k, v := range r.facts {
		if v == "" {
			delete(r.facts, k)
			continue
		}
		r.facts[k] = registryurl.RedactText(v)
	}
	loc := r.loc
	ev := domain.Evidence{Kind: domain.EvidenceWorkflow, Source: evidenceSource, Location: &loc, Facts: r.facts}
	key := strings.Join([]string{r.rule, loc.Path, purl, what}, "\x00")
	if f, ok := c.findings[key]; ok {
		f.Evidence = append(f.Evidence, ev)
		f.Risk.Level = max(f.Risk.Level, r.level)
		return
	}
	f := &domain.Finding{
		Kind: domain.FindingRule, RuleID: r.rule, Location: loc, Discriminator: what,
		Evidence: []domain.Evidence{ev},
		Risk:     domain.Risk{Level: r.level, Model: Model, Rules: []string{r.rule}, EvaluatedAt: c.now},
	}
	if r.pkg != nil {
		p := *r.pkg
		f.Package = &p
		f.Confidence.PackageIdentification = domain.ConfidenceHigh
	}
	c.findings[key] = f
}

func (c *checker) finish(res *Result) error {
	for _, f := range c.findings {
		if err := f.AssignID(); err != nil {
			return fmt.Errorf("%s %s: %w", f.RuleID, f.Location.Path, err)
		}
		if err := f.Validate(); err != nil {
			return fmt.Errorf("%s %s: %w", f.RuleID, f.Location.Path, err)
		}
		res.Findings = append(res.Findings, *f)
	}
	// Readable order within a level; the identifiers are hashes.
	slices.SortFunc(res.Findings, func(a, b domain.Finding) int {
		return cmp.Or(
			cmp.Compare(b.Risk.Level, a.Risk.Level),
			strings.Compare(a.RuleID, b.RuleID),
			compareLocations(a.Location, b.Location),
			strings.Compare(string(a.ID), string(b.ID)),
		)
	})
	for k, locs := range c.gaps {
		g := Gap{Rule: k[0], Reason: k[1]}
		for l := range locs {
			g.Locations = append(g.Locations, l)
		}
		slices.SortFunc(g.Locations, compareLocations)
		res.Gaps = append(res.Gaps, g)
	}
	slices.SortFunc(res.Gaps, func(a, b Gap) int {
		return cmp.Or(strings.Compare(a.Rule, b.Rule), strings.Compare(a.Reason, b.Reason))
	})
	return nil
}

func compareLocations(a, b domain.Location) int {
	return cmp.Or(strings.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line))
}

// pinning applies [RuleUnpinned] and records what the network would have to
// tell.
func (c *checker) pinning(p *domain.Package) {
	if p.Ecosystem != domain.EcosystemGitHubActions {
		return
	}
	kind := domain.ClassifyGitRef(p.Version)
	issue, level := IssueUnpinned, domain.RiskMedium
	if owner, _, _ := strings.Cut(strings.ToLower(p.Name), "/"); owner == "actions" || owner == "github" {
		// GitHub runs the workflow anyway; its own actions add no other
		// party to trust.
		issue, level = IssueGitHubOwned, domain.RiskLow
	}
	for _, o := range p.Origins {
		if !c.compared {
			c.gap(RuleAdvisory, GapAdvisory, o.Location)
		}
		if lock, name := c.lockOf(o.Location.Path); lock.Covers(name, p.Name, p.Version) && !c.called[o.Location] {
			continue // GitHub runs the recorded commit and checks its origin
		}
		if kind == domain.GitRefCommit {
			c.gap(RuleUnpinned, GapImpostor, o.Location)
			continue
		}
		c.add(report{rule: RuleUnpinned, level: level, loc: o.Location, pkg: p, facts: map[string]string{
			"issue": issue, "certainty": CertaintyCertain, "uses": o.Resolved, "ref_kind": string(kind),
		}})
	}
}

// lockOf returns the lockfile next to a workflow and the name the workflow
// has in it.
func (c *checker) lockOf(file string) (*githubactions.Lock, string) {
	dir, base := path.Split(file)
	return c.locks[path.Clean(dir)], path.Join(".github/workflows", base)
}

// permissions applies [RulePermissions] to a workflow.
func (c *checker) permissions(f *githubactions.File) {
	if len(f.Jobs) == 0 {
		return
	}
	called, onlyCalled := false, len(f.Triggers) > 0
	documented := false
	for _, t := range f.Triggers {
		if t.Event == "workflow_call" {
			called = true
		} else {
			onlyCalled = false
		}
		// The documentation promises a read and write token for this
		// event, whatever the default of the repository is.
		documented = documented || t.Event == "pull_request_target"
	}
	reported := false
	for _, j := range f.Jobs {
		p, line := j.Permissions, j.Line
		if p == nil {
			p = f.Permissions
		}
		loc := domain.Location{Path: f.Path, Line: line}
		facts := map[string]string{"certainty": CertaintyCertain, "job": j.ID}
		switch {
		case p != nil && p.All == "write-all":
			loc.Line = p.Line
			if p == f.Permissions {
				if reported {
					continue // one line of the file, reported once
				}
				reported = true
				delete(facts, "job")
			}
			facts["issue"] = IssuePermissionsAll
			c.add(report{rule: RulePermissions, level: domain.RiskMedium, loc: loc, what: []string{IssuePermissionsAll}, facts: facts})
		case p != nil:
		case onlyCalled:
			c.gap(RulePermissions, GapCaller, loc)
		default:
			if called {
				c.gap(RulePermissions, GapCaller, loc)
			}
			facts["issue"] = IssuePermissionsNot
			level := domain.RiskLow
			if documented {
				level = domain.RiskMedium
			} else {
				facts["certainty"], facts["reason"] = CertaintyPossible, ReasonDefault
			}
			c.add(report{rule: RulePermissions, level: level, loc: loc, what: []string{IssuePermissionsNot}, facts: facts})
		}
	}
}
