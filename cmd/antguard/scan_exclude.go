// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// scanExclusion is one scope.exclude entry and what it left out.
type scanExclusion struct {
	// Path is as configured: a directory ends with a slash.
	Path    string `json:"path"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
	// Status is applied, expired, not_found, wrong_type or no_effect.
	Status string `json:"status"`
	// Files are the manifests and lockfiles that were not read. When
	// FilesComplete is false there can be more.
	Files         []scanExcludedFile `json:"files"`
	FilesComplete bool               `json:"files_complete"`
	// UsedBy are scanned files that refer to an excluded path.
	UsedBy []string `json:"used_by"`
	// SimilarPath exists and differs only in letter case or Unicode
	// normalization.
	SimilarPath string `json:"similar_path,omitempty"`
}

type scanExcludedFile struct {
	Path      string `json:"path"`
	Ecosystem string `json:"ecosystem,omitempty"`
}

// scanExclusions returns the excluded paths of the configuration. Like an
// acknowledgement, an exclusion can last at most
// [config.MaxExclusionTerm] from now.
func (a *app) scanExclusions(now time.Time) ([]scanner.Exclusion, error) {
	var out []scanner.Exclusion
	for _, e := range a.cfg.Scope.Exclude {
		if e.Expires.Sub(now) > config.MaxExclusionTerm {
			return nil, exitcode.New(domain.ReasonConfigInvalid, fmt.Errorf("%s", a.loc.T("exclude_err_term", map[string]any{
				"Path":    quote(e.Path),
				"Expires": formatExpiry(e.Expires),
				"Days":    int(config.MaxExclusionTerm / (24 * time.Hour)),
			})))
		}
		name, dir := strings.CutSuffix(e.Path, "/")
		out = append(out, scanner.Exclusion{Path: name, Dir: dir, Reason: e.Reason, Expires: e.Expires})
	}
	return out, nil
}

func newExclusionReport(res *scanner.Result) []scanExclusion {
	var out []scanExclusion
	for _, o := range res.Exclusions {
		x := scanExclusion{
			Path: o.Path, Reason: o.Reason, Expires: o.Expires.UTC().Format(time.RFC3339), Status: string(o.Status),
			Files: []scanExcludedFile{}, FilesComplete: !o.Incomplete, UsedBy: append([]string{}, o.UsedBy...),
			SimilarPath: o.Similar,
		}
		if o.Dir {
			x.Path += "/"
		}
		for _, f := range o.Files {
			x.Files = append(x.Files, scanExcludedFile{Path: f.Path, Ecosystem: string(f.Ecosystem)})
		}
		out = append(out, x)
	}
	return out
}

func countExcluded(list []scanExclusion) int {
	n := 0
	for _, e := range list {
		n += len(e.Files)
	}
	return n
}

func exclusionsApplied(list []scanExclusion) bool {
	return slices.ContainsFunc(list, func(e scanExclusion) bool { return e.Status == string(scanner.ExclusionApplied) })
}

// exclusionCoverage qualifies the coverage value of a text report: with an
// exclusion in effect it never reads "complete".
func (a *app) exclusionCoverage(value string, list []scanExclusion, files int, gaps bool) string {
	switch {
	case !exclusionsApplied(list):
		return value
	case gaps:
		return value + "; " + a.loc.T("exclude_coverage_also", map[string]any{"Count": files})
	}
	return a.loc.T("exclude_coverage", map[string]any{"Count": files})
}

// writeExclusionsText lists what the exclusions left out and the entries
// that do not apply.
func (a *app) writeExclusionsText(b *strings.Builder, list []scanExclusion) {
	var applied, unused []string
	for _, e := range list {
		exp, _ := time.Parse(time.RFC3339, e.Expires)
		var why string
		switch scanner.ExclusionStatus(e.Status) {
		case scanner.ExclusionApplied:
			applied = append(applied, "  "+a.loc.T("exclude_item", map[string]any{
				"Path": quote(e.Path), "Reason": quote(e.Reason), "Expires": formatExpiry(exp), "Count": len(e.Files),
			}))
			if strings.HasSuffix(e.Path, "/") {
				n := a.listLimit(len(e.Files))
				for _, f := range e.Files[:n] {
					applied = append(applied, "    "+quote(f.Path))
				}
				if rest := len(e.Files) - n; rest > 0 {
					applied = append(applied, "    "+a.loc.T("scan_gaps_more", map[string]any{"Count": rest}))
				}
			}
			if !e.FilesComplete {
				applied = append(applied, "    "+a.warn(a.loc.T("exclude_files_incomplete")))
			}
			if len(e.UsedBy) > 0 {
				n := a.listLimit(len(e.UsedBy))
				users := make([]string, n)
				for i, p := range e.UsedBy[:n] {
					users[i] = quote(p)
				}
				applied = append(applied, "    "+a.warn(a.loc.T("exclude_used_by", map[string]any{
					"Count": len(e.UsedBy), "Files": strings.Join(users, ", "),
				})))
			}
			continue
		case scanner.ExclusionExpired:
			why = a.loc.T("exclude_expired", map[string]any{"Expires": formatExpiry(exp)})
		case scanner.ExclusionWrongType:
			why = a.loc.T("exclude_wrong_type")
		case scanner.ExclusionNoEffect:
			why = a.loc.T("exclude_no_effect")
		default:
			why = a.loc.T("exclude_not_found")
			if e.SimilarPath != "" {
				// Escaped, because the two can look the same.
				why += "; " + a.loc.T("exclude_similar", map[string]any{"Path": strconv.QuoteToASCII(e.SimilarPath)})
			}
		}
		unused = append(unused, "  "+quote(e.Path)+": "+why)
	}
	if len(applied) > 0 {
		b.WriteString("\n" + a.loc.T("exclude_heading") + "\n" + strings.Join(applied, "\n") + "\n")
	}
	if len(unused) > 0 {
		b.WriteString("\n" + a.loc.T("exclude_unused_heading") + "\n" + strings.Join(unused, "\n") + "\n")
	}
}
