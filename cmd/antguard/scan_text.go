// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// writeScanText writes the human-readable report: what was scanned, the
// findings and gaps of every check, and a closing summary. The summary
// keeps three answers apart: whether the scan completed, what it found, and
// whether the policy accepts that.
func (a *app) writeScanText(w io.Writer, rep scanReport, res *scanner.Result) error {
	s := rep.Summary
	var b strings.Builder
	b.WriteString(a.loc.T("scan_title") + "\n\n")

	coverage := a.loc.T("scan_coverage_complete")
	switch {
	case rep.Coverage.Complete:
	case s.Acknowledged > 0:
		coverage = a.loc.T("scan_coverage_acknowledged", map[string]any{"Gaps": s.Gaps, "Acknowledged": s.Acknowledged})
	default:
		coverage = a.loc.T("scan_coverage_incomplete", map[string]any{"Gaps": s.Gaps})
	}
	coverage = a.exclusionCoverage(coverage, rep.Exclusions, s.Excluded, s.Gaps > 0)
	fields := []textField{
		{a.loc.T("scan_label_target"), quote(rep.Target)},
		{a.loc.T("scan_label_files"), a.loc.T("scan_files_value", map[string]any{
			"Files": s.Files, "Scanned": s.Scanned, "Unsupported": s.Unsupported, "ParseErrors": s.ParseErrors,
		})},
		{a.loc.T("scan_label_packages"), a.loc.T("scan_packages_value", map[string]any{
			"Packages": s.Packages, "Direct": s.Direct, "Transitive": s.Transitive,
		})},
		{a.loc.T("scan_label_coverage"), coverage},
	}
	fields = append(fields, textField{a.loc.T("scan_label_database"), a.databaseText(rep.Database, s.NotMatched)})
	if rep.Database.Status != dbNotNeeded && rep.Database.Status != dbMissing {
		fields = append(fields, textField{a.loc.T("scan_label_matching"), a.loc.T("scan_matching_value", map[string]any{
			"Packages": s.Compared, "Advisories": s.Advisories, "Findings": len(rep.findingsOf(checkAdvisory)), "Undetermined": s.Undetermined,
		})})
	}
	fields = append(fields, a.archivesFields(&rep.Archives)...)
	fields = append(fields, a.mirrorFields(rep.Mirrors)...)
	fields = append(fields, textField{a.loc.T("cooldown_label"), a.cooldownText(rep.Cooldown)})
	fields = append(fields, a.lookupFields(&rep.Cooldown)...)
	if s.Unresolved > 0 {
		fields = append(fields, textField{a.loc.T("scan_label_unresolved"),
			a.loc.T("scan_unresolved_value", map[string]any{"Count": s.Unresolved})})
	}
	writeFields(&b, "", fields)

	// List the gaps: unsupported files, parse errors and incomplete skips.
	// Unsupported files with a current acknowledgement are listed apart.
	type gap struct{ status, path, detail string }
	var gaps, acked []gap
	for _, f := range rep.Coverage.Files {
		if f.Status == string(domain.FileScanned) {
			continue
		}
		status := a.loc.T("scan_status_parse_error")
		if f.Status == string(domain.FileUnsupported) {
			status = a.loc.T("scan_status_unsupported")
		}
		detail := f.Detail
		if ack := f.Acknowledgement; ack != nil {
			exp, _ := time.Parse(time.RFC3339, ack.Expires)
			if !ack.Expired {
				acked = append(acked, gap{path: f.Path, detail: a.loc.T("scan_ack_item", map[string]any{
					"Path": quote(f.Path), "Reason": quote(ack.Reason), "Expires": formatExpiry(exp),
				})})
				continue
			}
			detail = a.loc.T("scan_ack_expired_detail", map[string]any{"Expires": formatExpiry(exp)})
			if f.Detail != "" {
				detail += "; " + f.Detail
			}
		}
		gaps = append(gaps, gap{status, f.Path, detail})
	}
	for _, sk := range res.Skipped {
		if sk.Reason.Incomplete() {
			gaps = append(gaps, gap{a.loc.T("scan_status_skipped"), sk.Path, sk.Detail})
		}
	}
	a.writeExclusionsText(&b, rep.Exclusions)
	if len(gaps) > 0 {
		b.WriteString("\n" + a.loc.T("scan_gaps_heading") + "\n")
		limit := a.listLimit(len(gaps))
		for _, g := range gaps[:limit] {
			line := fmt.Sprintf("  %-13s %s", g.status, quote(g.path))
			if g.detail != "" {
				line += ": " + g.detail
			}
			b.WriteString(line + "\n")
		}
		a.writeMore(&b, "  ", len(gaps)-limit)
	}

	if len(acked) > 0 {
		b.WriteString("\n" + a.loc.T("scan_ack_heading") + "\n")
		for _, g := range acked {
			b.WriteString("  " + g.detail + "\n")
		}
	}
	var unused []string
	for _, ack := range rep.Acknowledgements {
		var why string
		switch ack.Status {
		case ackNotFound:
			why = a.loc.T("scan_ack_not_found")
		case ackParseError:
			why = a.loc.T("scan_ack_parse_error")
		case ackScanned:
			why = a.loc.T("scan_ack_scanned")
		case ackExcluded:
			why = a.loc.T("exclude_ack_excluded")
		default:
			continue
		}
		unused = append(unused, "  "+quote(ack.Path)+": "+why)
	}
	if len(unused) > 0 {
		b.WriteString("\n" + a.loc.T("scan_ack_unused_heading") + "\n" + strings.Join(unused, "\n") + "\n")
	}

	a.writeMatchText(&b, rep)
	a.writeArchivesText(&b, &rep.Archives)
	a.writeRemediationText(&b, rep.Remediations, rep.Cooldown.MinimumReleaseAge)
	a.writeCompromiseText(&b, rep.Compromise, false)
	a.writeCooldownText(&b, &rep)
	a.writeIntegrityText(&b, &rep)
	a.writeConfusionText(&b, &rep)
	a.writeHardeningText(&b, &rep)
	a.writeExceptionsText(&b, rep.Policy)

	if len(rep.Unresolved) > 0 {
		b.WriteString("\n" + a.loc.T("scan_unresolved_heading") + "\n")
		limit := a.listLimit(len(rep.Unresolved))
		for _, u := range rep.Unresolved[:limit] {
			what := u.Name
			if u.Specifier != "" {
				what += " " + u.Specifier
			}
			if u.Source != "" {
				what = strings.TrimSpace(what + " " + u.Source)
			}
			fmt.Fprintf(&b, "  %-8s %s (%s)\n", u.Kind, quote(what), location(u.Path, u.Line))
		}
		a.writeMore(&b, "  ", len(rep.Unresolved)-limit)
	}

	a.writeSummaryText(&b, rep)
	b.WriteString("\n")
	for _, l := range a.resultLines(rep) {
		b.WriteString(l + "\n")
	}
	b.WriteString(a.policyStatusText(rep.Policy) + "\n")

	if a.cfg.LogLevel != config.LogError {
		b.WriteString("\n" + attribution.Terminal() + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Symbols that carry the meaning of a color, so that the report reads the
// same without colors.
const (
	symbolFail = "✖"
	symbolWarn = "!"
	symbolPass = "✔"
)

// riskSymbols has a distinct shape per risk level.
var riskSymbols = map[domain.RiskLevel]string{
	domain.RiskCritical: symbolFail, domain.RiskHigh: "▲", domain.RiskMedium: "●",
	domain.RiskLow: "○", domain.RiskInformational: "·", domain.RiskUnknown: "?",
}

// alert colors a line that reports a failure.
func (a *app) alert(s string) string {
	if a.colorOut {
		return console.Red(s)
	}
	return s
}

// paintRisk colors s by risk level. An unknown level is painted as a
// warning: missing data is not a low risk.
func (a *app) paintRisk(level domain.RiskLevel, s string) string {
	switch level {
	case domain.RiskCritical, domain.RiskHigh:
		return a.alert(s)
	case domain.RiskMedium, domain.RiskUnknown:
		return a.warn(s)
	}
	return s
}

// riskTag is the bracketed level in front of a finding, for example
// "[▲ HIGH]".
func (a *app) riskTag(level domain.RiskLevel) string {
	return "[" + a.paintRisk(level, riskSymbols[level]+" "+strings.ToUpper(a.loc.T(riskKeys[level]))) + "]"
}

// scanTally counts the findings of every check of a report.
type scanTally struct {
	// Total is every finding; Failing, Warning and Accepted split it by
	// policy action.
	Total, Failing, Warning, Accepted int
	// Rated counts the findings with a risk assessment per level. Release
	// cooldown findings have none and are counted in Unrated.
	Rated   map[domain.RiskLevel]int
	Unrated int
	// Vulnerabilities, Fixable, KEV and Ransomware count known
	// vulnerabilities; Malicious counts malicious packages.
	Vulnerabilities, Fixable, KEV, Ransomware, Malicious int
	// Cooldown counts the cooldown findings, TooNew those that no exemption
	// or exception accepted.
	Cooldown, TooNew int
	// Integrity and Confusion count the findings about package sources.
	Integrity, Confusion int
	// Hardening counts the findings about CI workflows.
	Hardening int
}

func tallyFindings(rep *scanReport) scanTally {
	t := scanTally{Rated: map[domain.RiskLevel]int{}}
	count := func(v *scanVerdict) {
		t.Total++
		switch {
		case v == nil || v.Action == domain.PolicyFail:
			// A finding without a verdict is never presented as harmless.
			t.Failing++
		case v.Action == domain.PolicyIgnore:
			t.Accepted++
		default:
			t.Warning++
		}
	}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		count(f.Policy)
		if f.Risk != nil {
			t.Rated[f.Risk.Level]++
		} else {
			t.Unrated++
		}
		switch f.Check {
		case checkIntegrity:
			t.Integrity++
		case checkConfusion:
			t.Confusion++
		case checkHardening:
			t.Hardening++
		case checkCooldown:
			t.Cooldown++
			if f.Release.Status == releaseViolation {
				t.TooNew++
			}
		case checkAdvisory:
			if f.Kind == string(domain.FindingMalicious) {
				t.Malicious++
			} else {
				t.Vulnerabilities++
				if f.Risk.FixAvail {
					t.Fixable++
				}
			}
			if k := f.Risk.KEV; k != nil {
				t.KEV++
				if k.RansomwareUse == string(domain.RansomwareKnown) {
					t.Ransomware++
				}
			}
		}
	}
	return t
}

// writeSummaryText writes the closing counts. A check that did not run is
// shown as not checked, never as zero findings.
func (a *app) writeSummaryText(b *strings.Builder, rep scanReport) {
	t := tallyFindings(&rep)
	if rep.Summary.Packages == 0 && t.Total == 0 {
		return
	}
	b.WriteString("\n" + a.loc.T("scan_summary_heading") + "\n")

	var levels []string
	for _, l := range []domain.RiskLevel{
		domain.RiskCritical, domain.RiskHigh, domain.RiskMedium, domain.RiskLow, domain.RiskInformational, domain.RiskUnknown,
	} {
		n := t.Rated[l]
		if n == 0 && (l == domain.RiskInformational || l == domain.RiskUnknown) {
			continue
		}
		text := fmt.Sprintf("%s %s %d", riskSymbols[l], a.loc.T(riskKeys[l]), n)
		if n > 0 {
			text = a.paintRisk(l, text)
		}
		levels = append(levels, text)
	}
	b.WriteString("  " + strings.Join(levels, "  ") + "\n")

	// flag paints a count that needs attention.
	flag := func(n int, key string, data map[string]any) string {
		text := a.loc.T(key, data)
		if n > 0 {
			return a.alert(text)
		}
		return text
	}
	notChecked := a.warn(a.loc.T("scan_summary_not_checked"))
	matched := rep.Database.Status != dbNotNeeded && rep.Database.Status != dbMissing
	vulns, malicious, kev, fixes := notChecked, notChecked, notChecked, ""
	if matched {
		vulns = strconv.Itoa(t.Vulnerabilities)
		malicious = flag(t.Malicious, "scan_summary_count", map[string]any{"Count": t.Malicious})
		if rep.Database.KEVAvailable {
			kev = flag(t.KEV, "scan_summary_kev_value", map[string]any{"Count": t.KEV, "Ransomware": t.Ransomware})
		} else {
			kev = a.warn(a.updateText("scan_summary_kev_missing"))
		}
		fixes = a.loc.T("scan_summary_fix_value", map[string]any{"Count": t.Fixable, "Total": t.Vulnerabilities})
	}
	if len(rep.Database.MissingEcosystems) > 0 && matched {
		partial := " " + a.warn(a.loc.T("scan_summary_partly", map[string]any{"Ecosystems": strings.Join(rep.Database.MissingEcosystems, ", ")}))
		vulns += partial
		malicious += partial
	}
	fields := []textField{
		{a.loc.T("scan_summary_malicious"), malicious},
		{a.loc.T("scan_summary_vulnerabilities"), vulns},
		{a.loc.T("scan_summary_kev"), kev},
	}
	if t.Vulnerabilities > 0 {
		fields = append(fields,
			textField{a.loc.T("scan_summary_fix"), fixes},
			textField{a.loc.T("scan_summary_reachability"), a.loc.T("scan_summary_reachability_value")})
	}
	cooldown := a.warn(a.loc.T("scan_summary_not_checked"))
	if rep.Cooldown.Enabled {
		cooldown = flag(t.TooNew, "scan_summary_count", map[string]any{"Count": t.TooNew})
		if n := rep.Cooldown.Summary.NotChecked; n > 0 {
			cooldown += " " + a.warn(a.loc.T("scan_summary_cooldown_unknown", map[string]any{"Count": n}))
		}
	}
	fields = append(fields,
		textField{a.loc.T("scan_summary_cooldown", map[string]any{"Age": rep.Cooldown.MinimumReleaseAge}), cooldown},
		textField{a.loc.T("scan_summary_integrity"), a.ruleCountText(t.Integrity, rep.Integrity.Records > 0,
			len(rep.Integrity.NotChecked) > 0)})
	if len(rep.Confusion.Declared) > 0 {
		fields = append(fields, textField{a.loc.T("scan_summary_confusion"),
			a.ruleCountText(t.Confusion, rep.Confusion.Records > 0, len(rep.Confusion.NotChecked) > 0)})
	}
	if rep.Hardening.Workflows+rep.Hardening.Actions > 0 {
		fields = append(fields, textField{a.loc.T("scan_summary_hardening"),
			a.ruleCountText(t.Hardening, true, len(rep.Hardening.NotChecked) > 0)})
	}
	writeFields(b, "  ", fields)
}

// ruleCountText is the summary value of a check with fixed rules.
// examined is false when the check had no entry to look at; gaps is true
// when some entries could not be checked.
func (a *app) ruleCountText(n int, examined, gaps bool) string {
	switch {
	case n == 0 && !examined && gaps:
		return a.warn(a.loc.T("scan_summary_not_checked"))
	case n == 0 && !examined:
		return a.loc.T("scan_summary_nothing_examined")
	}
	text := strconv.Itoa(n)
	if gaps {
		text += " " + a.warn(a.loc.T("scan_summary_some_unchecked"))
	}
	return text
}

// resultLines are the closing lines about the scan and its findings: first
// whether the scan completed, then what it found. A completed scan is never
// worded as a clean result, and a clean result never as proof of safety.
func (a *app) resultLines(rep scanReport) []string {
	s := rep.Summary
	var out []string
	// --allow-partial accepts every gap except files that failed to parse.
	accepted := s.Gaps - s.ParseErrors
	if rep.Coverage.AllowPartial && accepted > 0 {
		out = append(out, a.warn(symbolWarn+" "+a.loc.T("scan_result_partial", map[string]any{"Gaps": accepted})))
	}
	excluded := exclusionsApplied(rep.Exclusions)
	if excluded {
		out = append(out, a.warn(symbolWarn+" "+a.loc.T("exclude_result", map[string]any{"Count": s.Excluded})))
	}
	switch {
	case s.Files == 0 && rep.Exit.Code != domain.ExitIncomplete:
		out = append(out, a.warn(symbolWarn+" "+a.loc.T("scan_result_nothing")))
	case rep.Exit.Code == domain.ExitIncomplete:
		out = append(out, a.alert(symbolFail+" "+a.loc.T("scan_result_incomplete", map[string]any{"Code": int(rep.Exit.Code)})))
	case rep.Coverage.AllowPartial && accepted > 0:
	case s.Acknowledged > 0:
		out = append(out, a.warn(symbolWarn+" "+a.loc.T("scan_result_acknowledged", map[string]any{"Count": s.Acknowledged})))
	case excluded:
		// "Every file found was parsed" would hide the exclusions.
	default:
		out = append(out, symbolPass+" "+a.loc.T("scan_result_complete"))
	}

	t := tallyFindings(&rep)
	if t.Total > 0 {
		text := a.loc.T("scan_verdict_findings", map[string]any{
			"Count": t.Total, "Failing": t.Failing, "Warning": t.Warning, "Accepted": t.Accepted,
		})
		if t.Failing > 0 {
			text = a.alert(symbolFail + " " + text)
		} else {
			text = a.warn(symbolWarn + " " + text)
		}
		out = append(out, text)
	}
	if text := a.matchVerdict(rep); text != "" {
		out = append(out, "  "+text)
	}
	return out
}
