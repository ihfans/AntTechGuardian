// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/engine/compromise"
)

// maxGuides is how many guides the text output shows without --verbose.
const maxGuides = 5

// Messages of the guidance for malicious packages.
var (
	secretKeys = map[string]string{
		compromise.SecretAll:        "compromise_secret_all",
		compromise.SecretNPM:        "compromise_secret_npm",
		compromise.SecretPyPI:       "compromise_secret_pypi",
		compromise.SecretGitHub:     "compromise_secret_github",
		compromise.SecretGit:        "compromise_secret_git",
		compromise.SecretCloud:      "compromise_secret_cloud",
		compromise.SecretSSH:        "compromise_secret_ssh",
		compromise.SecretKubernetes: "compromise_secret_kubernetes",
		compromise.SecretVault:      "compromise_secret_vault",
		compromise.SecretDocker:     "compromise_secret_docker",
		compromise.SecretEnv:        "compromise_secret_env",
		compromise.SecretCI:         "compromise_secret_ci",
		compromise.SecretBrowser:    "compromise_secret_browser",
		compromise.SecretWallet:     "compromise_secret_wallet",
		compromise.SecretChat:       "compromise_secret_chat",
		compromise.SecretPasswords:  "compromise_secret_passwords",
		compromise.SecretDatabase:   "compromise_secret_database",
		compromise.SecretAPIKey:     "compromise_secret_api_key",
		compromise.SecretSigning:    "compromise_secret_signing",
	}
	behaviorKeys = map[string]string{
		compromise.BehaviorSpreads:  "compromise_behavior_spreads",
		compromise.BehaviorPersists: "compromise_behavior_persists",
		compromise.BehaviorRemote:   "compromise_behavior_remote",
		compromise.BehaviorSteals:   "compromise_behavior_steals",
	}
	environmentKeys = map[string]string{
		envDeveloper:  "compromise_env_developer",
		envCI:         "compromise_env_ci",
		envContainers: "compromise_env_containers",
		envDeployed:   "compromise_env_deployed",
	}
	historyReasonKeys = map[string]string{
		compromise.ReasonNoRepository: "compromise_reason_no_repository",
		compromise.ReasonGitFile:      "compromise_reason_git_file",
		compromise.ReasonUnsupported:  "compromise_reason_unsupported",
		compromise.ReasonNoCommits:    "compromise_reason_no_commits",
		compromise.ReasonUntracked:    "compromise_reason_untracked",
		compromise.ReasonUncommitted:  "compromise_reason_uncommitted",
		compromise.ReasonShallow:      "compromise_reason_shallow",
		compromise.ReasonMissing:      "compromise_reason_missing",
		compromise.ReasonCorrupt:      "compromise_reason_corrupt",
		compromise.ReasonLimit:        "compromise_reason_limit",
		compromise.ReasonUnreadable:   "compromise_reason_unreadable",
		compromise.ReasonDate:         "compromise_reason_date",
		compromise.ReasonFailed:       "compromise_reason_failed",
	}
	unreadKeys = map[string]string{
		compromise.UnreadLink:    "compromise_unread_link",
		compromise.UnreadFile:    "compromise_unread_file",
		compromise.UnreadInvalid: "compromise_unread_invalid",
		compromise.UnreadDepth:   "compromise_unread_depth",
	}
	archiveKeys = map[string]string{
		compromise.ArchiveSame:          "compromise_archive_same",
		compromise.ArchiveDifferent:     "compromise_archive_different",
		compromise.ArchiveNotRecorded:   "compromise_archive_not_recorded",
		compromise.ArchiveNoHash:        "compromise_archive_no_hash",
		compromise.ArchiveNotComparable: "compromise_archive_not_comparable",
	}
	matchBasisKeys = map[string]string{
		compromise.BasisData:   "compromise_match_path_data",
		compromise.BasisText:   "compromise_match_path_text",
		compromise.BasisReport: "compromise_match_path_report",
	}
)

// writeCompromiseText adds the guidance to a text report. The scan shows a
// summary; explain (full) also shows the advisory text behind each
// conclusion and what could not be checked.
func (a *app) writeCompromiseText(b *strings.Builder, c *scanCompromise, full bool) {
	if c == nil {
		return
	}
	b.WriteString("\n" + a.loc.T("compromise_heading") + "\n")
	b.WriteString("  " + a.warn(a.loc.T("compromise_removal")) + "\n")
	b.WriteString("  " + a.loc.T("compromise_steps", map[string]any{"URL": a.loc.T("compromise_response_url")}) + "\n")
	if c.Error != "" {
		b.WriteString("  " + a.warn(a.loc.T("compromise_no_records", map[string]any{"Error": prose(c.Error)})) + "\n")
	}
	n := len(c.Guides)
	if a.cfg.LogLevel != config.LogInfo && a.cfg.LogLevel != config.LogDebug {
		n = min(n, maxGuides)
	}
	for i := range c.Guides[:n] {
		a.writeGuide(b, c, &c.Guides[i], full)
	}
	a.writeMore(b, "  ", len(c.Guides)-n)
}

func (a *app) writeGuide(b *strings.Builder, c *scanCompromise, g *scanGuide, full bool) {
	line := func(indent, s string) { b.WriteString(indent + s + "\n") }
	id := quote(g.Advisories[0])
	key := "compromise_not_found"
	if slices.ContainsFunc(g.Installed.Copies, func(x scanCopy) bool { return x.Status == compromise.CopyMalicious }) {
		key = "compromise_only_installed"
	}
	head := id + ": " + a.loc.T(key)
	if p := g.Package; p != nil {
		head = quote(p.Name) + " " + quote(p.Version) + " (" + p.Ecosystem + "), " + id
	}
	line("\n  ", head)
	n := a.listLimit(len(g.Lockfiles))
	for i := range g.Lockfiles[:n] {
		line("    ", a.exposureText(&g.Lockfiles[i]))
	}
	a.writeMore(b, "    ", len(g.Lockfiles)-n)

	var where []string
	for _, e := range g.Environments {
		s := a.loc.T(environmentKeys[e.Kind])
		if len(e.Files) > 0 {
			s += " (" + a.fileList(e.Files) + ")"
		}
		where = append(where, s)
	}
	line("    ", a.loc.T("compromise_environments", map[string]any{"List": strings.Join(where, ", ")}))

	a.writeSecrets(b, c, g, full)
	for _, s := range g.Behaviors {
		// Named secrets already say that something was stolen.
		if s.Kind == compromise.BehaviorSteals && g.Secrets.Basis == basisText {
			continue
		}
		line("    ", a.loc.T(behaviorKeys[s.Kind]))
		if full {
			line("      ", a.excerptText(s))
		}
	}
	a.writeInstalled(b, c, g, full)
	a.writeArchives(b, g, full)
	a.writeIndicators(b, c, g, full)
	if !full {
		line("    ", a.loc.T("compromise_more", map[string]any{"ID": id}))
	}
}

// writeInstalled shows the installed copies of a package, and where they were
// searched for.
func (a *app) writeInstalled(b *strings.Builder, c *scanCompromise, g *scanGuide, full bool) {
	line := func(indent, s string) { b.WriteString(indent + s + "\n") }
	s := &c.InstalledSearch
	if !g.Installed.Searched {
		if s.Status == searchFailed {
			line("    ", a.warn(a.loc.T("compromise_installed_failed", map[string]any{"Error": prose(s.Error)})))
		} else {
			line("    ", a.loc.T("compromise_installed_not_supported"))
		}
		return
	}
	data := map[string]any{"NodeModules": s.NodeModules, "SitePackages": s.SitePackages, "Packages": s.Packages}
	var shown, others []scanCopy
	for _, x := range g.Installed.Copies {
		if x.Status == compromise.CopyOther {
			others = append(others, x)
		} else {
			shown = append(shown, x)
		}
	}
	switch {
	case len(shown) > 0:
		data["Count"] = len(shown)
		text := a.loc.T("compromise_installed_found", data)
		if a.colorOut {
			text = console.Red(text)
		}
		line("    ", text)
		n := a.listLimit(len(shown))
		for _, x := range shown[:n] {
			line("      ", a.copyText(&x))
		}
		a.writeMore(b, "      ", len(shown)-n)
	case s.NodeModules+s.SitePackages+s.Unread == 0 && s.Limit == "":
		line("    ", a.loc.T("compromise_installed_no_place"))
	default:
		line("    ", a.loc.T("compromise_installed_none", data))
	}
	if full && len(others) > 0 {
		line("    ", a.loc.T("compromise_installed_others"))
		n := a.listLimit(len(others))
		for _, x := range others[:n] {
			line("      ", a.copyText(&x))
		}
		a.writeMore(b, "      ", len(others)-n)
	}
	if g.Installed.CopiesOmitted > 0 {
		line("    ", a.warn(a.loc.T("compromise_installed_omitted", map[string]any{"Count": g.Installed.CopiesOmitted})))
	}
	if s.Limit != "" {
		line("    ", a.warn(a.loc.T("compromise_installed_limit")))
	}
	if s.Unread > 0 {
		line("    ", a.warn(a.loc.T("compromise_installed_unread", map[string]any{"Count": s.Unread})))
		shown := s.UnreadPaths
		if !full {
			shown = shown[:min(len(shown), 3)]
		}
		n := a.listLimit(len(shown))
		for _, u := range shown[:n] {
			line("      ", quote(u.Path)+": "+a.loc.T(unreadKeys[u.Reason]))
		}
		a.writeMore(b, "      ", s.Unread-n)
	}
	if full {
		line("    ", a.loc.T("compromise_installed_scope"))
	}
}

func (a *app) copyText(x *scanCopy) string {
	data := map[string]any{
		"Path": quote(x.Path), "Name": quote(x.Name), "Version": quote(x.Version), "Advisory": quote(x.Advisory), "Other": quote(x.OtherName),
	}
	switch {
	case x.OtherName != "":
		return a.loc.T("compromise_copy_other_name", data)
	case x.Status == compromise.CopyMalicious && x.Advisory != "":
		return a.loc.T("compromise_copy_malicious", data)
	case x.Status == compromise.CopyMalicious:
		return a.loc.T("compromise_copy_reported", data)
	case x.Status == compromise.CopyOther:
		return a.loc.T("compromise_copy_other_version", data)
	case x.Version == "":
		return a.loc.T("compromise_copy_no_version", data)
	}
	return a.loc.T("compromise_copy_unknown", data)
}

// writeArchives shows how the hashes in the lockfiles compare with those of
// the malicious package files. The short form leaves out that there was
// nothing to compare.
func (a *app) writeArchives(b *strings.Builder, g *scanGuide, full bool) {
	var lines []string
	for _, x := range g.Archives {
		if full || x.Status == compromise.ArchiveSame || x.Status == compromise.ArchiveDifferent {
			lines = append(lines, a.loc.T(archiveKeys[x.Status], map[string]any{
				"Path": quote(x.Path), "Algorithm": x.Algorithm, "File": quote(x.File), "Advisory": quote(x.Advisory),
			}))
		}
	}
	n := a.listLimit(len(lines))
	for _, s := range lines[:n] {
		b.WriteString("    " + s + "\n")
	}
	a.writeMore(b, "    ", len(lines)-n)
}

// fileList shows the first files of a list.
func (a *app) fileList(files []string) string {
	const shown = 3
	var out []string
	for _, f := range files[:min(len(files), shown)] {
		out = append(out, quote(f))
	}
	if rest := len(files) - shown; rest > 0 {
		out = append(out, a.loc.T("compromise_files_more", map[string]any{"Count": rest}))
	}
	return strings.Join(out, ", ")
}

func (a *app) excerptText(s scanStatement) string {
	return a.loc.T("compromise_excerpt", map[string]any{"Advisory": quote(s.Advisory), "Text": prose(s.Excerpt)})
}

func (a *app) exposureText(e *scanExposure) string {
	data := map[string]any{"Path": quote(e.Path)}
	commit := func(c *scanCommit) {
		data["Date"], data["Commit"] = c.CommittedAt.UTC().Format(time.DateOnly), c.Commit[:min(12, len(c.Commit))]
	}
	if e.Status == compromise.HistoryKnown {
		commit(e.Introduced)
		text := a.loc.T("compromise_since", data)
		if e.LockfileAdded {
			text += "; " + a.loc.T("compromise_lockfile_added")
		}
		if e.HistoryIncomplete != "" {
			text += "; " + a.loc.T("compromise_history_incomplete", map[string]any{
				"Reason": a.loc.T(historyReasonKeys[e.HistoryIncomplete]),
			})
		}
		return text
	}
	data["Reason"] = a.loc.T(historyReasonKeys[e.Reason])
	text := a.loc.T("compromise_since_unknown", data)
	if e.PresentBy != nil {
		commit(e.PresentBy)
		text += "; " + a.loc.T("compromise_present_by", data)
	}
	return text
}

func (a *app) writeSecrets(b *strings.Builder, c *scanCompromise, g *scanGuide, full bool) {
	names := func(kinds []string) string {
		var out []string
		for _, k := range kinds {
			out = append(out, a.loc.T(secretKeys[k]))
		}
		return strings.Join(out, ", ")
	}
	general := func(key string) {
		b.WriteString("    " + a.loc.T(key, map[string]any{"List": names(c.GeneralSecrets)}) + "\n")
	}
	if g.Secrets.Basis == basisGeneral {
		general("compromise_rotate_general")
		return
	}
	if !full {
		var kinds []string
		for _, s := range g.Secrets.Items {
			kinds = append(kinds, s.Kind)
		}
		b.WriteString("    " + a.loc.T("compromise_rotate", map[string]any{"List": names(kinds)}) + "\n")
		return
	}
	b.WriteString("    " + a.loc.T("compromise_rotate_heading") + "\n")
	for _, s := range g.Secrets.Items {
		b.WriteString("      " + a.loc.T(secretKeys[s.Kind]) + "\n        " + a.excerptText(s) + "\n")
	}
	general("compromise_rotate_others")
}

func (a *app) writeIndicators(b *strings.Builder, c *scanCompromise, g *scanGuide, full bool) {
	line := func(indent, s string) { b.WriteString(indent + s + "\n") }
	in := &g.Indicators
	hashes, paths := 0, 0
	for _, i := range in.Checked {
		if i.Type == compromise.IndicatorHash {
			hashes++
		} else {
			paths++
		}
	}
	data := map[string]any{"Hashes": hashes, "Paths": paths, "Files": c.Search.Files, "Matches": len(in.Matches)}
	switch {
	case hashes+paths == 0:
		line("    ", a.loc.T("compromise_ioc_none_recorded"))
	case c.Search.Status == searchFailed:
		line("    ", a.warn(a.loc.T("compromise_ioc_failed", map[string]any{"Error": prose(c.Search.Error)})))
	case len(in.Matches) == 0:
		line("    ", a.loc.T("compromise_ioc_not_found", data))
	default:
		text := a.loc.T("compromise_ioc_found", data)
		if a.colorOut {
			text = console.Red(text)
		}
		line("    ", text)
		n := a.listLimit(len(in.Matches))
		for _, m := range in.Matches[:n] {
			i := m.Indicator
			key := matchBasisKeys[i.Basis]
			if i.Type == compromise.IndicatorHash {
				key = "compromise_match_hash"
			}
			line("      ", a.loc.T(key, map[string]any{
				"Path": quote(m.Path), "Advisory": quote(i.Advisory), "Algorithm": i.Algorithm, "Source": i.Source,
			}))
		}
		a.writeMore(b, "      ", len(in.Matches)-n)
	}
	if hashes+paths > 0 && c.Search.Status == searchIncomplete {
		line("    ", a.warn(a.loc.T("compromise_ioc_incomplete", map[string]any{"Unread": c.Search.Unread})))
	}
	if (hashes+paths > 0 || g.Installed.Searched) && c.Search.ExcludedSearched {
		line("    ", a.loc.T("compromise_ioc_excluded"))
	}
	if in.RecordIncomplete {
		line("    ", a.loc.T("compromise_ioc_record_incomplete"))
	}
	if !full {
		return
	}
	if len(in.Checked) > 0 {
		line("    ", a.loc.T("compromise_ioc_checked_heading"))
		n := a.listLimit(len(in.Checked))
		for _, i := range in.Checked[:n] {
			text := quote(i.Path)
			if i.Type == compromise.IndicatorHash {
				text = strings.TrimSpace(i.Algorithm + " " + i.Digest + " " + text)
			}
			line("      ", text)
		}
		a.writeMore(b, "      ", len(in.Checked)-n)
	}
	nc := &in.NotCheckable
	if nc.Domains+nc.IPs+nc.URLs > 0 {
		line("    ", a.loc.T("compromise_ioc_network", map[string]any{"Domains": nc.Domains, "IPs": nc.IPs, "URLs": nc.URLs}))
	}
	if len(nc.HostPaths) > 0 {
		line("    ", a.loc.T("compromise_ioc_host"))
		n := a.listLimit(len(nc.HostPaths))
		for _, p := range nc.HostPaths[:n] {
			line("      ", prose(p))
		}
		a.writeMore(b, "      ", len(nc.HostPaths)-n)
	}
}
