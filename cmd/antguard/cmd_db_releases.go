// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/releases"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// sourceReleaseIndex is the "db update --source" value that builds the
// release index.
const sourceReleaseIndex = "release-index"

// maxReleaseWindow bounds --window: the index exists for the cooldown, not
// as a registry mirror.
const maxReleaseWindow = 90 * 24 * time.Hour

// releaseEcosystems are the ecosystems the release index can be built for.
var releaseEcosystems = []string{"Go", "PyPI", "crates.io"}

// Test hooks for the release feeds.
var (
	goIndexURL = releases.GoIndexURL
	pypiURL    = releases.PyPIURL
	cratesURL  = releases.CratesDumpURL
)

// releaseSources builds the feeds for the requested ecosystems, ignoring
// case and duplicates. downloaded is told about the progress of sources
// that are one large download.
func (a *app) releaseSources(cmdPath string, requested []string, downloaded func(eco string, received, total int64)) ([]releases.Source, error) {
	client := inet.New(inet.Options{
		UserAgent: "antguard/" + buildinfo.Get().Version,
		Backoff:   osvRetryBackoff,
		Logger:    a.logger,
	})
	var out []releases.Source
	seen := map[string]bool{}
	for _, r := range requested {
		var eco string
		for _, k := range releaseEcosystems {
			if strings.EqualFold(k, r) {
				eco = k
			}
		}
		if eco == "" {
			return nil, newUsageError(cmdPath, a.loc.T("db_err_release_ecosystem", map[string]any{
				"Value": fmt.Sprintf("%q", r), "Supported": strings.Join(releaseEcosystems, ", "),
			}))
		}
		if seen[eco] {
			continue
		}
		seen[eco] = true
		var (
			src releases.Source
			err error
		)
		switch eco {
		case "Go":
			src, err = releases.NewGo(releases.GoOptions{BaseURL: goIndexURL, Client: client})
		case "PyPI":
			src, err = releases.NewPyPI(releases.PyPIOptions{URL: pypiURL, Client: client})
		case "crates.io":
			src, err = releases.NewCrates(releases.CratesOptions{
				URL: cratesURL, Client: client,
				Progress: func(received, total int64) { downloaded(eco, received, total) },
			})
		}
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, nil
}

// dbUpdateReleases runs "db update --source release-index" with the update
// lock already held.
func (a *app) dbUpdateReleases(ctx context.Context, cmd *cobra.Command, f dbUpdateFlags, file string, lock *storage.Lock) error {
	path := cmd.CommandPath()
	var window time.Duration // zero: the default of each ecosystem
	if f.window != "" {
		w, err := config.ParseAge(f.window)
		if err != nil || w > maxReleaseWindow {
			return newUsageError(path, a.loc.T("db_err_release_window", map[string]any{"Value": fmt.Sprintf("%q", f.window)}))
		}
		window = w
	}
	progress := io.Discard
	var lastShown time.Time
	// At most one line every few seconds: a month of Go takes thousands of
	// pages, and a dump arrives in small chunks.
	due := func() bool {
		now := time.Now()
		if now.Sub(lastShown) < 5*time.Second {
			return false
		}
		lastShown = now
		return true
	}
	sources, err := a.releaseSources(path, f.ecosystems, func(eco string, received, total int64) {
		if due() {
			fmt.Fprintln(progress, a.loc.T("db_release_download_progress", map[string]any{
				"Ecosystem": eco, "Received": humanBytes(received), "Total": humanBytes(total),
			}))
		}
	})
	if err != nil {
		return err
	}
	if a.cfg.LogLevel != config.LogError {
		progress = cmd.ErrOrStderr()
	}
	rep, err := dbupdate.UpdateReleases(ctx, dbupdate.ReleasesOptions{
		Path:    file,
		Sources: sources,
		Window:  window,
		Fresh:   f.fresh,
		Logger:  a.logger,
		Lock:    lock,
		Now:     clock,
		// Before the download, which can take hours, so that the user can
		// still stop it and keep the stored index.
		Planned: func(plan []dbupdate.ReleaseEcosystemReport) {
			for _, e := range plan {
				a.printReleaseWarnings(cmd.ErrOrStderr(), e)
			}
			for _, s := range sources {
				fmt.Fprintln(progress, a.loc.T("db_progress_download", map[string]any{"Ecosystem": s.Ecosystem(), "URL": s.Origin()}))
			}
		},
		Progress: func(eco string, reached time.Time, stored int64) {
			if due() {
				fmt.Fprintln(progress, a.loc.T("db_release_progress", map[string]any{
					"Ecosystem": eco, "Reached": reached.Format(time.RFC3339), "Stored": stored,
				}))
			}
		},
	})
	if err != nil {
		if errors.Is(err, storage.ErrInUse) {
			return exitcode.New(domain.ReasonDBUpdateFailed, errors.New(a.loc.T("db_err_in_use", map[string]any{"Path": file})))
		}
		if r, ok := exitcode.ReasonOf(err); ok && r == domain.ReasonDBUpdateFailed {
			return a.updateFailed(err)
		}
		return err
	}
	if f.output == outputJSON {
		return writeJSON(cmd.OutOrStdout(), releaseUpdateReport(rep, a.cfg.MinimumReleaseAge.Age))
	}
	return a.printReleaseUpdate(cmd.OutOrStdout(), rep)
}

func (a *app) printReleaseUpdate(w io.Writer, rep *dbupdate.ReleasesReport) error {
	var b strings.Builder
	for _, e := range rep.Ecosystems {
		key := "db_release_rebuilt"
		if e.Resumed {
			key = "db_release_resumed"
		}
		b.WriteString(a.loc.T(key, map[string]any{
			"Ecosystem": e.Ecosystem, "Added": e.Added, "Releases": e.Releases,
			"From": e.Coverage.From.Format(time.RFC3339), "To": e.Coverage.To.Format(time.RFC3339),
		}) + "\n")
		if e.Coverage.Scope == storage.ScopeTagged {
			b.WriteString(a.loc.T("db_release_scope_tagged", map[string]any{"Ecosystem": e.Ecosystem}) + "\n")
		}
		if e.Coverage.Listed {
			b.WriteString(a.loc.T("db_release_listed", map[string]any{"Ecosystem": e.Ecosystem}) + "\n")
		}
	}
	b.WriteString(a.loc.T("db_release_done", map[string]any{
		"Path": rep.Path, "Size": humanBytes(rep.SizeBytes), "Duration": rep.Duration.Round(100 * time.Millisecond).String(),
	}) + "\n")
	b.WriteString(a.loc.T("db_note_release_https") + "\n")
	b.WriteString(a.loc.T("db_note_licenses") + "\n")
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

type releaseCoverageJSON struct {
	Ecosystem string    `json:"ecosystem"`
	Source    string    `json:"source"`
	From      time.Time `json:"covered_from"`
	To        time.Time `json:"covered_to"`
	// Scope is "all", or "tagged" when untagged versions (Go
	// pseudo-versions) are not indexed.
	Scope string `json:"scope"`
	// AllVersionsListed is set when the index also lists every version
	// that existed at To, so that later versions are told from old ones.
	AllVersionsListed bool  `json:"all_versions_listed"`
	Releases          int64 `json:"releases"`
}

// releaseStatusJSON is the index of an ecosystem in "db status".
type releaseStatusJSON struct {
	releaseCoverageJSON
	// WindowSeconds is the window of the last update. Absent when the
	// database does not have it, which is so for an index of an older
	// antguard.
	WindowSeconds int64 `json:"window_seconds,omitempty"`
}

type releaseEcosystemJSON struct {
	releaseCoverageJSON
	// WindowSeconds is the window of this run: the --window value, or the
	// default of the ecosystem.
	WindowSeconds int64 `json:"window_seconds"`

	Added   int64 `json:"added"`
	Pages   int   `json:"pages"`
	Resumed bool  `json:"resumed"`
	// Warnings are about the window of this run; empty when there are none.
	Warnings []releaseWarningJSON `json:"warnings"`
}

// Codes of releaseWarningJSON.
const (
	// warnWindowCutsIndex: the stored index reached back further than the
	// window, and the rest was removed.
	warnWindowCutsIndex = "window_cuts_index"
	// warnWindowBelowCooldown: the window is shorter than
	// minimum_release_age, so the cooldown cannot judge older versions.
	warnWindowBelowCooldown = "window_below_cooldown"
)

type releaseWarningJSON struct {
	Code string `json:"code"`
	// PreviousWindowSeconds is set for window_cuts_index: the window of the
	// previous update.
	PreviousWindowSeconds int64 `json:"previous_window_seconds,omitempty"`
	// MinimumReleaseAgeSeconds is set for window_below_cooldown.
	MinimumReleaseAgeSeconds int64 `json:"minimum_release_age_seconds,omitempty"`
}

// releaseWarnings says what the window of an update means for the stored
// index and for a release cooldown of minAge, which is 0 when it is off.
func releaseWarnings(e dbupdate.ReleaseEcosystemReport, minAge time.Duration) []releaseWarningJSON {
	out := []releaseWarningJSON{}
	if e.Cut {
		out = append(out, releaseWarningJSON{Code: warnWindowCutsIndex, PreviousWindowSeconds: int64(e.StoredWindow / time.Second)})
	}
	if e.Window < minAge {
		out = append(out, releaseWarningJSON{Code: warnWindowBelowCooldown, MinimumReleaseAgeSeconds: int64(minAge / time.Second)})
	}
	return out
}

func (a *app) printReleaseWarnings(w io.Writer, e dbupdate.ReleaseEcosystemReport) {
	setting := a.cfg.MinimumReleaseAge
	for _, warning := range releaseWarnings(e, setting.Age) {
		data := map[string]any{"Ecosystem": e.Ecosystem, "Window": formatAge(e.Window)}
		switch warning.Code {
		case warnWindowCutsIndex:
			data["Stored"] = formatAge(e.StoredWindow)
			a.printWarning(w, a.loc.T("db_warn_release_cut", data))
		case warnWindowBelowCooldown:
			data["Age"] = setting.Text
			a.printWarning(w, a.loc.T("db_warn_release_cooldown", data))
		}
	}
}

// releaseUpdateJSON is the JSON form of "db update --source release-index". The
// published schema in api/ describes every field; a change here needs the
// same change there.
type releaseUpdateJSON struct {
	Source          string                 `json:"source"`
	Path            string                 `json:"path"`
	Ecosystems      []releaseEcosystemJSON `json:"ecosystems"`
	SizeBytes       int64                  `json:"size_bytes"`
	DurationSeconds float64                `json:"duration_seconds"`
	Signed          bool                   `json:"signed"`
	Attribution     attribution.Metadata   `json:"attribution"`
}

func releaseCoverageReport(c storage.ReleaseCoverage, n int64) releaseCoverageJSON {
	scope := "all"
	if c.Scope == storage.ScopeTagged {
		scope = string(storage.ScopeTagged)
	}
	return releaseCoverageJSON{
		Ecosystem: c.Ecosystem, Source: c.Source, From: c.From.UTC(), To: c.To.UTC(), Scope: scope,
		AllVersionsListed: c.Listed, Releases: n,
	}
}

func releaseUpdateReport(rep *dbupdate.ReleasesReport, minAge time.Duration) releaseUpdateJSON {
	out := releaseUpdateJSON{
		Source:          sourceReleaseIndex,
		Path:            rep.Path,
		Ecosystems:      []releaseEcosystemJSON{},
		SizeBytes:       rep.SizeBytes,
		DurationSeconds: rep.Duration.Seconds(),
		Attribution:     attribution.Meta(),
	}
	for _, e := range rep.Ecosystems {
		out.Ecosystems = append(out.Ecosystems, releaseEcosystemJSON{
			releaseCoverageJSON: releaseCoverageReport(e.Coverage, e.Releases),
			WindowSeconds:       int64(e.Window / time.Second),
			Added:               e.Added, Pages: e.Pages, Resumed: e.Resumed,
			Warnings: releaseWarnings(e, minAge),
		})
	}
	return out
}

// releaseStatus reads the release index part of "db status"; empty when no
// release index is stored.
func releaseStatus(ctx context.Context, st *storage.Store) ([]releaseStatusJSON, error) {
	covs, err := st.ReleaseCoverages(ctx)
	if err != nil {
		return nil, err
	}
	out := []releaseStatusJSON{}
	for _, c := range covs {
		n, err := st.CountReleases(ctx, c.Ecosystem)
		if err != nil {
			return nil, err
		}
		out = append(out, releaseStatusJSON{releaseCoverageJSON: releaseCoverageReport(c, n), WindowSeconds: int64(c.Window / time.Second)})
	}
	return out, nil
}

// writeReleaseStatus writes the release index section of the text status;
// nothing when none is stored.
func (a *app) writeReleaseStatus(b *strings.Builder, rs []releaseStatusJSON) {
	if len(rs) == 0 {
		return
	}
	b.WriteString("\n" + a.loc.T("db_status_releases") + "\n")
	for _, r := range rs {
		b.WriteString("  " + a.loc.T("db_status_release", map[string]any{
			"Ecosystem": r.Ecosystem, "Releases": r.Releases,
			"From": r.From.Format(time.RFC3339), "To": r.To.Format(time.RFC3339),
		}) + "\n")
		if r.WindowSeconds > 0 {
			b.WriteString("    " + a.loc.T("db_status_release_window", map[string]any{"Window": formatAge(time.Duration(r.WindowSeconds) * time.Second)}) + "\n")
		} else {
			b.WriteString("    " + a.loc.T("db_status_release_window_unknown") + "\n")
		}
		if r.Scope == string(storage.ScopeTagged) {
			b.WriteString("    " + a.loc.T("db_status_release_tagged") + "\n")
		}
		if r.AllVersionsListed {
			b.WriteString("    " + a.loc.T("db_status_release_listed") + "\n")
		}
	}
}
