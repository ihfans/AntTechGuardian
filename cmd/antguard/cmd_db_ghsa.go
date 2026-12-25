// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/ghsa"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// Update sources of the GitHub Advisory Database.
const (
	sourceGHSA        = ghsa.SourceReviewed
	sourceGHSAMalware = ghsa.SourceMalware
)

// Test hooks, see osvBaseURL.
var (
	ghsaArchiveURL = ghsa.DefaultArchiveURL
	ghsaAPIURL     = ghsa.DefaultAPIURL
)

// dbUpdateGHSA runs "db update --source ghsa" or "--source ghsa-malware"
// with the update lock already held.
func (a *app) dbUpdateGHSA(ctx context.Context, cmd *cobra.Command, f dbUpdateFlags, file string, lock *storage.Lock) error {
	provider, err := ghsa.New(ghsa.Options{
		ArchiveURL: ghsaArchiveURL,
		APIURL:     ghsaAPIURL,
		UserAgent:  "antguard/" + buildinfo.Get().Version,
		Backoff:    osvRetryBackoff,
		TempDir:    filepath.Dir(file),
		Logger:     a.logger,
		Now:        clock,
	})
	if err != nil {
		return err
	}
	update, url := dbupdate.UpdateGHSA, provider.ArchiveURL()
	if f.source == sourceGHSAMalware {
		update, url = dbupdate.UpdateGHSAMalware, provider.MalwareURL()
	}
	quiet := a.cfg.LogLevel == config.LogError
	if !quiet {
		fmt.Fprintln(cmd.ErrOrStderr(), a.loc.T("db_progress_download", map[string]any{"Ecosystem": f.source, "URL": url}))
	}
	rep, err := update(ctx, dbupdate.GHSAOptions{Path: file, Provider: provider, Logger: a.logger, Lock: lock, Now: clock})
	if err != nil {
		if errors.Is(err, storage.ErrInUse) {
			return exitcode.New(domain.ReasonDBUpdateFailed, errors.New(a.loc.T("db_err_in_use", map[string]any{"Path": file})))
		}
		if r, ok := exitcode.ReasonOf(err); ok && r == domain.ReasonDBUpdateFailed {
			return a.updateFailed(err)
		}
		return err
	}
	if m := rep.Malware; m != nil && !m.Complete {
		prefix := a.loc.T("warn_prefix")
		if a.colorErr {
			prefix = console.Yellow(prefix)
		}
		fmt.Fprintln(cmd.ErrOrStderr(), prefix, a.loc.T("db_ghsa_malware_incomplete", map[string]any{"Reached": m.Reached.Format(time.RFC3339)}))
	}
	if f.output == outputJSON {
		return writeJSON(cmd.OutOrStdout(), ghsaUpdateReport(f.source, rep))
	}
	return a.printGHSAUpdate(cmd.OutOrStdout(), rep)
}

func (a *app) printGHSAUpdate(w io.Writer, rep *dbupdate.GHSAReport) error {
	var b strings.Builder
	line := func(key string, data map[string]any) { b.WriteString(a.loc.T(key, data) + "\n") }
	switch r, m := rep.Reviewed, rep.Malware; {
	case m != nil:
		line("db_ghsa_malware_imported", map[string]any{
			"Stored": m.Delivered, "Rejected": m.Rejected, "Withdrawn": m.Withdrawn,
			"Requests": m.Requests, "Since": rep.Since.Format(time.DateOnly),
		})
	case r.NotModified:
		line("db_ghsa_not_modified", nil)
	default:
		line("db_ghsa_imported", map[string]any{
			"Commit": r.Commit[:min(len(r.Commit), 12)], "Date": r.CommitTime.Format(time.RFC3339),
			"Stored": r.Delivered, "Rejected": r.Rejected, "Withdrawn": r.Withdrawn, "Size": humanBytes(r.Bytes),
		})
		line("db_ghsa_unreviewed", map[string]any{"Count": r.Unreviewed})
		if len(rep.Missing) > 0 {
			line("db_ghsa_missing", map[string]any{"Count": len(rep.Missing)})
		}
	}
	line("db_ghsa_linked", map[string]any{"Linked": rep.Linked, "Stored": rep.Stored, "Only": rep.Stored - rep.Linked})
	line("db_update_done", map[string]any{
		"Path": rep.Path, "Advisories": rep.Advisories, "Size": humanBytes(rep.SizeBytes),
		"Duration": rep.Duration.Round(100 * time.Millisecond).String(),
	})
	if rep.Malware != nil {
		line("db_note_ghsa_malware", nil)
	} else {
		line("db_note_ghsa_malware_separate", nil)
	}
	line("db_note_ghsa_osv", nil)
	line("db_note_ghsa_https", nil)
	line("db_note_licenses", nil)
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// ghsaUpdateJSON is the JSON form of "db update" for both GitHub sources. The
// published schema in api/ describes every field; a change here needs the
// same change there.
type ghsaUpdateJSON struct {
	Source    string    `json:"source"`
	Path      string    `json:"path"`
	URL       string    `json:"url"`
	FetchedAt time.Time `json:"fetched_at"`
	// Complete is false when the API quota ended a malware update early;
	// Reached is the time up to which every change was read.
	Complete bool      `json:"complete"`
	Reached  time.Time `json:"reached"`
	// Since is the start of the covered period (ghsa-malware only).
	Since *time.Time `json:"since,omitempty"`
	// Commit and CommitTime identify the repository state (ghsa only).
	Commit      string     `json:"commit,omitempty"`
	CommitTime  *time.Time `json:"commit_time,omitempty"`
	NotModified bool       `json:"not_modified"`
	Bytes       int64      `json:"bytes"`
	// Requests counts API requests (ghsa-malware only).
	Requests  int `json:"requests,omitempty"`
	Records   int `json:"records"`
	Stored    int `json:"stored"`
	Rejected  int `json:"rejected"`
	Withdrawn int `json:"withdrawn"`
	// Unreviewed counts advisories that were not imported.
	Unreviewed int `json:"unreviewed"`
	// MissingUpstream lists stored advisories the source no longer has.
	MissingUpstream []string `json:"missing_upstream"`
	// SourceRecords is the number of records of this source in the
	// database, LinkedToOSV how many share an identifier with an OSV
	// record.
	SourceRecords   int64                `json:"source_records"`
	LinkedToOSV     int64                `json:"linked_to_osv"`
	Advisories      int64                `json:"advisories"`
	SizeBytes       int64                `json:"size_bytes"`
	DurationSeconds float64              `json:"duration_seconds"`
	Signed          bool                 `json:"signed"`
	Attribution     attribution.Metadata `json:"attribution"`
}

func ghsaUpdateReport(source string, rep *dbupdate.GHSAReport) ghsaUpdateJSON {
	out := ghsaUpdateJSON{
		Source: source, Path: rep.Path, MissingUpstream: ids(rep.Missing),
		SourceRecords: rep.Stored, LinkedToOSV: rep.Linked, Advisories: rep.Advisories,
		SizeBytes: rep.SizeBytes, DurationSeconds: rep.Duration.Seconds(), Attribution: attribution.Meta(),
	}
	if m := rep.Malware; m != nil {
		out.URL, out.FetchedAt, out.Complete, out.Reached = m.URL, m.FetchedAt, m.Complete, m.Reached
		out.Since, out.Bytes, out.Requests = optTime(rep.Since), m.Bytes, m.Requests
		out.Records, out.Stored, out.Rejected, out.Withdrawn = m.Records, m.Delivered, m.Rejected, m.Withdrawn
		return out
	}
	r := rep.Reviewed
	out.URL, out.FetchedAt, out.Complete, out.Reached = r.URL, r.FetchedAt, true, r.FetchedAt
	out.Commit, out.CommitTime, out.NotModified, out.Bytes = r.Commit, optTime(r.CommitTime), r.NotModified, r.Bytes
	out.Records, out.Stored, out.Rejected, out.Withdrawn = r.Records, r.Delivered, r.Rejected, r.Withdrawn
	out.Unreviewed = r.Unreviewed
	return out
}
