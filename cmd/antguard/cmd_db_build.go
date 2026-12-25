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

	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
)

type dbBuildFlags struct {
	ecosystems []string
	dbPath     string
	replace    bool
	output     string
}

func newDBBuildCmd(a *app) *cobra.Command {
	var f dbBuildFlags
	cmd := &cobra.Command{
		Use:     "build",
		Short:   a.loc.T("db_build_short"),
		Long:    a.loc.T("db_build_long"),
		Example: "  antguard db build --ecosystem npm --ecosystem PyPI --db-path ./vulndb.sqlite",
		Args:    a.noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.dbBuild(cmd.Context(), cmd, f)
		},
	}
	fl := cmd.Flags()
	fl.StringArrayVar(&f.ecosystems, "ecosystem", nil, a.loc.T("db_flag_ecosystem"))
	fl.StringVar(&f.dbPath, "db-path", "", a.loc.T("db_flag_db_path"))
	fl.BoolVar(&f.replace, "replace", false, a.loc.T("db_flag_replace"))
	a.addOutputFlag(cmd, &f.output)
	return cmd
}

func (a *app) dbBuild(ctx context.Context, cmd *cobra.Command, f dbBuildFlags) error {
	path := cmd.CommandPath()
	if len(f.ecosystems) == 0 {
		return newUsageError(path, a.loc.T("db_err_ecosystem_required"))
	}
	if err := a.checkOutput(path, f.output); err != nil {
		return err
	}
	file, err := dbPath(f.dbPath)
	if err != nil {
		return err
	}
	if a.cfg.DB.Airgapped() {
		return newUsageError(path, a.loc.T("db_err_airgapped_build"))
	}
	exists := func(err error) error {
		if errors.Is(err, dbupdate.ErrExists) {
			return newUsageError(path, a.loc.T("db_err_build_exists", map[string]any{"Path": file}))
		}
		return err
	}
	if !f.replace {
		// Build checks this too; here it saves the network request before.
		if err := dbupdate.MustNotExist(file); err != nil {
			return exists(err)
		}
	}
	lock, err := a.lockDB(file)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Unlock() }()
	provider, ecos, err := a.osvProvider(ctx, path, file, f.ecosystems)
	if err != nil {
		return err
	}
	kevSource, err := a.kevProvider()
	if err != nil {
		return err
	}
	progress := a.progressOutput(cmd)
	rep, err := dbupdate.Build(ctx, dbupdate.BuildOptions{
		Path:       file,
		Replace:    f.replace,
		Ecosystems: ecos,
		OSV:        provider,
		KEV:        kevSource,
		Logger:     a.logger,
		Now:        clock,
		Lock:       lock,
		OnSource: func(name, url string) {
			fmt.Fprintln(progress, a.loc.T("db_progress_download", map[string]any{"Ecosystem": name, "URL": url}))
		},
	})
	if err != nil {
		return a.writeFailed(file, exists(err))
	}
	if f.output == outputJSON {
		return writeJSON(cmd.OutOrStdout(), buildJSON(rep))
	}
	var b strings.Builder
	a.writeImported(&b, rep.Archives)
	a.writeKEVImport(&b, &rep.KEV)
	b.WriteString(a.loc.T("db_build_done", map[string]any{
		"Path":       rep.Path,
		"Advisories": rep.Advisories,
		"Size":       humanBytes(rep.SizeBytes),
		"Duration":   rep.Duration.Round(100 * time.Millisecond).String(),
	}) + "\n")
	for _, note := range []string{"db_note_osv_direct", "db_note_kev_https", "db_note_licenses"} {
		b.WriteString(a.loc.T(note) + "\n")
	}
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err = io.WriteString(cmd.OutOrStdout(), b.String())
	return err
}

// buildReportJSON is the JSON form of "db build". The published schema in
// api/ describes every field; a change here needs the same change there.
type buildReportJSON struct {
	Path            string        `json:"path"`
	Advisories      int64         `json:"advisories"`
	SizeBytes       int64         `json:"size_bytes"`
	DurationSeconds float64       `json:"duration_seconds"`
	Signed          bool          `json:"signed"`
	Archives        []archiveJSON `json:"archives"`
	KEV             kevStatusJSON `json:"kev"`

	Attribution attribution.Metadata `json:"attribution"`
}

func buildJSON(rep *dbupdate.BuildReport) buildReportJSON {
	return buildReportJSON{
		Path:            rep.Path,
		Advisories:      rep.Advisories,
		SizeBytes:       rep.SizeBytes,
		DurationSeconds: rep.Duration.Seconds(),
		Archives:        archivesJSON(rep.Archives),
		KEV:             kevStatusJSON{Catalog: kevCatalogReport(rep.KEV.Catalog), Coverage: kevCoverageReport(rep.KEV.Coverage)},
		Attribution:     attribution.Meta(),
	}
}
