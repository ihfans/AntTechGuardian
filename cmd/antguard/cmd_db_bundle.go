// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/dbbundle"
	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/freshness"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

func newDBExportCmd(a *app) *cobra.Command {
	var bundle, path, output string
	cmd := &cobra.Command{
		Use:     "export",
		Short:   a.loc.T("db_export_short"),
		Long:    a.loc.T("db_export_long"),
		Example: "  antguard db export --offline-bundle antguard-db.tar.gz",
		Args:    a.noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.dbExport(cmd.Context(), cmd, bundle, path, output)
		},
	}
	cmd.Flags().StringVar(&bundle, "offline-bundle", "", a.loc.T("db_flag_offline_bundle"))
	cmd.Flags().StringVar(&path, "db-path", "", a.loc.T("db_flag_db_path"))
	a.addOutputFlag(cmd, &output)
	return cmd
}

type dbImportFlags struct {
	dbPath     string
	sha256     string
	allowOlder bool
	output     string
}

func newDBImportCmd(a *app) *cobra.Command {
	var f dbImportFlags
	cmd := &cobra.Command{
		Use:     "import <bundle>",
		Short:   a.loc.T("db_import_short"),
		Long:    a.loc.T("db_import_long"),
		Example: "  antguard db import antguard-db.tar.gz --sha256 <checksum>",
		Args: func(cmd *cobra.Command, args []string) error {
			switch {
			case len(args) == 0 || args[0] == "":
				return newUsageError(cmd.CommandPath(), a.loc.T("lookup_err_missing_arg", map[string]any{"Command": cmd.UseLine()}))
			case len(args) > 1:
				return newUsageError(cmd.CommandPath(), a.loc.T("db_err_import_args", map[string]any{"Args": quote(strings.Join(args[1:], " "))}))
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.dbImport(cmd.Context(), cmd, args[0], f)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.dbPath, "db-path", "", a.loc.T("db_flag_db_path"))
	fl.StringVar(&f.sha256, "sha256", "", a.loc.T("db_flag_sha256"))
	fl.BoolVar(&f.allowOlder, "allow-older", false, a.loc.T("db_flag_allow_older"))
	a.addOutputFlag(cmd, &f.output)
	return cmd
}

// bundleSteps are the messages of the steps of an export or import.
var bundleSteps = map[dbupdate.Step]string{
	dbupdate.StepCopy:     "db_step_copy",
	dbupdate.StepCheck:    "db_step_check",
	dbupdate.StepCompress: "db_step_compress",
	dbupdate.StepHash:     "db_step_hash",
	dbupdate.StepUnpack:   "db_step_unpack",
}

func (a *app) onStep(cmd *cobra.Command) func(dbupdate.Step) {
	progress := a.progressOutput(cmd)
	return func(s dbupdate.Step) { fmt.Fprintln(progress, a.loc.T(bundleSteps[s])) }
}

func (a *app) dbExport(ctx context.Context, cmd *cobra.Command, bundle, flagPath, output string) error {
	path := cmd.CommandPath()
	if bundle == "" {
		return newUsageError(path, a.loc.T("db_err_bundle_required"))
	}
	if err := a.checkOutput(path, output); err != nil {
		return err
	}
	file, err := dbPath(flagPath)
	if err != nil {
		return err
	}
	var fr freshness.Report
	rep, err := dbupdate.Export(ctx, dbupdate.ExportOptions{
		Path:   file,
		Output: bundle,
		Now:    clock,
		OnStep: a.onStep(cmd),
		Accept: func(m storage.Metadata) error {
			fr = freshness.Evaluate(m.Sources, a.freshnessPolicy(), clock())
			return a.freshnessVerdict(cmd.ErrOrStderr(), fr)
		},
	})
	switch {
	case err == nil:
	case errors.Is(err, dbupdate.ErrExists):
		return newUsageError(path, a.loc.T("db_err_export_exists", map[string]any{"Path": quote(bundle)}))
	case errors.Is(err, dbupdate.ErrNoDirectory):
		return newUsageError(path, a.loc.T("db_err_export_directory", map[string]any{"Path": quote(bundle)}))
	case errors.Is(err, storage.ErrMissing):
		return exitcode.New(domain.ReasonDBMissing, errors.New(a.updateText("db_err_missing", map[string]any{"Path": file})))
	default:
		return err
	}
	if output == outputJSON {
		return writeJSON(cmd.OutOrStdout(), exportReportJSON{
			Bundle:          rep.Path,
			SHA256:          rep.SHA256,
			SizeBytes:       rep.SizeBytes,
			Database:        rep.Database,
			Advisories:      rep.Advisories,
			Sources:         sourcesReport(rep.Metadata.Sources, fr),
			DurationSeconds: rep.Duration.Seconds(),
			Attribution:     attribution.Meta(),
		})
	}
	var b strings.Builder
	b.WriteString(a.loc.T("db_export_done", map[string]any{
		"Path":         rep.Path,
		"Size":         humanBytes(rep.SizeBytes),
		"Advisories":   rep.Advisories,
		"DatabaseSize": humanBytes(rep.Database.SizeBytes),
		"Duration":     rep.Duration.Round(100 * time.Millisecond).String(),
	}) + "\n")
	b.WriteString("SHA-256: " + rep.SHA256 + "\n")
	b.WriteString("\n" + a.loc.T("db_status_sources") + "\n")
	a.writeSources(&b, sourcesReport(rep.Metadata.Sources, fr), fr)
	b.WriteString("\n" + a.loc.T("db_note_bundle_unsigned_export") + "\n")
	b.WriteString(a.loc.T("db_note_bundle_age") + "\n")
	b.WriteString(a.loc.T("db_note_licenses") + "\n")
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err = io.WriteString(cmd.OutOrStdout(), b.String())
	return err
}

func (a *app) dbImport(ctx context.Context, cmd *cobra.Command, bundle string, f dbImportFlags) error {
	path := cmd.CommandPath()
	if err := a.checkOutput(path, f.output); err != nil {
		return err
	}
	if cmd.Flags().Changed("sha256") {
		sum, err := dbbundle.ParseSHA256(strings.TrimSpace(f.sha256))
		if err != nil {
			return newUsageError(path, a.loc.T("db_err_sha256", map[string]any{"Value": fmt.Sprintf("%q", f.sha256)}))
		}
		f.sha256 = sum
	}
	file, err := dbPath(f.dbPath)
	if err != nil {
		return err
	}
	lock, err := a.lockDB(file)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Unlock() }()
	rep, err := dbupdate.Import(ctx, dbupdate.ImportOptions{
		Bundle:     bundle,
		Path:       file,
		SHA256:     f.sha256,
		AllowOlder: f.allowOlder,
		Now:        clock,
		OnStep:     a.onStep(cmd),
		Lock:       lock,
	})
	if err != nil {
		return a.importFailed(path, bundle, file, err)
	}

	fr := freshness.Evaluate(rep.Metadata.Sources, a.freshnessPolicy(), clock())
	var exit exitcode.Result
	exit.AddExitReasons(fr.Failing())
	s := importReportJSON{
		Bundle:          bundle,
		SHA256:          rep.SHA256,
		SHA256Compared:  f.sha256 != "",
		Path:            rep.Path,
		Database:        rep.Database,
		SchemaVersion:   rep.Metadata.SchemaVersion,
		Replaced:        rep.Replaced,
		Older:           []olderSourceJSON{},
		Advisories:      rep.Advisories,
		SizeBytes:       rep.SizeBytes,
		Freshness:       a.freshnessReport(fr),
		Sources:         sourcesReport(rep.Metadata.Sources, fr),
		DurationSeconds: rep.Duration.Seconds(),
		Exit:            exit.Summary(),
		Attribution:     attribution.Meta(),
	}
	if rep.Older != nil {
		s.PreviousUnreadable = rep.Older.Unreadable != nil
		for _, o := range rep.Older.Sources {
			s.Older = append(s.Older, olderSourceJSON{Source: o.Source, PreviousFetchedAt: o.Current.UTC(), FetchedAt: optTime(o.Bundle)})
		}
		a.printWarning(cmd.ErrOrStderr(), a.olderText("db_warn_import_older", "db_warn_import_unreadable", rep.Older))
	}
	if f.output == outputJSON {
		err = writeJSON(cmd.OutOrStdout(), s)
	} else {
		err = a.printImport(cmd.OutOrStdout(), s, fr)
	}
	if err != nil {
		return err
	}
	return a.freshnessVerdict(cmd.ErrOrStderr(), fr)
}

// importFailed explains why nothing was imported. The database is
// unchanged in every case.
func (a *app) importFailed(cmdPath, bundle, file string, err error) error {
	var older *dbupdate.OlderError
	switch {
	case errors.Is(err, dbupdate.ErrNotFile):
		return newUsageError(cmdPath, a.loc.T("db_err_bundle_not_file", map[string]any{"Path": quote(bundle)}))
	case errors.Is(err, fs.ErrNotExist):
		return newUsageError(cmdPath, a.loc.T("db_err_bundle_missing", map[string]any{"Path": quote(bundle)}))
	case errors.As(err, &older):
		return exitcode.New(domain.ReasonDBUpdateFailed, errors.New(a.olderText("db_err_import_older", "db_err_import_unreadable", older)))
	}
	switch reason, _ := exitcode.ReasonOf(err); reason {
	case domain.ReasonDBUnverified:
		return exitcode.New(reason, errors.New(a.loc.T("db_err_import_refused", map[string]any{"Path": quote(bundle), "Error": prose(err.Error())})))
	case domain.ReasonInternalError:
		// For example a full disk or a directory without write permission.
		return a.updateFailed(err)
	}
	return a.writeFailed(file, err)
}

// olderText describes what an import would lose or lost.
func (a *app) olderText(sourcesKey, unreadableKey string, e *dbupdate.OlderError) string {
	if e.Unreadable != nil {
		return a.loc.T(unreadableKey, map[string]any{"Error": prose(e.Unreadable.Error())})
	}
	var parts []string
	for _, s := range e.Sources {
		data := map[string]any{"Source": quote(s.Source), "Current": s.Current.UTC().Format(time.RFC3339)}
		key := "db_import_source_missing"
		if !s.Bundle.IsZero() {
			key, data["Bundle"] = "db_import_source_older", s.Bundle.UTC().Format(time.RFC3339)
		}
		parts = append(parts, a.loc.T(key, data))
	}
	return a.loc.T(sourcesKey, map[string]any{"Sources": strings.Join(parts, "; ")})
}

func (a *app) printImport(w io.Writer, s importReportJSON, fr freshness.Report) error {
	var b strings.Builder
	b.WriteString(a.loc.T("db_import_done", map[string]any{
		"Path":       s.Path,
		"Advisories": s.Advisories,
		"Size":       humanBytes(s.SizeBytes),
		"Duration":   time.Duration(s.DurationSeconds * float64(time.Second)).Round(100 * time.Millisecond).String(),
	}) + "\n")
	b.WriteString("SHA-256: " + s.SHA256 + "\n")
	key := "db_import_sha256_not_compared"
	if s.SHA256Compared {
		key = "db_import_sha256_compared"
	}
	b.WriteString(a.loc.T(key) + "\n")
	b.WriteString("\n" + a.loc.T("db_status_sources") + "\n")
	a.writeSources(&b, s.Sources, fr)
	b.WriteString("\n" + a.loc.T("db_note_bundle_unsigned_import") + "\n")
	b.WriteString(a.loc.T("db_note_bundle_age") + "\n")
	b.WriteString(a.loc.T("db_note_licenses") + "\n")
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// exportReportJSON is the JSON form of "db export". The published schema in
// api/ describes every field; a change here needs the same change there.
type exportReportJSON struct {
	Bundle    string `json:"bundle"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	// Signed is always false: there is no signature yet.
	Signed          bool                 `json:"signed"`
	Database        dbbundle.Database    `json:"database"`
	Advisories      int64                `json:"advisories"`
	Sources         []sourceJSON         `json:"sources"`
	DurationSeconds float64              `json:"duration_seconds"`
	Attribution     attribution.Metadata `json:"attribution"`
}

// olderSourceJSON is a source for which the replaced database was ahead.
type olderSourceJSON struct {
	Source            string    `json:"source"`
	PreviousFetchedAt time.Time `json:"previous_fetched_at"`
	// FetchedAt is absent when the bundle does not have the source.
	FetchedAt *time.Time `json:"fetched_at,omitempty"`
}

// importReportJSON is the JSON form of "db import". The published schema in
// api/ describes every field; a change here needs the same change there.
type importReportJSON struct {
	Bundle         string `json:"bundle"`
	SHA256         string `json:"sha256"`
	SHA256Compared bool   `json:"sha256_compared"`
	// Signed is always false: there is no signature yet.
	Signed bool   `json:"signed"`
	Path   string `json:"path"`
	// Database is the database as it is in the bundle.
	Database dbbundle.Database `json:"database"`
	// SchemaVersion is the version after the import.
	SchemaVersion      int64                `json:"schema_version"`
	Replaced           bool                 `json:"replaced"`
	Older              []olderSourceJSON    `json:"older"`
	PreviousUnreadable bool                 `json:"previous_unreadable"`
	Advisories         int64                `json:"advisories"`
	SizeBytes          int64                `json:"size_bytes"`
	Freshness          freshnessJSON        `json:"freshness"`
	Sources            []sourceJSON         `json:"sources"`
	DurationSeconds    float64              `json:"duration_seconds"`
	Exit               exitcode.Summary     `json:"exit"`
	Attribution        attribution.Metadata `json:"attribution"`
}
