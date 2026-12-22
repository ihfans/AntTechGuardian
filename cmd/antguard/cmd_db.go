// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// sourceOSVDirect is the only update source available so far: the
// official OSV exports, fetched directly.
const sourceOSVDirect = "osv-direct"

// Test hooks: tests point the OSV provider at a local server and shorten
// the retry backoff. They are never set by the binary itself.
var (
	osvBaseURL      = osv.DefaultBaseURL
	osvRetryBackoff time.Duration
)

func registerDBCmd(a *app, root *cobra.Command) {
	db := &cobra.Command{
		Use:   "db",
		Short: a.loc.T("db_short"),
		Long:  a.loc.T("db_long"),
		Args:  a.noSubcommandArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_ = a.usage(cmd, cmd.ErrOrStderr())
			return newUsageError(cmd.CommandPath(), a.loc.T("err_missing_command"))
		},
	}
	db.AddCommand(newDBUpdateCmd(a), newDBStatusCmd(a))
	root.AddCommand(db)
}

type dbUpdateFlags struct {
	source     string
	ecosystems []string
	dbPath     string
	fresh      bool
	output     string
}

func newDBUpdateCmd(a *app) *cobra.Command {
	var f dbUpdateFlags
	cmd := &cobra.Command{
		Use:     "update",
		Short:   a.loc.T("db_update_short"),
		Long:    a.loc.T("db_update_long"),
		Example: "  antguard db update --source osv-direct --ecosystem Go --ecosystem crates.io",
		Args:    a.noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.dbUpdate(cmd.Context(), cmd, f)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.source, "source", "", a.loc.T("db_flag_source"))
	fl.StringArrayVar(&f.ecosystems, "ecosystem", nil, a.loc.T("db_flag_ecosystem"))
	fl.StringVar(&f.dbPath, "db-path", "", a.loc.T("db_flag_db_path"))
	fl.BoolVar(&f.fresh, "fresh", false, a.loc.T("db_flag_fresh"))
	fl.StringVarP(&f.output, "output", "o", outputText, a.loc.T("db_flag_output"))
	_ = cmd.RegisterFlagCompletionFunc("source", cobra.FixedCompletions(
		[]cobra.Completion{sourceOSVDirect}, cobra.ShellCompDirectiveNoFileComp))
	_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(
		[]cobra.Completion{outputText, outputJSON}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

func newDBStatusCmd(a *app) *cobra.Command {
	var dbPath, output string
	cmd := &cobra.Command{
		Use:   "status",
		Short: a.loc.T("db_status_short"),
		Long:  a.loc.T("db_status_long"),
		Args:  a.noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.dbStatus(cmd.Context(), cmd, dbPath, output)
		},
	}
	cmd.Flags().StringVar(&dbPath, "db-path", "", a.loc.T("db_flag_db_path"))
	cmd.Flags().StringVarP(&output, "output", "o", outputText, a.loc.T("db_flag_output"))
	_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(
		[]cobra.Completion{outputText, outputJSON}, cobra.ShellCompDirectiveNoFileComp))
	return cmd
}

func (a *app) checkOutput(cmdPath, output string) error {
	if output == outputText || output == outputJSON {
		return nil
	}
	return newUsageError(cmdPath, a.loc.T("err_invalid_output", map[string]any{
		"Value":     fmt.Sprintf("%q", output),
		"Supported": outputText + ", " + outputJSON,
	}))
}

// dbPath returns the database path from the flag or the default location.
func dbPath(flag string) (string, error) {
	if flag != "" {
		return filepath.Abs(flag)
	}
	return storage.DefaultPath("")
}

// updateFailed wraps a download or archive failure with a localized
// message and the DB_UPDATE_FAILED reason.
func (a *app) updateFailed(err error) error {
	return exitcode.New(domain.ReasonDBUpdateFailed, errors.New(a.loc.T("db_err_update_failed", map[string]any{"Error": err.Error()})))
}

func (a *app) dbUpdate(ctx context.Context, cmd *cobra.Command, f dbUpdateFlags) error {
	path := cmd.CommandPath()
	switch f.source {
	case sourceOSVDirect:
	case "":
		return newUsageError(path, a.loc.T("db_err_source_required", map[string]any{"Supported": sourceOSVDirect}))
	default:
		return newUsageError(path, a.loc.T("err_invalid_arg", map[string]any{
			"Value": fmt.Sprintf("%q", f.source), "Supported": sourceOSVDirect,
		}))
	}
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
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}

	provider, err := osv.New(osv.Options{
		BaseURL:   osvBaseURL,
		UserAgent: "antguard/" + buildinfo.Get().Version,
		Backoff:   osvRetryBackoff,
		TempDir:   filepath.Dir(file),
		Logger:    a.logger,
	})
	if err != nil {
		return err
	}

	known, err := provider.Ecosystems(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return a.updateFailed(err)
	}
	ecos, err := a.resolveEcosystems(path, f.ecosystems, known)
	if err != nil {
		return err
	}

	progress := io.Discard
	if a.cfg.LogLevel != config.LogError {
		progress = cmd.ErrOrStderr()
	}
	rep, err := dbupdate.Update(ctx, dbupdate.Options{
		Path:       file,
		Ecosystems: ecos,
		Fresh:      f.fresh,
		Provider:   provider,
		Logger:     a.logger,
		OnEcosystem: func(eco domain.Ecosystem, url string) {
			fmt.Fprintln(progress, a.loc.T("db_progress_download", map[string]any{"Ecosystem": eco, "URL": url}))
		},
	})
	if err != nil {
		if r, ok := exitcode.ReasonOf(err); ok && r == domain.ReasonDBUpdateFailed {
			return a.updateFailed(err)
		}
		return err
	}
	if f.output == outputJSON {
		return writeJSON(cmd.OutOrStdout(), updateJSON(rep))
	}
	return a.printUpdate(cmd.OutOrStdout(), rep)
}

// resolveEcosystems maps the requested names onto the names OSV
// publishes, ignoring case, and removes duplicates.
func (a *app) resolveEcosystems(cmdPath string, requested []string, known []domain.Ecosystem) ([]domain.Ecosystem, error) {
	var out []domain.Ecosystem
	for _, r := range requested {
		var match domain.Ecosystem
		for _, k := range known {
			if string(k) == r {
				match = k
				break
			}
			if match == "" && strings.EqualFold(string(k), r) {
				match = k
			}
		}
		if match == "" {
			return nil, newUsageError(cmdPath, a.loc.T("db_err_unknown_ecosystem", map[string]any{
				"Value": fmt.Sprintf("%q", r),
				"URL":   osvBaseURL + "/ecosystems.txt",
			}))
		}
		if !slices.Contains(out, match) {
			out = append(out, match)
		}
	}
	return out, nil
}

func (a *app) printUpdate(w io.Writer, rep *dbupdate.Report) error {
	var b strings.Builder
	for _, r := range rep.Archives {
		if r.NotModified {
			b.WriteString(a.loc.T("db_update_not_modified", map[string]any{"Ecosystem": r.Ecosystem}) + "\n")
			continue
		}
		check := a.loc.T("db_update_checksum_none")
		if r.ChecksumVerified {
			check = a.loc.T("db_update_checksum_ok")
		}
		b.WriteString(a.loc.T("db_update_ecosystem", map[string]any{
			"Ecosystem": r.Ecosystem,
			"Stored":    r.Delivered,
			"Rejected":  r.Rejected,
			"Withdrawn": r.Withdrawn,
			"Malicious": r.Malicious,
			"Size":      humanBytes(r.Bytes),
			"Checksum":  check,
		}) + "\n")
	}
	b.WriteString(a.loc.T("db_update_done", map[string]any{
		"Path":       rep.Path,
		"Advisories": rep.Advisories,
		"Size":       humanBytes(rep.SizeBytes),
		"Duration":   rep.Duration.Round(100 * time.Millisecond).String(),
	}) + "\n")
	b.WriteString(a.loc.T("db_note_osv_direct") + "\n")
	b.WriteString(a.loc.T("db_note_licenses") + "\n")
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

type archiveJSON struct {
	Ecosystem        string     `json:"ecosystem"`
	URL              string     `json:"url"`
	FetchedAt        time.Time  `json:"fetched_at"`
	UpstreamModified *time.Time `json:"upstream_modified,omitempty"`
	NotModified      bool       `json:"not_modified"`
	Bytes            int64      `json:"bytes"`
	ChecksumVerified bool       `json:"checksum_verified"`
	Records          int        `json:"records"`
	Stored           int        `json:"stored"`
	Rejected         int        `json:"rejected"`
	Withdrawn        int        `json:"withdrawn"`
	Malicious        int        `json:"malicious"`
}

type updateReportJSON struct {
	Source          string               `json:"source"`
	Path            string               `json:"path"`
	Advisories      int64                `json:"advisories"`
	SizeBytes       int64                `json:"size_bytes"`
	DurationSeconds float64              `json:"duration_seconds"`
	Signed          bool                 `json:"signed"`
	Archives        []archiveJSON        `json:"archives"`
	Attribution     attribution.Metadata `json:"attribution"`
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func updateJSON(rep *dbupdate.Report) updateReportJSON {
	out := updateReportJSON{
		Source:          sourceOSVDirect,
		Path:            rep.Path,
		Advisories:      rep.Advisories,
		SizeBytes:       rep.SizeBytes,
		DurationSeconds: rep.Duration.Seconds(),
		Archives:        []archiveJSON{},
		Attribution:     attribution.Meta(),
	}
	for _, r := range rep.Archives {
		out.Archives = append(out.Archives, archiveJSON{
			Ecosystem:        string(r.Ecosystem),
			URL:              r.URL,
			FetchedAt:        r.FetchedAt.UTC(),
			UpstreamModified: optTime(r.LastModified),
			NotModified:      r.NotModified,
			Bytes:            r.Bytes,
			ChecksumVerified: r.ChecksumVerified,
			Records:          r.Records,
			Stored:           r.Delivered,
			Rejected:         r.Rejected,
			Withdrawn:        r.Withdrawn,
			Malicious:        r.Malicious,
		})
	}
	return out
}

type sourceJSON struct {
	Source           string     `json:"source"`
	FetchedAt        time.Time  `json:"fetched_at"`
	UpstreamModified *time.Time `json:"upstream_modified,omitempty"`
	Origin           string     `json:"origin"`
}

type licenseJSON struct {
	Source      string `json:"source"`
	License     string `json:"license"`
	Attribution string `json:"attribution"`
	URL         string `json:"url"`
}

type statusJSON struct {
	Path          string               `json:"path"`
	SchemaVersion int64                `json:"schema_version"`
	BuiltAt       *time.Time           `json:"built_at,omitempty"`
	Advisories    int64                `json:"advisories"`
	SizeBytes     int64                `json:"size_bytes"`
	Sources       []sourceJSON         `json:"sources"`
	DataLicenses  []licenseJSON        `json:"data_licenses"`
	Attribution   attribution.Metadata `json:"attribution"`
}

func (a *app) dbStatus(ctx context.Context, cmd *cobra.Command, flagPath, output string) error {
	if err := a.checkOutput(cmd.CommandPath(), output); err != nil {
		return err
	}
	file, err := dbPath(flagPath)
	if err != nil {
		return err
	}
	st, err := storage.Open(ctx, file, storage.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer st.Close()
	meta, err := st.Metadata(ctx)
	if err != nil {
		return err
	}
	count, err := st.CountAdvisories(ctx)
	if err != nil {
		return err
	}
	var size int64
	if fi, err := os.Stat(file); err == nil {
		size = fi.Size()
	}
	s := statusJSON{
		Path:          file,
		SchemaVersion: meta.SchemaVersion,
		BuiltAt:       optTime(meta.BuiltAt),
		Advisories:    count,
		SizeBytes:     size,
		Sources:       []sourceJSON{},
		DataLicenses:  []licenseJSON{},
		Attribution:   attribution.Meta(),
	}
	for _, f := range meta.Sources {
		s.Sources = append(s.Sources, sourceJSON{Source: f.Source, FetchedAt: f.FetchedAt.UTC(), UpstreamModified: optTime(f.UpstreamModified), Origin: f.Origin})
	}
	for _, l := range meta.Licenses {
		s.DataLicenses = append(s.DataLicenses, licenseJSON(l))
	}
	if output == outputJSON {
		return writeJSON(cmd.OutOrStdout(), s)
	}
	return a.printStatus(cmd.OutOrStdout(), s)
}

func (a *app) printStatus(w io.Writer, s statusJSON) error {
	now := time.Now()
	built := a.loc.T("db_status_unknown")
	if s.BuiltAt != nil {
		built = s.BuiltAt.Format(time.RFC3339)
	}
	type field struct{ label, value string }
	fields := []field{
		{a.loc.T("db_status_label_path"), s.Path},
		{a.loc.T("db_status_label_schema"), fmt.Sprint(s.SchemaVersion)},
		{a.loc.T("db_status_label_built"), built},
		{a.loc.T("db_status_label_advisories"), fmt.Sprint(s.Advisories)},
		{a.loc.T("db_status_label_size"), humanBytes(s.SizeBytes)},
	}
	width := 0
	for _, f := range fields {
		width = max(width, utf8.RuneCountInString(f.label))
	}
	var b strings.Builder
	for _, f := range fields {
		pad := width - utf8.RuneCountInString(f.label)
		fmt.Fprintf(&b, "%s%s : %s\n", f.label, strings.Repeat(" ", pad), f.value)
	}

	b.WriteString("\n" + a.loc.T("db_status_sources") + "\n")
	if len(s.Sources) == 0 {
		b.WriteString("  " + a.loc.T("db_status_none") + "\n")
	}
	osvDirect := false
	for _, f := range s.Sources {
		if strings.HasPrefix(f.Source, dbupdate.SourcePrefix) {
			osvDirect = true
		}
		upstream := a.loc.T("db_status_unknown")
		if f.UpstreamModified != nil {
			upstream = f.UpstreamModified.Format(time.RFC3339)
		}
		b.WriteString("  " + a.loc.T("db_status_source", map[string]any{
			"Source":   f.Source,
			"Fetched":  f.FetchedAt.Format(time.RFC3339),
			"Age":      now.Sub(f.FetchedAt).Round(time.Minute).String(),
			"Upstream": upstream,
		}) + "\n")
		if f.Origin != "" {
			b.WriteString("    " + f.Origin + "\n")
		}
	}

	b.WriteString("\n" + a.loc.T("db_status_licenses") + "\n")
	if len(s.DataLicenses) == 0 {
		b.WriteString("  " + a.loc.T("db_status_none") + "\n")
	}
	for _, l := range s.DataLicenses {
		fmt.Fprintf(&b, "  %s: %s (%s)", l.Attribution, l.License, l.Source)
		if l.URL != "" {
			b.WriteString(" " + l.URL)
		}
		b.WriteString("\n")
	}
	if osvDirect {
		b.WriteString("\n" + a.loc.T("db_note_osv_direct") + "\n")
	}
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// humanBytes formats a size in binary units.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 4; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTP"[exp])
}
