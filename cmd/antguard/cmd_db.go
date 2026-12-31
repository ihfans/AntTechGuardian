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
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/dbupdate"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/freshness"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// Update sources: the official OSV exports, fetched directly, and the
// CISA KEV catalog.
const (
	sourceOSVDirect = "osv-direct"
	sourceCISAKEV   = kev.SourceName
)

// (sourceReleaseIndex, the release index source, is in cmd_db_releases.go,
// and the GitHub Advisory Database sources are in cmd_db_ghsa.go.)

// supportedSources lists the --source values for messages.
const supportedSources = sourceOSVDirect + ", " + sourceGHSA + ", " + sourceGHSAMalware + ", " + sourceCISAKEV + ", " + sourceReleaseIndex

// Test hooks: tests point the providers at local servers, shorten the
// retry backoff and move the clock. They are never set by the binary
// itself.
var (
	osvBaseURL      = osv.DefaultBaseURL
	osvRetryBackoff time.Duration
	kevURL          = kev.DefaultURL
	clock           = time.Now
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
	db.AddCommand(newDBUpdateCmd(a), newDBStatusCmd(a), newDBBuildCmd(a), newDBExportCmd(a), newDBImportCmd(a))
	root.AddCommand(db)
}

type dbUpdateFlags struct {
	source     string
	ecosystems []string
	dbPath     string
	fresh      bool
	output     string
	window     string
}

func newDBUpdateCmd(a *app) *cobra.Command {
	var f dbUpdateFlags
	cmd := &cobra.Command{
		Use:     "update",
		Short:   a.loc.T("db_update_short"),
		Long:    a.loc.T("db_update_long"),
		Example: "  antguard db update --source osv-direct --ecosystem Go --ecosystem crates.io\n  antguard db update --source ghsa\n  antguard db update --source cisa-kev",
		Args:    a.noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.dbUpdate(cmd.Context(), cmd, f)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.source, "source", "", a.loc.T("db_flag_source"))
	fl.StringArrayVar(&f.ecosystems, "ecosystem", nil, a.loc.T("db_flag_ecosystem"))
	fl.StringVar(&f.dbPath, "db-path", "", a.loc.T("db_flag_db_path"))
	fl.StringVar(&f.window, "window", "", a.loc.T("db_flag_window"))
	fl.BoolVar(&f.fresh, "fresh", false, a.loc.T("db_flag_fresh"))
	fl.StringVarP(&f.output, "output", "o", outputText, a.loc.T("db_flag_output"))
	_ = cmd.RegisterFlagCompletionFunc("source", cobra.FixedCompletions(
		[]cobra.Completion{sourceOSVDirect, sourceGHSA, sourceGHSAMalware, sourceCISAKEV, sourceReleaseIndex}, cobra.ShellCompDirectiveNoFileComp))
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
		if len(f.ecosystems) == 0 {
			return newUsageError(path, a.loc.T("db_err_ecosystem_required"))
		}
		if f.window != "" {
			return newUsageError(path, a.loc.T("db_err_window_flag"))
		}
	case sourceCISAKEV:
		if len(f.ecosystems) > 0 || f.fresh || f.window != "" {
			return newUsageError(path, a.loc.T("db_err_kev_flags"))
		}
	case sourceGHSA, sourceGHSAMalware:
		if len(f.ecosystems) > 0 || f.fresh || f.window != "" {
			return newUsageError(path, a.loc.T("db_err_ghsa_flags", map[string]any{"Source": f.source}))
		}
	case sourceReleaseIndex:
		if len(f.ecosystems) == 0 {
			return newUsageError(path, a.loc.T("db_err_release_ecosystem_required", map[string]any{"Supported": strings.Join(releaseEcosystems, ", ")}))
		}
	case "":
		return newUsageError(path, a.loc.T("db_err_source_required", map[string]any{"Supported": supportedSources}))
	default:
		return newUsageError(path, a.loc.T("err_invalid_arg", map[string]any{
			"Value": fmt.Sprintf("%q", f.source), "Supported": supportedSources,
		}))
	}
	if err := a.checkOutput(path, f.output); err != nil {
		return err
	}
	file, err := dbPath(f.dbPath)
	if err != nil {
		return err
	}
	if a.cfg.DB.Airgapped() {
		// Checked before anything else: air-gapped mode never makes a
		// network request.
		return newUsageError(path, a.loc.T("db_err_airgapped", map[string]any{"Path": file}))
	}
	// The lock covers the whole update, network requests included, so a
	// second update waits for nothing and changes nothing.
	lock, err := a.lockDB(file)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Unlock() }()

	switch f.source {
	case sourceCISAKEV:
		return a.dbUpdateKEV(ctx, cmd, file, lock, f.output)
	case sourceGHSA, sourceGHSAMalware:
		return a.dbUpdateGHSA(ctx, cmd, f, file, lock)
	case sourceReleaseIndex:
		return a.dbUpdateReleases(ctx, cmd, f, file, lock)
	}

	provider, ecos, err := a.osvProvider(ctx, path, file, f.ecosystems)
	if err != nil {
		return err
	}
	progress := a.progressOutput(cmd)
	rep, err := dbupdate.Update(ctx, dbupdate.Options{
		Path:       file,
		Ecosystems: ecos,
		Fresh:      f.fresh,
		Provider:   provider,
		Logger:     a.logger,
		Lock:       lock,
		OnEcosystem: func(eco domain.Ecosystem, url string) {
			fmt.Fprintln(progress, a.loc.T("db_progress_download", map[string]any{"Ecosystem": eco, "URL": url}))
		},
	})
	if err != nil {
		return a.writeFailed(file, err)
	}
	if f.output == outputJSON {
		return writeJSON(cmd.OutOrStdout(), updateJSON(rep))
	}
	return a.printUpdate(cmd.OutOrStdout(), rep)
}

// lockDB takes the update lock of the database file.
func (a *app) lockDB(file string) (*storage.Lock, error) {
	lock, err := dbupdate.AcquireLock(file)
	if errors.Is(err, storage.ErrLocked) {
		return nil, exitcode.New(domain.ReasonDBUpdateFailed, errors.New(a.loc.T("db_err_locked", map[string]any{
			"Path": file, "Lock": storage.LockPath(file),
		})))
	}
	return lock, err
}

// writeFailed explains why the database file was not updated. Errors
// without an update failure in them are returned as they are.
func (a *app) writeFailed(file string, err error) error {
	if errors.Is(err, storage.ErrInUse) {
		return exitcode.New(domain.ReasonDBUpdateFailed, errors.New(a.loc.T("db_err_in_use", map[string]any{"Path": file})))
	}
	if r, ok := exitcode.ReasonOf(err); ok && r == domain.ReasonDBUpdateFailed {
		return a.updateFailed(err)
	}
	return err
}

// osvProvider returns the provider of the OSV exports and the ecosystems
// that the arguments name. It contacts OSV.
func (a *app) osvProvider(ctx context.Context, cmdPath, file string, ecosystems []string) (*osv.Provider, []domain.Ecosystem, error) {
	provider, err := osv.New(osv.Options{
		BaseURL:   osvBaseURL,
		UserAgent: "antguard/" + buildinfo.Get().Version,
		Backoff:   osvRetryBackoff,
		TempDir:   filepath.Dir(file),
		Logger:    a.logger,
	})
	if err != nil {
		return nil, nil, err
	}
	known, err := provider.Ecosystems(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, a.updateFailed(err)
	}
	ecos, err := a.resolveEcosystems(cmdPath, ecosystems, known)
	return provider, ecos, err
}

// progressOutput returns where progress is written: stderr, or nowhere with
// --quiet.
func (a *app) progressOutput(cmd *cobra.Command) io.Writer {
	if a.cfg.LogLevel == config.LogError {
		return io.Discard
	}
	return cmd.ErrOrStderr()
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
	a.writeImported(&b, rep.Archives)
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

// writeImported writes what was imported from each OSV export.
func (a *app) writeImported(b *strings.Builder, archives []*osv.ArchiveResult) {
	for _, r := range archives {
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

// updateReportJSON is the JSON form of "db update --source osv-direct". The
// published schema in api/ describes every field; a change here needs the
// same change there.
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
	return updateReportJSON{
		Source:          sourceOSVDirect,
		Path:            rep.Path,
		Advisories:      rep.Advisories,
		SizeBytes:       rep.SizeBytes,
		DurationSeconds: rep.Duration.Seconds(),
		Archives:        archivesJSON(rep.Archives),
		Attribution:     attribution.Meta(),
	}
}

func archivesJSON(archives []*osv.ArchiveResult) []archiveJSON {
	out := []archiveJSON{}
	for _, r := range archives {
		out = append(out, archiveJSON{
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
	// AgeSeconds is the time since FetchedAt at evaluated_at.
	AgeSeconds int64 `json:"age_seconds"`
	// MaxAgeSeconds is the limit that applies to the source.
	MaxAgeSeconds int64 `json:"max_age_seconds"`
	// LimitFeed is the feed whose limit applies.
	LimitFeed string   `json:"limit_feed"`
	Feeds     []string `json:"feeds"`
	Stale     bool     `json:"stale"`
	// ClockSkew is set when fetched_at lies in the future.
	ClockSkew bool `json:"clock_skew"`
}

// freshnessJSON describes the freshness verdict and the policy behind it.
type freshnessJSON struct {
	// State is "fresh", "stale" or "missing".
	State       string    `json:"state"`
	EvaluatedAt time.Time `json:"evaluated_at"`
	// Mode is "online" or "airgapped".
	Mode string `json:"mode"`
	CI   bool   `json:"ci"`
	// Enforced is set when a stale database fails the run.
	Enforced bool `json:"enforced"`
	// MaxAgeOverride is db.max_age when set; it replaces every built-in
	// limit.
	MaxAgeOverride string `json:"max_age_override,omitempty"`
	// Relaxed is set when db.max_age allows data older than a built-in
	// limit.
	Relaxed bool `json:"relaxed"`
}

type licenseJSON struct {
	Source      string `json:"source"`
	License     string `json:"license"`
	Attribution string `json:"attribution"`
	URL         string `json:"url"`
}

// statusJSON is the JSON form of "antguard db status". The published schema
// in api/ describes every field; a change here needs the same change there.
type statusJSON struct {
	Path          string        `json:"path"`
	SchemaVersion int64         `json:"schema_version"`
	BuiltAt       *time.Time    `json:"built_at,omitempty"`
	Advisories    int64         `json:"advisories"`
	SizeBytes     int64         `json:"size_bytes"`
	Freshness     freshnessJSON `json:"freshness"`
	// ConfigWarnings are as in the scan report.
	ConfigWarnings []configWarning `json:"config_warnings,omitempty"`
	Sources        []sourceJSON    `json:"sources"`
	// KEV describes the stored CISA KEV catalog; absent when none is
	// stored.
	KEV *kevStatusJSON `json:"kev,omitempty"`
	// ReleaseIndex is the coverage of the release index per ecosystem;
	// empty when none is stored.
	ReleaseIndex []releaseStatusJSON  `json:"release_index"`
	DataLicenses []licenseJSON        `json:"data_licenses"`
	Exit         exitcode.Summary     `json:"exit"`
	Attribution  attribution.Metadata `json:"attribution"`
}

// freshnessPolicy returns the freshness policy of this run.
func (a *app) freshnessPolicy() freshness.Policy {
	return freshness.Policy{CI: a.cfg.CI, Airgapped: a.cfg.DB.Airgapped(), MaxAge: a.cfg.DB.MaxAge}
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
	if errors.Is(err, storage.ErrMissing) {
		return exitcode.New(domain.ReasonDBMissing, errors.New(a.updateText("db_err_missing", map[string]any{"Path": file})))
	}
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
	kevInfo, err := kevStatus(ctx, st)
	if err != nil {
		return err
	}
	releaseInfo, err := releaseStatus(ctx, st)
	if err != nil {
		return err
	}
	var size int64
	if fi, err := os.Stat(file); err == nil {
		size = fi.Size()
	}
	fr := freshness.Evaluate(meta.Sources, a.freshnessPolicy(), clock())
	var exit exitcode.Result
	exit.AddExitReasons(fr.Failing())

	s := statusJSON{
		Path:           file,
		SchemaVersion:  meta.SchemaVersion,
		BuiltAt:        optTime(meta.BuiltAt),
		Advisories:     count,
		SizeBytes:      size,
		Freshness:      a.freshnessReport(fr),
		ConfigWarnings: a.configWarnings(),
		Sources:        sourcesReport(meta.Sources, fr),
		KEV:            kevInfo,
		ReleaseIndex:   releaseInfo,
		DataLicenses:   []licenseJSON{},
		Exit:           exit.Summary(),
		Attribution:    attribution.Meta(),
	}
	for _, l := range meta.Licenses {
		s.DataLicenses = append(s.DataLicenses, licenseJSON(l))
	}
	if output == outputJSON {
		err = writeJSON(cmd.OutOrStdout(), s)
	} else {
		err = a.printStatus(cmd.OutOrStdout(), s, fr)
	}
	if err != nil {
		return err
	}
	return a.freshnessVerdict(cmd.ErrOrStderr(), fr)
}

// freshnessReport describes fr and the policy of this run.
func (a *app) freshnessReport(fr freshness.Report) freshnessJSON {
	return freshnessJSON{
		State:          freshnessState(fr),
		EvaluatedAt:    fr.Now.UTC(),
		Mode:           a.cfg.DB.Mode,
		CI:             fr.Policy.CI,
		Enforced:       fr.Policy.Enforced(),
		MaxAgeOverride: a.cfg.DB.MaxAgeText,
		Relaxed:        fr.Policy.Relaxed(),
	}
}

// sourcesReport describes the sources in the order of fr, which was
// evaluated from them.
func sourcesReport(sources []storage.SourceFreshness, fr freshness.Report) []sourceJSON {
	out := []sourceJSON{}
	byName := map[string]storage.SourceFreshness{}
	for _, f := range sources {
		byName[f.Source] = f
	}
	for _, v := range fr.Sources {
		f := byName[v.Source]
		feeds := make([]string, 0, len(v.Feeds))
		for _, fd := range v.Feeds {
			feeds = append(feeds, string(fd))
		}
		out = append(out, sourceJSON{
			Source:           f.Source,
			FetchedAt:        f.FetchedAt.UTC(),
			UpstreamModified: optTime(f.UpstreamModified),
			Origin:           f.Origin,
			AgeSeconds:       int64(v.Age / time.Second),
			MaxAgeSeconds:    int64(v.MaxAge / time.Second),
			LimitFeed:        string(v.LimitFeed),
			Feeds:            feeds,
			Stale:            v.Stale,
			ClockSkew:        v.Future,
		})
	}
	return out
}

func freshnessState(r freshness.Report) string {
	switch {
	case r.Missing:
		return "missing"
	case r.Stale():
		return "stale"
	}
	return "fresh"
}

// freshnessVerdict turns a freshness report into the run's outcome: nil
// for a fresh database, a warning on w and nil when the policy only warns,
// and an error with the exit reason otherwise. Scans will use it too.
func (a *app) freshnessVerdict(w io.Writer, r freshness.Report) error {
	if r.OK() {
		return nil
	}
	if r.Missing {
		return exitcode.New(domain.ReasonDBMissing, errors.New(a.updateText("db_err_no_sources")))
	}
	var stale []string
	for _, s := range r.Sources {
		if s.Stale {
			stale = append(stale, s.Source)
		}
	}
	names := strings.Join(stale, ", ")
	if r.Err() != nil {
		key := "db_err_stale"
		if r.Policy.Airgapped {
			key = "db_err_stale_airgapped"
		}
		return exitcode.New(domain.ReasonDBStale, errors.New(a.loc.T(key, map[string]any{"Sources": names})))
	}
	a.printWarning(w, a.loc.T("db_warn_stale", map[string]any{"Sources": names}))
	return nil
}

// printWarning writes a warning to stderr, which is w.
func (a *app) printWarning(w io.Writer, text string) {
	prefix := a.loc.T("warn_prefix")
	if a.colorErr {
		prefix = console.Yellow(prefix)
	}
	fmt.Fprintln(w, prefix, text)
}

// formatAge formats a duration in days, hours and minutes.
func formatAge(d time.Duration) string {
	d = d.Round(time.Minute)
	days := d / (24 * time.Hour)
	hours := (d % (24 * time.Hour)) / time.Hour
	mins := (d % time.Hour) / time.Minute
	switch {
	case days > 0 && hours > 0:
		return fmt.Sprintf("%dd%dh", days, hours)
	case days > 0:
		return fmt.Sprintf("%dd", days)
	case hours > 0:
		return fmt.Sprintf("%dh%02dm", hours, mins)
	}
	return fmt.Sprintf("%dm", mins)
}

func (a *app) feedName(f freshness.Feed) string {
	switch f {
	case freshness.FeedAdvisories:
		return a.loc.T("db_feed_advisories")
	case freshness.FeedMalware:
		return a.loc.T("db_feed_malware")
	case freshness.FeedKEV:
		return a.loc.T("db_feed_kev")
	case freshness.FeedReleases:
		return a.loc.T("db_feed_releases")
	}
	return string(f)
}

// policyText describes the freshness policy in one line.
func (a *app) policyText(p freshness.Policy) string {
	data := map[string]any{
		"Main":  formatAge(p.Limit(freshness.FeedAdvisories)),
		"Fast":  formatAge(p.Limit(freshness.FeedMalware)),
		"Limit": formatAge(p.MaxAge),
	}
	switch {
	case p.Airgapped:
		return a.loc.T("db_policy_airgapped", data)
	case p.CI:
		return a.loc.T("db_policy_ci", data)
	}
	return a.loc.T("db_policy_interactive", data)
}

func (a *app) printStatus(w io.Writer, s statusJSON, fr freshness.Report) error {
	built := a.loc.T("db_status_unknown")
	if s.BuiltAt != nil {
		built = s.BuiltAt.Format(time.RFC3339)
	}
	state := a.loc.T("db_status_fresh")
	switch {
	case fr.Missing:
		state = a.loc.T("db_status_missing")
	case fr.Stale():
		state = a.loc.T("db_status_stale")
	}
	type field struct{ label, value string }
	fields := []field{
		{a.loc.T("db_status_label_path"), s.Path},
		{a.loc.T("db_status_label_schema"), fmt.Sprint(s.SchemaVersion)},
		{a.loc.T("db_status_label_built"), built},
		{a.loc.T("db_status_label_advisories"), fmt.Sprint(s.Advisories)},
		{a.loc.T("db_status_label_size"), humanBytes(s.SizeBytes)},
		{a.loc.T("db_status_label_freshness"), state},
		{a.loc.T("db_status_label_policy"), a.policyText(fr.Policy)},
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
	if fr.Policy.MaxAge > 0 && !fr.Policy.Airgapped {
		b.WriteString(a.loc.T("db_status_override", map[string]any{"Value": s.Freshness.MaxAgeOverride}) + "\n")
	}

	b.WriteString("\n" + a.loc.T("db_status_sources") + "\n")
	if len(s.Sources) == 0 {
		b.WriteString("  " + a.loc.T("db_status_none") + "\n")
	}
	a.writeSources(&b, s.Sources, fr)
	osvDirect, fromGHSA := false, false
	for _, f := range s.Sources {
		osvDirect = osvDirect || strings.HasPrefix(f.Source, dbupdate.SourcePrefix)
		fromGHSA = fromGHSA || f.Source == sourceGHSA || f.Source == sourceGHSAMalware
	}

	a.writeKEVStatus(&b, s.KEV)
	a.writeReleaseStatus(&b, s.ReleaseIndex)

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
	if fromGHSA {
		b.WriteString("\n" + a.loc.T("db_note_ghsa_https") + "\n" + a.loc.T("db_note_ghsa_osv") + "\n")
	}
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// writeSources writes the age of each source. fr was evaluated from sources.
func (a *app) writeSources(b *strings.Builder, sources []sourceJSON, fr freshness.Report) {
	for i, f := range sources {
		v := fr.Sources[i]
		upstream := a.loc.T("db_status_unknown")
		if f.UpstreamModified != nil {
			upstream = f.UpstreamModified.Format(time.RFC3339)
		}
		b.WriteString("  " + a.loc.T("db_status_source", map[string]any{
			"Source":   f.Source,
			"Fetched":  f.FetchedAt.Format(time.RFC3339),
			"Upstream": upstream,
		}) + "\n")
		srcState := a.loc.T("db_status_fresh")
		switch {
		case v.Future:
			srcState = a.loc.T("db_status_clock_skew")
		case v.Stale:
			srcState = a.loc.T("db_status_stale")
		}
		b.WriteString("    " + a.loc.T("db_status_source_age", map[string]any{
			"Age":   formatAge(v.Age),
			"Limit": formatAge(v.MaxAge),
			"Feed":  a.feedName(v.LimitFeed),
			"State": srcState,
		}) + "\n")
		if f.Origin != "" {
			b.WriteString("    " + f.Origin + "\n")
		}
	}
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
