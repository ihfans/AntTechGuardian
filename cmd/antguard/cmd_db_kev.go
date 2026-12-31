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
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// dbUpdateKEV runs "db update --source cisa-kev" with the update lock
// already held.
func (a *app) dbUpdateKEV(ctx context.Context, cmd *cobra.Command, file string, lock *storage.Lock, output string) error {
	provider, err := a.kevProvider()
	if err != nil {
		return err
	}
	if a.cfg.LogLevel != config.LogError {
		fmt.Fprintln(cmd.ErrOrStderr(), a.loc.T("db_progress_download", map[string]any{"Ecosystem": sourceCISAKEV, "URL": provider.URL()}))
	}
	rep, err := dbupdate.UpdateKEV(ctx, dbupdate.KEVOptions{
		Path:     file,
		Provider: provider,
		Logger:   a.logger,
		Lock:     lock,
		Now:      clock,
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
	if output == outputJSON {
		return writeJSON(cmd.OutOrStdout(), kevUpdateReport(rep))
	}
	return a.printKEVUpdate(cmd.OutOrStdout(), rep)
}

func (a *app) kevProvider() (*kev.Provider, error) {
	return kev.New(kev.Options{
		URL:       kevURL,
		UserAgent: "antguard/" + buildinfo.Get().Version,
		Backoff:   osvRetryBackoff,
		Logger:    a.logger,
		Now:       clock,
	})
}

// percent formats part/whole with one decimal, or "n/a" for an empty
// whole.
func percent(part, whole int64) string {
	if whole <= 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.1f%%", float64(part)*100/float64(whole))
}

// kevCoverageLines describes the KEV mapping coverage.
func (a *app) kevCoverageLines(c storage.KEVCoverage) []string {
	lines := []string{
		a.loc.T("db_kev_coverage", map[string]any{
			"Mapped": c.Mapped, "Entries": c.Entries, "Percent": percent(c.Mapped, c.Entries), "Unmapped": c.Unmapped(),
		}),
		a.loc.T("db_kev_coverage_ransomware", map[string]any{"Mapped": c.MappedRansomware, "Entries": c.Ransomware}),
	}
	if len(c.ByEcosystem) > 0 {
		parts := make([]string, 0, len(c.ByEcosystem))
		for _, e := range c.ByEcosystem {
			parts = append(parts, fmt.Sprintf("%s %d", quote(string(e.Ecosystem)), e.Count))
		}
		lines = append(lines, a.loc.T("db_kev_coverage_ecosystems", map[string]any{"List": strings.Join(parts, ", ")}))
	}
	return lines
}

// writeKEVImport writes what was imported from the KEV catalog.
func (a *app) writeKEVImport(b *strings.Builder, rep *dbupdate.KEVReport) {
	cat := rep.Catalog
	if rep.Fetch.NotModified {
		b.WriteString(a.loc.T("db_kev_not_modified", map[string]any{"Version": cat.Version, "Entries": cat.Count}) + "\n")
	} else {
		b.WriteString(a.loc.T("db_kev_imported", map[string]any{
			"Version":    cat.Version,
			"Released":   cat.Released.Format(time.RFC3339),
			"Entries":    cat.Count,
			"Ransomware": rep.Coverage.Ransomware,
			"Size":       humanBytes(rep.Fetch.Bytes),
		}) + "\n")
	}
	for _, l := range a.kevCoverageLines(rep.Coverage) {
		b.WriteString(l + "\n")
	}
}

func (a *app) printKEVUpdate(w io.Writer, rep *dbupdate.KEVReport) error {
	var b strings.Builder
	a.writeKEVImport(&b, rep)
	b.WriteString(a.loc.T("db_update_done", map[string]any{
		"Path":       rep.Path,
		"Advisories": rep.Advisories,
		"Size":       humanBytes(rep.SizeBytes),
		"Duration":   rep.Duration.Round(100 * time.Millisecond).String(),
	}) + "\n")
	b.WriteString(a.loc.T("db_note_kev_scope") + "\n")
	b.WriteString(a.loc.T("db_note_kev_https") + "\n")
	b.WriteString(a.loc.T("db_note_licenses") + "\n")
	b.WriteString("\n" + attribution.Terminal() + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

type kevCatalogJSON struct {
	Version  string    `json:"version"`
	Released time.Time `json:"released"`
	Entries  int64     `json:"entries"`
	URL      string    `json:"url"`
	// FetchedAt is when the stored catalog content was downloaded.
	FetchedAt time.Time `json:"fetched_at"`
}

type kevCountJSON struct {
	Entries  int64 `json:"entries"`
	Mapped   int64 `json:"mapped"`
	Unmapped int64 `json:"unmapped"`
}

type kevEcosystemJSON struct {
	Ecosystem string `json:"ecosystem"`
	Mapped    int64  `json:"mapped"`
}

// kevCoverageJSON is the KEV mapping coverage: a KEV CVE is mapped when
// at least one advisory in the database that is not withdrawn has it as
// its ID or as an alias.
type kevCoverageJSON struct {
	kevCountJSON
	// Ratio is mapped / entries, 0 when there are no entries.
	Ratio float64 `json:"ratio"`
	// Ransomware counts entries with knownRansomwareCampaignUse "Known".
	Ransomware  kevCountJSON       `json:"ransomware_known"`
	ByEcosystem []kevEcosystemJSON `json:"by_ecosystem"`
}

type kevStatusJSON struct {
	Catalog  kevCatalogJSON  `json:"catalog"`
	Coverage kevCoverageJSON `json:"coverage"`
}

// kevUpdateJSON is the JSON form of "db update --source cisa-kev". The
// published schema in api/ describes every field; a change here needs the
// same change there.
type kevUpdateJSON struct {
	Source           string               `json:"source"`
	Path             string               `json:"path"`
	URL              string               `json:"url"`
	FetchedAt        time.Time            `json:"fetched_at"`
	UpstreamModified *time.Time           `json:"upstream_modified,omitempty"`
	NotModified      bool                 `json:"not_modified"`
	Bytes            int64                `json:"bytes"`
	Catalog          kevCatalogJSON       `json:"catalog"`
	Coverage         kevCoverageJSON      `json:"coverage"`
	Advisories       int64                `json:"advisories"`
	SizeBytes        int64                `json:"size_bytes"`
	DurationSeconds  float64              `json:"duration_seconds"`
	Signed           bool                 `json:"signed"`
	Attribution      attribution.Metadata `json:"attribution"`
}

func kevCatalogReport(c storage.KEVCatalog) kevCatalogJSON {
	return kevCatalogJSON{Version: c.Version, Released: c.Released.UTC(), Entries: c.Count, URL: c.URL, FetchedAt: c.FetchedAt.UTC()}
}

func kevCoverageReport(c storage.KEVCoverage) kevCoverageJSON {
	out := kevCoverageJSON{
		kevCountJSON: kevCountJSON{Entries: c.Entries, Mapped: c.Mapped, Unmapped: c.Unmapped()},
		Ransomware:   kevCountJSON{Entries: c.Ransomware, Mapped: c.MappedRansomware, Unmapped: c.Ransomware - c.MappedRansomware},
		ByEcosystem:  []kevEcosystemJSON{},
	}
	if c.Entries > 0 {
		out.Ratio = float64(c.Mapped) / float64(c.Entries)
	}
	for _, e := range c.ByEcosystem {
		out.ByEcosystem = append(out.ByEcosystem, kevEcosystemJSON{Ecosystem: string(e.Ecosystem), Mapped: e.Count})
	}
	return out
}

func kevUpdateReport(rep *dbupdate.KEVReport) kevUpdateJSON {
	return kevUpdateJSON{
		Source:           sourceCISAKEV,
		Path:             rep.Path,
		URL:              rep.Fetch.URL,
		FetchedAt:        rep.Fetch.FetchedAt.UTC(),
		UpstreamModified: optTime(rep.Fetch.LastModified),
		NotModified:      rep.Fetch.NotModified,
		Bytes:            rep.Fetch.Bytes,
		Catalog:          kevCatalogReport(rep.Catalog),
		Coverage:         kevCoverageReport(rep.Coverage),
		Advisories:       rep.Advisories,
		SizeBytes:        rep.SizeBytes,
		DurationSeconds:  rep.Duration.Seconds(),
		Attribution:      attribution.Meta(),
	}
}

// kevStatus reads the KEV part of "db status"; nil when no catalog is
// stored.
func kevStatus(ctx context.Context, st *storage.Store) (*kevStatusJSON, error) {
	cat, ok, err := st.KEVCatalog(ctx)
	if err != nil || !ok {
		return nil, err
	}
	cov, err := st.KEVCoverage(ctx)
	if err != nil {
		return nil, err
	}
	return &kevStatusJSON{Catalog: kevCatalogReport(cat), Coverage: kevCoverageReport(cov)}, nil
}

// writeKEVStatus writes the KEV section of the text status.
func (a *app) writeKEVStatus(b *strings.Builder, k *kevStatusJSON) {
	b.WriteString("\n" + a.loc.T("db_status_kev") + "\n")
	if k == nil {
		b.WriteString("  " + a.updateText("db_status_kev_none") + "\n")
		return
	}
	b.WriteString("  " + a.loc.T("db_status_kev_catalog", map[string]any{
		"Version":    k.Catalog.Version,
		"Released":   k.Catalog.Released.Format(time.RFC3339),
		"Entries":    k.Catalog.Entries,
		"Ransomware": k.Coverage.Ransomware.Entries,
	}) + "\n")
	c := k.Coverage
	b.WriteString("  " + a.loc.T("db_status_kev_coverage", map[string]any{
		"Mapped":           c.Mapped,
		"Percent":          percent(c.Mapped, c.Entries),
		"Unmapped":         c.Unmapped,
		"MappedRansomware": c.Ransomware.Mapped,
		"Ransomware":       c.Ransomware.Entries,
	}) + "\n")
}
