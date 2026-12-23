// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/storage/queries"
)

// kevDateLayout is the format of KEV dates, as published.
const kevDateLayout = "2006-01-02"

// KEVCatalog is the header of the stored CISA KEV catalog.
type KEVCatalog struct {
	// Version is the catalogVersion, for example "2026.12.22".
	Version string
	// Released is the dateReleased of the catalog.
	Released time.Time
	// Count is the number of entries.
	Count int64
	Title string
	// URL is where the catalog was downloaded from.
	URL string
	// FetchedAt is when this catalog content was downloaded.
	FetchedAt time.Time
}

// KEVEntry is one stored KEV catalog entry, with the values as published.
type KEVEntry struct {
	CVE               domain.AdvisoryID
	VendorProject     string
	Product           string
	VulnerabilityName string
	// DateAdded and DueDate are dates (midnight UTC).
	DateAdded        time.Time
	ShortDescription string
	RequiredAction   string
	DueDate          time.Time
	RansomwareUse    domain.RansomwareUse
	// ForensicTriage is "Yes", "No" or empty when the catalog does not
	// state it.
	ForensicTriage string
	Notes          string
	CWEs           []string
}

// Signal returns the risk signal of the entry.
func (e *KEVEntry) Signal() domain.KEV {
	return domain.KEV{DateAdded: e.DateAdded, DueDate: e.DueDate, RansomwareUse: e.RansomwareUse}
}

func (e *KEVEntry) validate() error {
	if e.CVE == "" {
		return errors.New("KEV entry without CVE ID")
	}
	if e.RansomwareUse != domain.RansomwareKnown && e.RansomwareUse != domain.RansomwareUnknown {
		return fmt.Errorf("KEV entry %s: invalid ransomware use %q", e.CVE, e.RansomwareUse)
	}
	if e.DateAdded.IsZero() || e.DueDate.IsZero() {
		return fmt.Errorf("KEV entry %s: missing date", e.CVE)
	}
	switch e.ForensicTriage {
	case "", "Yes", "No":
	default:
		return fmt.Errorf("KEV entry %s: invalid forensic triage %q", e.CVE, e.ForensicTriage)
	}
	return nil
}

// ReplaceKEV replaces the stored KEV catalog, header and entries, with cat
// and entries. Entries no longer in the catalog are removed.
func (tx *Tx) ReplaceKEV(ctx context.Context, cat KEVCatalog, entries []KEVEntry) error {
	if cat.Version == "" || cat.Released.IsZero() || cat.FetchedAt.IsZero() || cat.URL == "" {
		return errors.New("KEV catalog needs a version, release time, URL and fetch time")
	}
	if cat.Count != int64(len(entries)) {
		return fmt.Errorf("KEV catalog count %d does not match %d entries", cat.Count, len(entries))
	}
	if err := tx.q.DeleteKEVEntries(ctx); err != nil {
		return fmt.Errorf("delete KEV entries: %w", err)
	}
	for i := range entries {
		e := &entries[i]
		if err := e.validate(); err != nil {
			return err
		}
		if err := tx.q.InsertKEVEntry(ctx, queries.InsertKEVEntryParams{
			CveID:             string(e.CVE),
			VendorProject:     e.VendorProject,
			Product:           e.Product,
			VulnerabilityName: e.VulnerabilityName,
			DateAdded:         e.DateAdded.UTC().Format(kevDateLayout),
			ShortDescription:  e.ShortDescription,
			RequiredAction:    e.RequiredAction,
			DueDate:           e.DueDate.UTC().Format(kevDateLayout),
			RansomwareUse:     string(e.RansomwareUse),
			ForensicTriage:    e.ForensicTriage,
			Notes:             e.Notes,
		}); err != nil {
			return fmt.Errorf("store KEV entry %s: %w", e.CVE, err)
		}
		for j, cwe := range e.CWEs {
			if err := tx.q.InsertKEVCWE(ctx, queries.InsertKEVCWEParams{CveID: string(e.CVE), Ord: int64(j), Cwe: cwe}); err != nil {
				return fmt.Errorf("store KEV entry %s: cwe: %w", e.CVE, err)
			}
		}
	}
	return tx.q.UpsertKEVCatalog(ctx, queries.UpsertKEVCatalogParams{
		CatalogVersion: cat.Version,
		DateReleased:   formatTime(cat.Released),
		EntryCount:     cat.Count,
		Title:          cat.Title,
		Url:            cat.URL,
		FetchedAt:      formatTime(cat.FetchedAt),
	})
}

// KEVCatalog returns the header of the stored KEV catalog; ok is false
// when the database holds no catalog.
func (s *Store) KEVCatalog(ctx context.Context) (cat KEVCatalog, ok bool, err error) {
	err = s.view(ctx, func(q *queries.Queries) error {
		var err error
		cat, ok, err = kevCatalog(ctx, q)
		return err
	})
	return cat, ok, err
}

// KEVCatalog is [Store.KEVCatalog] inside a write transaction.
func (tx *Tx) KEVCatalog(ctx context.Context) (KEVCatalog, bool, error) {
	return kevCatalog(ctx, tx.q)
}

func kevCatalog(ctx context.Context, q *queries.Queries) (KEVCatalog, bool, error) {
	row, err := q.GetKEVCatalog(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return KEVCatalog{}, false, nil
	}
	if err != nil {
		return KEVCatalog{}, false, err
	}
	cat := KEVCatalog{Version: row.CatalogVersion, Count: row.EntryCount, Title: row.Title, URL: row.Url}
	if cat.Released, err = parseTime(row.DateReleased); err != nil {
		return KEVCatalog{}, false, corruptf("kev catalog date_released: %w", err)
	}
	if cat.FetchedAt, err = parseTime(row.FetchedAt); err != nil {
		return KEVCatalog{}, false, corruptf("kev catalog fetched_at: %w", err)
	}
	return cat, true, nil
}

// KEVByCVE returns the KEV entry of a CVE, or an error matching
// [ErrNotFound] when the CVE is not in the catalog.
func (s *Store) KEVByCVE(ctx context.Context, cve domain.AdvisoryID) (*KEVEntry, error) {
	var out *KEVEntry
	err := s.view(ctx, func(q *queries.Queries) error {
		var err error
		out, err = loadKEV(ctx, q, string(cve))
		return err
	})
	return out, err
}

// KEVForAdvisory returns the KEV entries of an advisory: the entry of its
// own ID if that is a CVE ID in the catalog, and the entries of its CVE
// aliases, ordered by CVE ID. The advisory itself need not be stored; an
// empty result means none of its identifiers is in the stored catalog.
func (s *Store) KEVForAdvisory(ctx context.Context, id domain.AdvisoryID) ([]KEVEntry, error) {
	var out []KEVEntry
	err := s.view(ctx, func(q *queries.Queries) error {
		ids, err := q.ListKEVIDsForAdvisory(ctx, string(id))
		if err != nil {
			return err
		}
		for _, cve := range ids {
			e, err := loadKEV(ctx, q, cve)
			if err != nil {
				return err
			}
			out = append(out, *e)
		}
		return nil
	})
	return out, err
}

func loadKEV(ctx context.Context, q *queries.Queries, cve string) (*KEVEntry, error) {
	row, err := q.GetKEVEntry(ctx, cve)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: KEV entry %s", ErrNotFound, cve)
	}
	if err != nil {
		return nil, err
	}
	e := &KEVEntry{
		CVE:               domain.AdvisoryID(row.CveID),
		VendorProject:     row.VendorProject,
		Product:           row.Product,
		VulnerabilityName: row.VulnerabilityName,
		ShortDescription:  row.ShortDescription,
		RequiredAction:    row.RequiredAction,
		RansomwareUse:     domain.RansomwareUse(row.RansomwareUse),
		ForensicTriage:    row.ForensicTriage,
		Notes:             row.Notes,
	}
	if e.DateAdded, err = time.Parse(kevDateLayout, row.DateAdded); err != nil {
		return nil, corruptf("KEV entry %s: date_added: %w", cve, err)
	}
	if e.DueDate, err = time.Parse(kevDateLayout, row.DueDate); err != nil {
		return nil, corruptf("KEV entry %s: due_date: %w", cve, err)
	}
	cwes, err := q.ListKEVCWEs(ctx, cve)
	if err != nil {
		return nil, err
	}
	if len(cwes) > 0 {
		e.CWEs = cwes
	}
	return e, nil
}

// KEVCoverage says how much of the KEV catalog the advisories in the
// database can reach. A KEV entry is mapped when at least one advisory
// that is not withdrawn has the CVE as its ID or as an alias.
type KEVCoverage struct {
	// Entries is the number of KEV entries; Ransomware those with
	// knownRansomwareCampaignUse "Known".
	Entries, Ransomware int64
	// Mapped and MappedRansomware count the mapped entries among them.
	Mapped, MappedRansomware int64
	// ByEcosystem counts mapped entries per ecosystem of the advisories,
	// ordered by ecosystem. An entry can count in several ecosystems.
	ByEcosystem []EcosystemCount
}

// Unmapped is the number of KEV entries without an advisory.
func (c KEVCoverage) Unmapped() int64 { return c.Entries - c.Mapped }

// EcosystemCount is a count for one ecosystem.
type EcosystemCount struct {
	Ecosystem domain.Ecosystem
	Count     int64
}

// KEVCoverage computes the coverage of the stored KEV catalog.
func (s *Store) KEVCoverage(ctx context.Context) (KEVCoverage, error) {
	var c KEVCoverage
	err := s.view(ctx, func(q *queries.Queries) error {
		var err error
		if c.Entries, err = q.CountKEVEntries(ctx); err != nil {
			return err
		}
		if c.Ransomware, err = q.CountKEVRansomware(ctx); err != nil {
			return err
		}
		mapped, err := q.ListKEVMapped(ctx)
		if err != nil {
			return err
		}
		for _, m := range mapped {
			c.Mapped++
			if m.RansomwareUse == string(domain.RansomwareKnown) {
				c.MappedRansomware++
			}
		}
		pairs, err := q.ListKEVMappedEcosystems(ctx)
		if err != nil {
			return err
		}
		counts := map[string]int64{}
		seen := map[[2]string]bool{}
		for _, p := range pairs {
			k := [2]string{p.CveID, p.Ecosystem}
			if !seen[k] {
				seen[k] = true
				counts[p.Ecosystem]++
			}
		}
		for eco, n := range counts {
			c.ByEcosystem = append(c.ByEcosystem, EcosystemCount{Ecosystem: domain.Ecosystem(eco), Count: n})
		}
		sort.Slice(c.ByEcosystem, func(i, j int) bool { return c.ByEcosystem[i].Ecosystem < c.ByEcosystem[j].Ecosystem })
		return nil
	})
	return c, err
}
