// SPDX-License-Identifier: AGPL-3.0-or-later

package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/storage/queries"
)

// Metadata keys stored in the db_metadata table.
const (
	// MetaBuiltAt is when the database content was built (RFC 3339).
	MetaBuiltAt = "built_at"
)

// SourceFreshness records when the data of one intelligence provider was
// last fetched.
type SourceFreshness struct {
	// Source is the provider name, as in [domain.Provenance.Source].
	Source string
	// FetchedAt is when antguard (or the database build pipeline) fetched
	// the data.
	FetchedAt time.Time
	// UpstreamModified is the newest modification time reported by the
	// source; zero if unknown.
	UpstreamModified time.Time
	// Origin describes where the data came from, for example a URL.
	Origin string
}

// DataLicense records the license of the data of one source and the
// attribution that must be displayed.
type DataLicense struct {
	Source      string
	License     string
	Attribution string
	URL         string
}

// primarySource is the provider whose records use the bare advisory ID as
// their key. See the migration that introduced record keys.
const primarySource = "osv"

// recordKey is the primary key of the record that source published under
// id. Records of different sources never share a key, so storing one never
// touches another.
func recordKey(source, id string) string {
	if source == primarySource {
		return id
	}
	return id + "/" + source
}

// Tx is a write transaction. It is only valid inside the function passed to
// [Store.Update] and must not be used concurrently.
type Tx struct {
	q *queries.Queries
}

// Update runs fn in a single write transaction. The transaction commits if
// fn returns nil and rolls back otherwise, so a failed bulk import leaves
// the database unchanged. Concurrent readers see either the state before
// or after the transaction, never a part of it.
func (s *Store) Update(ctx context.Context, fn func(*Tx) error) (retErr error) {
	if s.write == nil {
		return ErrReadOnly
	}
	if s.writeQ == nil {
		return errors.New("database schema is not migrated")
	}
	sqlTx, err := s.write.BeginTx(ctx, nil)
	if err != nil {
		return classify(fmt.Errorf("begin write transaction: %w", err))
	}
	defer func() {
		if retErr != nil {
			_ = sqlTx.Rollback()
		}
	}()
	if err := fn(&Tx{q: s.writeQ.WithTx(sqlTx)}); err != nil {
		return classify(err)
	}
	if err := sqlTx.Commit(); err != nil {
		return classify(fmt.Errorf("commit: %w", err))
	}
	return nil
}

// UpsertAdvisories stores advisories in one transaction, replacing records
// with the same ID. See [Tx.PutAdvisory].
func (s *Store) UpsertAdvisories(ctx context.Context, advisories []*domain.Advisory) error {
	return s.Update(ctx, func(tx *Tx) error {
		for _, a := range advisories {
			if err := tx.PutAdvisory(ctx, a, nil); err != nil {
				return err
			}
		}
		return nil
	})
}

// PutAdvisory validates a and stores it, replacing the record that the same
// source ([domain.Provenance.Source]) stored under the same ID, together
// with all its child rows. Records of other sources with that ID are left
// alone: each keeps its own data, original record and provenance. raw
// optionally holds the record as published by the source (for example OSV
// JSON) and is kept unchanged.
// Withdrawn advisories are stored like any other; they are evidence, not
// deletions.
func (tx *Tx) PutAdvisory(ctx context.Context, a *domain.Advisory, raw []byte) error {
	if a == nil {
		return errors.New("advisory is nil")
	}
	if err := a.Validate(); err != nil {
		return fmt.Errorf("advisory %s: %w", a.ID, err)
	}
	id := recordKey(a.Provenance.Source, string(a.ID))
	wrap := func(what string, err error) error {
		return fmt.Errorf("store advisory %s: %s: %w", id, what, err)
	}
	if err := tx.q.DeleteAdvisory(ctx, id); err != nil {
		return wrap("delete previous record", err)
	}
	if err := tx.q.InsertAdvisory(ctx, queries.InsertAdvisoryParams{
		ID:          id,
		Summary:     a.Summary,
		Details:     a.Details,
		Published:   nullTime(a.Published),
		Modified:    formatTime(a.Modified),
		Withdrawn:   nullTime(a.Withdrawn),
		DataLicense: a.DataLicense,
		Malicious:   boolInt(a.IsMalicious()),
		Raw:         raw,
	}); err != nil {
		return wrap("advisory", err)
	}
	if a.IsMalicious() {
		if err := putPackageHashes(ctx, tx.q, id, raw); err != nil {
			return wrap("package hashes", err)
		}
	}
	if a.PublisherRating != "" {
		if err := tx.q.InsertPublisherRating(ctx, queries.InsertPublisherRatingParams{AdvisoryID: id, Rating: a.PublisherRating}); err != nil {
			return wrap("publisher rating", err)
		}
	}
	for i, alias := range a.Aliases {
		if err := tx.q.InsertAlias(ctx, queries.InsertAliasParams{AdvisoryID: id, Ord: int64(i), Alias: string(alias)}); err != nil {
			return wrap("alias", err)
		}
	}
	for i, cwe := range a.CWEs {
		if err := tx.q.InsertCWE(ctx, queries.InsertCWEParams{AdvisoryID: id, Ord: int64(i), Cwe: cwe}); err != nil {
			return wrap("cwe", err)
		}
	}
	for i, ref := range a.References {
		if err := tx.q.InsertReference(ctx, queries.InsertReferenceParams{
			AdvisoryID: id, Ord: int64(i), Type: ref.Type, Url: ref.URL,
		}); err != nil {
			return wrap("reference", err)
		}
	}
	for i, af := range a.Affected {
		if err := tx.putAffected(ctx, id, int64(i), &af); err != nil {
			return wrap("affected", err)
		}
	}
	for i, sev := range a.Severity {
		score := sql.NullFloat64{}
		if v, ok := sev.BaseScore(); ok {
			score = sql.NullFloat64{Float64: v, Valid: true}
		}
		if err := tx.q.InsertSeverity(ctx, queries.InsertSeverityParams{
			AdvisoryID: id, Ord: int64(i), Type: string(sev.Type), Vector: sev.Vector, Score: score, Source: sev.Source,
		}); err != nil {
			return wrap("severity", err)
		}
	}
	if err := tx.q.InsertProvenance(ctx, queries.InsertProvenanceParams{
		AdvisoryID:       id,
		Source:           a.Provenance.Source,
		Url:              a.Provenance.URL,
		FetchedAt:        formatTime(a.Provenance.FetchedAt),
		UpstreamModified: nullTime(a.Provenance.UpstreamModified),
	}); err != nil {
		return wrap("provenance", err)
	}
	return nil
}

func (tx *Tx) putAffected(ctx context.Context, id string, ord int64, af *domain.Affected) error {
	if err := tx.q.InsertAffected(ctx, queries.InsertAffectedParams{
		AdvisoryID: id, Ord: ord, Ecosystem: string(af.Ecosystem), Name: af.Name,
		NameKey: domain.PackageNameKey(af.Ecosystem, af.Name), Purl: af.PURL,
		LastKnownAffected: af.LastKnownAffected,
	}); err != nil {
		return err
	}
	for i, v := range af.Versions {
		if err := tx.q.InsertAffectedVersion(ctx, queries.InsertAffectedVersionParams{
			AdvisoryID: id, AffectedOrd: ord, Ord: int64(i), Version: v,
		}); err != nil {
			return err
		}
	}
	for ri, r := range af.Ranges {
		if err := tx.q.InsertRange(ctx, queries.InsertRangeParams{
			AdvisoryID: id, AffectedOrd: ord, Ord: int64(ri), Type: string(r.Type), Repo: r.Repo,
		}); err != nil {
			return err
		}
		for ei, e := range r.Events {
			kind, version := eventKind(e)
			if err := tx.q.InsertRangeEvent(ctx, queries.InsertRangeEventParams{
				AdvisoryID: id, AffectedOrd: ord, RangeOrd: int64(ri), Ord: int64(ei), Kind: kind, Version: version,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// SetMetadata sets a database metadata value, such as [MetaBuiltAt].
func (tx *Tx) SetMetadata(ctx context.Context, key, value string) error {
	return tx.q.SetMetadata(ctx, queries.SetMetadataParams{Key: key, Value: value})
}

// SetBuiltAt records when the database content was built.
func (tx *Tx) SetBuiltAt(ctx context.Context, t time.Time) error {
	return tx.SetMetadata(ctx, MetaBuiltAt, formatTime(t))
}

// SetSourceFreshness records the freshness of one source.
func (tx *Tx) SetSourceFreshness(ctx context.Context, f SourceFreshness) error {
	if f.Source == "" || f.FetchedAt.IsZero() {
		return errors.New("source freshness needs a source and a fetch time")
	}
	return tx.q.UpsertSourceFreshness(ctx, queries.UpsertSourceFreshnessParams{
		Source:           f.Source,
		FetchedAt:        formatTime(f.FetchedAt),
		UpstreamModified: nullTime(f.UpstreamModified),
		Origin:           f.Origin,
	})
}

// SetDataLicense records the license of the data of one source.
func (tx *Tx) SetDataLicense(ctx context.Context, l DataLicense) error {
	if l.Source == "" || l.License == "" {
		return errors.New("data license needs a source and a license")
	}
	return tx.q.UpsertDataLicense(ctx, queries.UpsertDataLicenseParams{
		Source: l.Source, License: l.License, Attribution: l.Attribution, Url: l.URL,
	})
}

// AdvisoriesByPackage returns every advisory with an affected entry for the
// package, withdrawn ones included (check [domain.Advisory.IsWithdrawn]).
// Names are compared by [domain.PackageNameKey], so for PyPI "Django" and
// "django" find the same records; the advisories keep the spelling of the
// source. When several sources publish the same advisory, each of their
// records is returned. The result is ordered by ID, then source.
func (s *Store) AdvisoriesByPackage(ctx context.Context, ecosystem domain.Ecosystem, name string) ([]*domain.Advisory, error) {
	var out []*domain.Advisory
	err := s.view(ctx, func(q *queries.Queries) error {
		ids, err := q.ListAdvisoryIDsByPackage(ctx, queries.ListAdvisoryIDsByPackageParams{
			Ecosystem: string(ecosystem), NameKey: domain.PackageNameKey(ecosystem, name),
		})
		if err != nil {
			return err
		}
		out, err = loadAll(ctx, q, ids)
		return err
	})
	return out, err
}

// AdvisoriesByAlias returns the records that list id as an alias, ordered
// by ID, then source.
func (s *Store) AdvisoriesByAlias(ctx context.Context, id domain.AdvisoryID) ([]*domain.Advisory, error) {
	var out []*domain.Advisory
	err := s.view(ctx, func(q *queries.Queries) error {
		ids, err := q.ListAdvisoryIDsByAlias(ctx, string(id))
		if err != nil {
			return err
		}
		out, err = loadAll(ctx, q, ids)
		return err
	})
	return out, err
}

// AdvisoryRecords returns the records of every source with the given ID,
// the one of the OSV exports first, then by source. It returns none when
// the advisory is not stored.
func (s *Store) AdvisoryRecords(ctx context.Context, id domain.AdvisoryID) ([]*domain.Advisory, error) {
	var out []*domain.Advisory
	err := s.view(ctx, func(q *queries.Queries) error {
		keys, err := q.ListRecordKeys(ctx, sql.NullString{String: string(id), Valid: true})
		if err != nil {
			return err
		}
		out, err = loadAll(ctx, q, keys)
		return err
	})
	return out, err
}

// Advisory returns the advisory with the given ID, or an error matching
// [ErrNotFound]. When several sources publish it, this is the first of
// [Store.AdvisoryRecords]; use that to see all of them.
func (s *Store) Advisory(ctx context.Context, id domain.AdvisoryID) (*domain.Advisory, error) {
	recs, err := s.AdvisoryRecords(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return recs[0], nil
}

// RawAdvisory returns the original record that source published under id, or
// nil if none was stored with the advisory.
func (s *Store) RawAdvisory(ctx context.Context, source string, id domain.AdvisoryID) ([]byte, error) {
	var raw []byte
	err := s.view(ctx, func(q *queries.Queries) error {
		var err error
		raw, err = q.GetAdvisoryRaw(ctx, recordKey(source, string(id)))
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return err
	})
	return raw, err
}

// RecordIDs returns the IDs of the advisories stored from one source.
func (s *Store) RecordIDs(ctx context.Context, source string) (map[domain.AdvisoryID]bool, error) {
	out := map[domain.AdvisoryID]bool{}
	err := s.view(ctx, func(q *queries.Queries) error {
		keys, err := q.ListRecordKeysBySource(ctx, source)
		if err != nil {
			return err
		}
		for _, k := range keys {
			id, _, _ := strings.Cut(k, "/")
			out[domain.AdvisoryID(id)] = true
		}
		return nil
	})
	return out, err
}

// CountLinkedRecords returns how many records of source share an identifier
// with a record of the OSV exports: the same ID, or one names the other as
// an alias. Those describe a vulnerability the exports have as well.
func (s *Store) CountLinkedRecords(ctx context.Context, source string) (int64, error) {
	var n int64
	err := s.view(ctx, func(q *queries.Queries) error {
		var err error
		n, err = q.CountLinkedRecords(ctx, source)
		return err
	})
	return n, err
}

// CountAdvisories returns the number of stored advisories. An advisory
// published by several sources counts once.
func (s *Store) CountAdvisories(ctx context.Context) (int64, error) {
	var n int64
	err := s.view(ctx, func(q *queries.Queries) error {
		var err error
		n, err = q.CountAdvisories(ctx)
		return err
	})
	return n, err
}

// Metadata describes the database content.
type Metadata struct {
	// SchemaVersion is the migration version of the schema.
	SchemaVersion int64
	// BuiltAt is when the content was built; zero if not recorded.
	BuiltAt time.Time
	// Sources lists the freshness of each source, ordered by name.
	Sources []SourceFreshness
	// Licenses lists the data licenses, ordered by source and license.
	Licenses []DataLicense
}

// Metadata returns the database metadata.
func (s *Store) Metadata(ctx context.Context) (Metadata, error) {
	var m Metadata
	err := s.view(ctx, func(q *queries.Queries) error {
		v, err := schemaVersion(ctx, s.read)
		if err != nil {
			return err
		}
		m.SchemaVersion = v
		built, err := q.GetMetadata(ctx, MetaBuiltAt)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return err
		default:
			if m.BuiltAt, err = parseTime(built); err != nil {
				return fmt.Errorf("metadata %s: %w", MetaBuiltAt, err)
			}
		}
		if m.Sources, err = listSources(ctx, q); err != nil {
			return err
		}
		lics, err := q.ListDataLicenses(ctx)
		if err != nil {
			return err
		}
		for _, l := range lics {
			m.Licenses = append(m.Licenses, DataLicense{Source: l.Source, License: l.License, Attribution: l.Attribution, URL: l.Url})
		}
		return nil
	})
	return m, err
}

func listSources(ctx context.Context, q *queries.Queries) ([]SourceFreshness, error) {
	rows, err := q.ListSourceFreshness(ctx)
	if err != nil {
		return nil, err
	}
	var out []SourceFreshness
	for _, f := range rows {
		sf := SourceFreshness{Source: f.Source, Origin: f.Origin}
		if sf.FetchedAt, err = parseTime(f.FetchedAt); err != nil {
			return nil, err
		}
		if sf.UpstreamModified, err = parseNullTime(f.UpstreamModified); err != nil {
			return nil, err
		}
		out = append(out, sf)
	}
	return out, nil
}

// view runs fn in a read-only transaction so that it sees one consistent
// snapshot of the database.
func (s *Store) view(ctx context.Context, fn func(*queries.Queries) error) error {
	if s.read == nil {
		return errors.New("database is closed")
	}
	tx, err := s.read.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return classify(fmt.Errorf("begin read transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	return classify(fn(queries.New(tx)))
}

// loadAll reads the records with the given keys, in that order. Sorted keys
// give the order (advisory ID, primary source first, source).
func loadAll(ctx context.Context, q *queries.Queries, keys []string) ([]*domain.Advisory, error) {
	out := make([]*domain.Advisory, 0, len(keys))
	for _, key := range keys {
		a, err := load(ctx, q, key)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// load reads the record with the given key and all its child rows.
func load(ctx context.Context, q *queries.Queries, id string) (*domain.Advisory, error) {
	row, err := q.GetAdvisory(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if err != nil {
		return nil, err
	}
	bad := func(what string, err error) error {
		return corruptf("advisory %s: %s: %w", id, what, err)
	}
	a := &domain.Advisory{
		ID:          domain.AdvisoryID(row.AdvisoryID.String),
		Summary:     row.Summary,
		Details:     row.Details,
		DataLicense: row.DataLicense,
	}
	if a.Published, err = parseNullTime(row.Published); err != nil {
		return nil, bad("published", err)
	}
	if a.Modified, err = parseTime(row.Modified); err != nil {
		return nil, bad("modified", err)
	}
	if a.Withdrawn, err = parseNullTime(row.Withdrawn); err != nil {
		return nil, bad("withdrawn", err)
	}

	aliases, err := q.ListAliases(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, al := range aliases {
		a.Aliases = append(a.Aliases, domain.AdvisoryID(al))
	}
	if row.Malicious != 0 && !a.IsMalicious() {
		a.Malware = true
	}
	cwes, err := q.ListCWEs(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(cwes) > 0 {
		a.CWEs = cwes
	}
	refs, err := q.ListReferences(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, r := range refs {
		a.References = append(a.References, domain.Reference{Type: r.Type, URL: r.Url})
	}

	if err := loadAffected(ctx, q, id, a); err != nil {
		return nil, err
	}

	sevs, err := q.ListSeverities(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, s := range sevs {
		sev := domain.Severity{Type: domain.SeverityType(s.Type), Vector: s.Vector, Source: s.Source}
		if s.Score.Valid {
			v := s.Score.Float64
			sev.Score = &v
		}
		a.Severity = append(a.Severity, sev)
	}

	ratings, err := q.ListPublisherRatings(ctx, id)
	if err != nil {
		return nil, err
	}
	if len(ratings) > 0 {
		a.PublisherRating = ratings[0]
	}

	prov, err := q.GetProvenance(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, bad("provenance", err)
		}
		return nil, err
	}
	a.Provenance = domain.Provenance{Source: prov.Source, URL: prov.Url}
	if a.Provenance.FetchedAt, err = parseTime(prov.FetchedAt); err != nil {
		return nil, bad("provenance fetched_at", err)
	}
	if a.Provenance.UpstreamModified, err = parseNullTime(prov.UpstreamModified); err != nil {
		return nil, bad("provenance upstream_modified", err)
	}
	return a, nil
}

func loadAffected(ctx context.Context, q *queries.Queries, id string, a *domain.Advisory) error {
	affected, err := q.ListAffected(ctx, id)
	if err != nil {
		return err
	}
	if len(affected) == 0 {
		return nil
	}
	a.Affected = make([]domain.Affected, len(affected))
	for i, af := range affected {
		if af.Ord != int64(i) {
			return corruptf("advisory %s: affected entries are not contiguous", id)
		}
		a.Affected[i] = domain.Affected{Ecosystem: domain.Ecosystem(af.Ecosystem), Name: af.Name, PURL: af.Purl, LastKnownAffected: af.LastKnownAffected}
	}
	at := func(ord int64) (*domain.Affected, error) {
		if ord < 0 || ord >= int64(len(a.Affected)) {
			return nil, corruptf("advisory %s: dangling affected index %d", id, ord)
		}
		return &a.Affected[ord], nil
	}

	versions, err := q.ListAffectedVersions(ctx, id)
	if err != nil {
		return err
	}
	for _, v := range versions {
		af, err := at(v.AffectedOrd)
		if err != nil {
			return err
		}
		af.Versions = append(af.Versions, v.Version)
	}

	ranges, err := q.ListRanges(ctx, id)
	if err != nil {
		return err
	}
	for _, r := range ranges {
		af, err := at(r.AffectedOrd)
		if err != nil {
			return err
		}
		if r.Ord != int64(len(af.Ranges)) {
			return corruptf("advisory %s: ranges are not contiguous", id)
		}
		af.Ranges = append(af.Ranges, domain.Range{Type: domain.RangeType(r.Type), Repo: r.Repo})
	}

	events, err := q.ListRangeEvents(ctx, id)
	if err != nil {
		return err
	}
	for _, e := range events {
		af, err := at(e.AffectedOrd)
		if err != nil {
			return err
		}
		if e.RangeOrd < 0 || e.RangeOrd >= int64(len(af.Ranges)) {
			return corruptf("advisory %s: dangling range index %d", id, e.RangeOrd)
		}
		ev, err := makeEvent(e.Kind, e.Version)
		if err != nil {
			return corruptf("advisory %s: %w", id, err)
		}
		r := &af.Ranges[e.RangeOrd]
		r.Events = append(r.Events, ev)
	}
	return nil
}

func eventKind(e domain.RangeEvent) (kind, version string) {
	switch {
	case e.Introduced != "":
		return "introduced", e.Introduced
	case e.Fixed != "":
		return "fixed", e.Fixed
	case e.LastAffected != "":
		return "last_affected", e.LastAffected
	default:
		return "limit", e.Limit
	}
}

func makeEvent(kind, version string) (domain.RangeEvent, error) {
	switch kind {
	case "introduced":
		return domain.RangeEvent{Introduced: version}, nil
	case "fixed":
		return domain.RangeEvent{Fixed: version}, nil
	case "last_affected":
		return domain.RangeEvent{LastAffected: version}, nil
	case "limit":
		return domain.RangeEvent{Limit: version}, nil
	}
	return domain.RangeEvent{}, fmt.Errorf("unknown range event kind %q", kind)
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func nullTime(t time.Time) sql.NullString {
	if t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(t), Valid: true}
}

func parseTime(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }

func parseNullTime(s sql.NullString) (time.Time, error) {
	if !s.Valid {
		return time.Time{}, nil
	}
	return parseTime(s.String)
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
