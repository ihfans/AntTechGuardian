// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// ProviderName is the provider name recorded in provenance.
const ProviderName = "osv"

// MaxRecordSize bounds a single OSV record accepted by [Normalize].
const MaxRecordSize = 16 << 20

// record is the subset of the OSV schema (https://ossf.github.io/osv-schema/)
// that maps onto [domain.Advisory]. Unknown fields are ignored, because the
// schema evolves; the original record is kept unchanged next to the
// normalized advisory, so nothing is lost.
type record struct {
	ID               string     `json:"id"`
	Modified         string     `json:"modified"`
	Published        string     `json:"published"`
	Withdrawn        string     `json:"withdrawn"`
	Aliases          []string   `json:"aliases"`
	Summary          string     `json:"summary"`
	Details          string     `json:"details"`
	Severity         []severity `json:"severity"`
	Affected         []affected `json:"affected"`
	References       []ref      `json:"references"`
	DatabaseSpecific any        `json:"database_specific"`
}

type severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type affected struct {
	Package *struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Severity []severity `json:"severity"`
	Ranges   []struct {
		Type   string  `json:"type"`
		Repo   string  `json:"repo"`
		Events []event `json:"events"`
	} `json:"ranges"`
	Versions         []string        `json:"versions"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

type event struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

type ref struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Provenance is the fetch context passed to [Normalize].
type Provenance struct {
	// URL is where the record was obtained.
	URL string
	// FetchedAt is when the record was retrieved.
	FetchedAt time.Time
}

// Note describes data of a record that was not carried into the normalized
// advisory. The original record still holds it.
type Note struct {
	Field  string
	Reason string
}

func (n Note) String() string { return n.Field + ": " + n.Reason }

// Normalized is the result of [Normalize].
type Normalized struct {
	Advisory *domain.Advisory
	// Raw is the record exactly as published.
	Raw []byte
	// Notes lists data that was left out of Advisory, for example a
	// severity type the canonical model does not know.
	Notes []Note
}

var cwePattern = regexp.MustCompile(`^CWE-[0-9]{1,6}$`)

// Normalize converts one OSV JSON record into the canonical advisory model.
//
// Nothing is invented: a missing publication time stays zero, severity
// scores stay nil because OSV publishes vectors, not base scores, and data
// the model cannot represent is reported in Notes and kept in Raw. A record
// that is malformed (no valid ID, no modification time, invalid ranges) is
// rejected with an error rather than stored partially, so a caller never
// matches against a silently truncated record.
func Normalize(data []byte, prov Provenance) (*Normalized, error) {
	if len(data) > MaxRecordSize {
		return nil, fmt.Errorf("record is larger than %d bytes", MaxRecordSize)
	}
	if prov.FetchedAt.IsZero() {
		return nil, errors.New("fetch time is missing")
	}
	var r record
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("decode OSV record: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode OSV record: trailing data after the JSON object")
	}

	id, err := domain.ParseAdvisoryID(r.ID)
	if err != nil {
		return nil, fmt.Errorf("record id: %w", err)
	}
	out := &Normalized{Raw: data}
	note := func(field, format string, args ...any) {
		out.Notes = append(out.Notes, Note{Field: field, Reason: fmt.Sprintf(format, args...)})
	}

	a := &domain.Advisory{
		ID:      id,
		Summary: r.Summary,
		Details: r.Details,
	}
	if a.Modified, err = parseTime(r.Modified); err != nil {
		return nil, fmt.Errorf("%s: modified: %w", id, err)
	}
	if a.Modified.IsZero() {
		return nil, fmt.Errorf("%s: modified time is missing", id)
	}
	if a.Published, err = parseTime(r.Published); err != nil {
		return nil, fmt.Errorf("%s: published: %w", id, err)
	}
	if a.Withdrawn, err = parseTime(r.Withdrawn); err != nil {
		return nil, fmt.Errorf("%s: withdrawn: %w", id, err)
	}

	for i, s := range r.Aliases {
		alias, err := domain.ParseAdvisoryID(s)
		if err != nil {
			note(fmt.Sprintf("aliases[%d]", i), "%v", err)
			continue
		}
		if alias != id && !slices.Contains(a.Aliases, alias) {
			a.Aliases = append(a.Aliases, alias)
		}
	}

	src := SourceForID(id)
	a.DataLicense = src.License
	if l := recordLicense(r.DatabaseSpecific); l != "" {
		a.DataLicense = l
	}
	a.CWEs = cwes(r.DatabaseSpecific)
	if a.PublisherRating, err = publisherRating(id, r.DatabaseSpecific); err != nil {
		// Without it the severity is unknown, which fails a scan.
		note("database_specific.severity", "%v", err)
	}

	for i, rf := range r.References {
		if rf.URL == "" {
			note(fmt.Sprintf("references[%d]", i), "empty url")
			continue
		}
		a.References = append(a.References, domain.Reference{Type: rf.Type, URL: rf.URL})
	}

	addSeverity := func(field string, s severity) {
		sev := domain.Severity{Type: domain.SeverityType(s.Type), Vector: s.Score, Source: src.Name}
		if err := sev.Validate(); err != nil {
			note(field, "%v", err)
			return
		}
		if slices.ContainsFunc(a.Severity, func(x domain.Severity) bool {
			return x.Type == sev.Type && x.Vector == sev.Vector
		}) {
			return
		}
		a.Severity = append(a.Severity, sev)
	}
	for i, s := range r.Severity {
		addSeverity(fmt.Sprintf("severity[%d]", i), s)
	}

	for i, af := range r.Affected {
		field := fmt.Sprintf("affected[%d]", i)
		for j, s := range af.Severity {
			addSeverity(fmt.Sprintf("%s.severity[%d]", field, j), s)
		}
		if af.Package == nil || af.Package.Ecosystem == "" || af.Package.Name == "" {
			// Entries without a package (for example GIT-only ranges)
			// cannot be matched against packages; they stay in Raw.
			note(field, "no package ecosystem and name")
			continue
		}
		d := domain.Affected{
			Ecosystem: domain.Ecosystem(af.Package.Ecosystem),
			Name:      af.Package.Name,
			Versions:  af.Versions,
		}
		if p := af.Package.PURL; p != "" {
			if _, err := domain.ParsePURL(p); err != nil {
				note(field+".package.purl", "%v", err)
			} else {
				d.PURL = p
			}
		}
		for _, rg := range af.Ranges {
			dr := domain.Range{Type: domain.RangeType(rg.Type), Repo: rg.Repo}
			for _, e := range rg.Events {
				dr.Events = append(dr.Events, domain.RangeEvent(e))
			}
			d.Ranges = append(d.Ranges, dr)
		}
		var err error
		if d.LastKnownAffected, err = lastKnownAffected(af.DatabaseSpecific); err != nil {
			// Without it the range stays open, so more versions match.
			note(field+".database_specific."+lastKnownField, "%v", err)
		}
		if err := d.Validate(); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", id, field, err)
		}
		a.Affected = append(a.Affected, d)
	}

	a.Provenance = domain.Provenance{
		Source:           ProviderName,
		URL:              prov.URL,
		FetchedAt:        prov.FetchedAt.UTC(),
		UpstreamModified: a.Modified,
	}
	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", id, err)
	}
	out.Advisory = a
	return out, nil
}

// lastKnownField is where the GitHub Advisory Database publishes the affected
// versions that it knows of, next to the ranges of an affected entry.
const lastKnownField = "last_known_affected_version_range"

// lastKnownAffected extracts [lastKnownField] from the database_specific
// object of an affected entry, or "" when there is none.
func lastKnownAffected(raw json.RawMessage) (string, error) {
	if !bytes.Contains(raw, []byte(lastKnownField)) {
		return "", nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", errors.New("database_specific is not an object")
	}
	v, ok := m[lastKnownField]
	if !ok {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", errors.New("not a string")
	}
	return s, nil
}

// maxPublisherRating bounds a stored rating, in bytes. The migration that
// fills older databases uses the same limit.
const maxPublisherRating = 64

// publisherRating returns database_specific.severity of a record of the
// GitHub Advisory Database as published, or "" when there is none. Other
// databases use the field with meanings of their own.
func publisherRating(id domain.AdvisoryID, v any) (string, error) {
	m, ok := v.(map[string]any)
	if !ok || id.Kind() != domain.IDKindGHSA {
		return "", nil
	}
	switch s := m["severity"].(type) {
	case nil:
		return "", nil
	case string:
		if len(s) > maxPublisherRating {
			return "", fmt.Errorf("longer than %d bytes", maxPublisherRating)
		}
		return s, nil
	default:
		return "", errors.New("not a string")
	}
}

// cwes extracts weakness identifiers from database_specific.cwe_ids, where
// the GitHub Advisory Database publishes them.
func cwes(v any) []string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	list, ok := m["cwe_ids"].([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, x := range list {
		s, ok := x.(string)
		if ok && cwePattern.MatchString(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// parseTime parses an OSV timestamp (RFC 3339). An empty string is the zero
// time.
func parseTime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
