// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/compromise"
	"github.com/ihfans/AntTechGuardian/internal/engine/matching"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// scanArchives is the comparison of the hashes in the scanned files with the
// malicious package files that advisories record.
type scanArchives struct {
	// Checked is false when no database was opened.
	Checked bool `json:"checked"`
	// Hashes counts the distinct hashes that were compared, Packages the
	// packages that have one, and WithoutHash those without a hash that can be
	// compared.
	Hashes      int `json:"hashes"`
	Packages    int `json:"packages"`
	WithoutHash int `json:"packages_without_hash"`
	// Advisories counts the advisories that record a package file, Unread
	// those with such a record that could not be read completely.
	Advisories int64              `json:"advisories"`
	Unread     int64              `json:"advisories_unread"`
	Matches    []scanArchiveMatch `json:"matches"`
}

// scanArchiveMatch is a hash that an advisory records for a malicious package
// file.
type scanArchiveMatch struct {
	Package   scanPackage  `json:"package"`
	Location  scanLocation `json:"location"`
	Algorithm string       `json:"algorithm"`
	Digest    string       `json:"digest"`
	Advisory  string       `json:"advisory"`
	// RecordedEcosystem, RecordedName and File say what the advisory records
	// the file as.
	RecordedEcosystem string `json:"recorded_ecosystem"`
	RecordedName      string `json:"recorded_name"`
	File              string `json:"file,omitempty"`
	// SameName is true when that is the name of Package.
	SameName bool `json:"same_name"`
	// FindingID is the malicious package finding for Package in this file with
	// this advisory. It is only absent with SameName, when the advisory does
	// not list the version.
	FindingID string `json:"finding_id,omitempty"`
}

// archiveCounts says what the database has to compare with.
type archiveCounts struct{ records, unread int64 }

func newArchiveCounts(ctx context.Context, st *storage.Store) (*archiveCounts, error) {
	var c archiveCounts
	var err error
	c.records, c.unread, err = st.PackageHashCounts(ctx)
	return &c, err
}

func newArchivesReport(mo *matchOutcome) scanArchives {
	out := scanArchives{Matches: []scanArchiveMatch{}}
	if mo.result == nil || mo.result.Archives == nil || mo.archives == nil {
		return out
	}
	r := mo.result.Archives
	out.Checked, out.Hashes, out.Packages, out.WithoutHash = true, r.Hashes, r.Packages, r.NoHash
	out.Advisories, out.Unread = mo.archives.records, mo.archives.unread
	for i := range r.Matches {
		m := &r.Matches[i]
		rec := &m.Recorded
		out.Matches = append(out.Matches, scanArchiveMatch{
			Package: packageJSON(&m.Package), Location: scanLocation{Path: m.Location.Path, Line: m.Location.Line},
			Algorithm: rec.Digest.Algorithm, Digest: rec.Digest.Hex, Advisory: string(rec.Advisory.ID),
			RecordedEcosystem: string(rec.Ecosystem), RecordedName: rec.Package, File: rec.Name,
			SameName: m.SameName, FindingID: string(archiveFindingID(mo.result.Findings, m)),
		})
	}
	return out
}

// archiveFindingID returns the finding that reports the package of m in its
// file with its advisory, or "".
func archiveFindingID(findings []domain.Finding, m *matching.ArchiveMatch) domain.FindingID {
	for i := range findings {
		f := &findings[i]
		if isMaliciousFinding(*f) && f.Location.Path == m.Location.Path && f.Package.Key() == m.Package.Key() &&
			(f.AdvisoryID == m.Recorded.Advisory.ID || slices.Contains(f.Aliases, m.Recorded.Advisory.ID)) {
			return f.ID
		}
	}
	return ""
}

// recordedAs returns the packages for which the advisories of a finding record
// the package file, when that is why the package is reported.
func recordedAs(f *domain.Finding) []compromise.Name {
	var out []compromise.Name
	for _, e := range f.Evidence {
		if e.Kind != domain.EvidenceArchiveHash {
			continue
		}
		if n := (compromise.Name{Ecosystem: domain.Ecosystem(e.Facts["ecosystem"]), Name: e.Facts["name"]}); !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// archiveEvidenceText explains a finding by the hash of the package file; it
// is empty for other findings.
func (a *app) archiveEvidenceText(evidence []scanEvidence) []string {
	var out []string
	for _, e := range evidence {
		if domain.EvidenceKind(e.Kind) != domain.EvidenceArchiveHash {
			continue
		}
		key := "archives_finding"
		if e.Facts["file"] != "" {
			key = "archives_finding_file"
		}
		s := a.loc.T(key, map[string]any{
			"Algorithm": quote(e.Facts["algorithm"]), "Name": quote(e.Facts["name"]), "Ecosystem": quote(e.Facts["ecosystem"]),
			"File": quote(e.Facts["file"]), "Advisory": quote(e.Facts["advisory"]),
		})
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// archivesFields is the summary line about the compared hashes. Nothing is
// said about projects whose files have no package that could have one.
func (a *app) archivesFields(r *scanArchives) []textField {
	if !r.Checked || r.Packages+r.WithoutHash == 0 {
		return nil
	}
	text := a.loc.T("archives_value", map[string]any{"Hashes": r.Hashes, "Advisories": r.Advisories, "Matches": len(r.Matches)})
	if r.WithoutHash > 0 {
		text += "; " + a.loc.T("archives_without_hash", map[string]any{"Count": r.WithoutHash})
	}
	if r.Unread > 0 {
		text += "; " + a.loc.T("archives_unread", map[string]any{"Count": r.Unread})
	}
	return []textField{{a.loc.T("archives_label"), text}}
}

// writeArchivesText lists the equal hashes that are no finding: the advisory
// is about the same package, but does not list its version.
func (a *app) writeArchivesText(b *strings.Builder, r *scanArchives) {
	var open []*scanArchiveMatch
	for i := range r.Matches {
		if r.Matches[i].FindingID == "" {
			open = append(open, &r.Matches[i])
		}
	}
	if len(open) == 0 {
		return
	}
	b.WriteString("\n" + a.warn(a.loc.T("archives_same_name_heading")) + "\n")
	n := len(open)
	if a.cfg.LogLevel != config.LogInfo && a.cfg.LogLevel != config.LogDebug {
		n = min(n, maxListedGaps)
	}
	for _, m := range open[:n] {
		b.WriteString("  " + a.loc.T("archives_same_name_item", map[string]any{
			"Name": quote(m.Package.Name), "Version": quote(m.Package.Version), "Ecosystem": m.Package.Ecosystem,
			"Path": location(m.Location.Path, m.Location.Line), "Algorithm": m.Algorithm, "Advisory": quote(m.Advisory),
		}) + "\n")
	}
	a.writeMore(b, "  ", len(open)-n)
}
