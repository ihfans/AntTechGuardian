// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
)

var testProv = Provenance{
	URL:       "https://osv.example.invalid/npm/all.zip",
	FetchedAt: time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC),
}

func readRecord(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "records", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestNormalizeGolden pins the canonical form of every synthetic record,
// including the notes about data that was not carried over.
func TestNormalizeGolden(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "records", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no records: %v", err)
	}
	for _, f := range files {
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			n, err := Normalize(readRecord(t, name), testProv)
			if err != nil {
				t.Fatal(err)
			}
			out := struct {
				Advisory *domain.Advisory
				Notes    []string
			}{Advisory: n.Advisory}
			for _, note := range n.Notes {
				out.Notes = append(out.Notes, note.String())
			}
			got, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			golden.Assert(t, strings.TrimSuffix(name, ".json")+".golden.json", append(got, '\n'))
		})
	}
}

func TestNormalizeProperties(t *testing.T) {
	raw := readRecord(t, "TEST-0001.json")
	n, err := Normalize(raw, testProv)
	if err != nil {
		t.Fatal(err)
	}
	a := n.Advisory
	if string(n.Raw) != string(raw) {
		t.Error("raw record not kept unchanged")
	}
	for _, s := range a.Severity {
		if s.Score != nil {
			t.Errorf("severity %s has an invented score %v", s.Type, *s.Score)
		}
	}
	if a.DataLicense != "CC0-1.0" {
		t.Errorf("license stated in the record not used: %q", a.DataLicense)
	}
	if got := a.Aliases; len(got) != 2 || got[0] != "CVE-0000-00001" || got[1] != "TEST-ALIAS-0001" {
		t.Errorf("aliases = %v", got)
	}
	if a.Provenance.Source != ProviderName || a.Provenance.URL != testProv.URL || !a.Provenance.FetchedAt.Equal(testProv.FetchedAt) {
		t.Errorf("provenance = %+v", a.Provenance)
	}
	if len(a.Affected) != 2 || a.Affected[1].PURL != "" {
		t.Errorf("affected = %+v", a.Affected)
	}

	w, err := Normalize(readRecord(t, "TEST-0002.json"), testProv)
	if err != nil {
		t.Fatal(err)
	}
	if !w.Advisory.IsWithdrawn() || !w.Advisory.Published.IsZero() {
		t.Errorf("withdrawn record: withdrawn=%v published=%v", w.Advisory.Withdrawn, w.Advisory.Published)
	}
	if w.Advisory.DataLicense != LicenseNoAssertion {
		t.Errorf("unknown source license = %q, want %s", w.Advisory.DataLicense, LicenseNoAssertion)
	}

	m, err := Normalize(readRecord(t, "MAL-0000-0003.json"), testProv)
	if err != nil {
		t.Fatal(err)
	}
	if !m.Advisory.IsMalicious() || m.Advisory.DataLicense != "Apache-2.0" {
		t.Errorf("MAL record: malicious=%v license=%q", m.Advisory.IsMalicious(), m.Advisory.DataLicense)
	}
	if want := time.Date(2026, 3, 1, 5, 0, 0, 0, time.UTC); !m.Advisory.Modified.Equal(want) || m.Advisory.Modified.Location() != time.UTC {
		t.Errorf("modified = %v, want %v in UTC", m.Advisory.Modified, want)
	}

	g, err := Normalize(readRecord(t, "GHSA-2222-3333-4444.json"), testProv)
	if err != nil {
		t.Fatal(err)
	}
	if !g.Advisory.IsMalicious() {
		t.Error("record with a MAL alias is not flagged malicious")
	}
}

func TestNormalizeRejects(t *testing.T) {
	tests := map[string]string{
		"not json":         `{`,
		"trailing data":    `{"id":"TEST-1","modified":"2026-01-01T00:00:00Z"} {}`,
		"array":            `[]`,
		"missing id":       `{"modified":"2026-01-01T00:00:00Z"}`,
		"bad id":           `{"id":"../etc","modified":"2026-01-01T00:00:00Z"}`,
		"missing modified": `{"id":"TEST-1"}`,
		"bad modified":     `{"id":"TEST-1","modified":"yesterday"}`,
		"bad withdrawn":    `{"id":"TEST-1","modified":"2026-01-01T00:00:00Z","withdrawn":"x"}`,
		"range without introduced": `{"id":"TEST-1","modified":"2026-01-01T00:00:00Z","affected":[
			{"package":{"ecosystem":"npm","name":"a"},"ranges":[{"type":"SEMVER","events":[{"fixed":"1"}]}]}]}`,
		"event with two fields": `{"id":"TEST-1","modified":"2026-01-01T00:00:00Z","affected":[
			{"package":{"ecosystem":"npm","name":"a"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0","fixed":"1"}]}]}]}`,
		"unknown range type": `{"id":"TEST-1","modified":"2026-01-01T00:00:00Z","affected":[
			{"package":{"ecosystem":"npm","name":"a"},"ranges":[{"type":"DATE","events":[{"introduced":"0"}]}]}]}`,
		"empty version": `{"id":"TEST-1","modified":"2026-01-01T00:00:00Z","affected":[
			{"package":{"ecosystem":"npm","name":"a"},"versions":[""]}]}`,
	}
	for name, rec := range tests {
		t.Run(name, func(t *testing.T) {
			if n, err := Normalize([]byte(rec), testProv); err == nil {
				t.Errorf("accepted: %+v", n.Advisory)
			}
		})
	}
	if _, err := Normalize([]byte(`{"id":"TEST-1","modified":"2026-01-01T00:00:00Z"}`), Provenance{}); err == nil {
		t.Error("accepted a record without fetch time")
	}
	big := make([]byte, MaxRecordSize+1)
	if _, err := Normalize(big, testProv); err == nil {
		t.Error("accepted an oversized record")
	}
}

func TestSourceForID(t *testing.T) {
	tests := map[domain.AdvisoryID]string{
		"GHSA-2222-3333-4444": "ghsa",
		"RUSTSEC-0000-0001":   "rustsec",
		"MAL-0000-0001":       "malicious-packages",
		"ASB-A-0000":          "android",
		"A-0000":              "android",
		"USN-0000-1":          "ubuntu",
		"openSUSE-SU-0000":    "suse",
		"TEST-0001":           "osv",
	}
	for id, want := range tests {
		if got := SourceForID(id).Name; got != want {
			t.Errorf("SourceForID(%s) = %s, want %s", id, got, want)
		}
	}
	if SourceForID("TEST-0001").License != LicenseNoAssertion {
		t.Error("unknown prefix must not get a license")
	}
}

func TestRecordLicense(t *testing.T) {
	tests := []struct {
		in   any
		want string
	}{
		{nil, ""},
		{"CC0-1.0", ""},
		{map[string]any{"license": " CC-BY-4.0 "}, "CC-BY-4.0"},
		{map[string]any{"license": "MIT OR Apache-2.0"}, "MIT OR Apache-2.0"},
		{map[string]any{"license": "<script>"}, ""},
		{map[string]any{"license": 3}, ""},
	}
	for _, tt := range tests {
		if got := recordLicense(tt.in); got != tt.want {
			t.Errorf("recordLicense(%v) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// FuzzNormalize checks that arbitrary input never panics and that every
// accepted record is a valid advisory without invented scores.
func FuzzNormalize(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "records", "*.json"))
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`{"id":"TEST-1","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"a"}}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		n, err := Normalize(data, testProv)
		if err != nil {
			return
		}
		if err := n.Advisory.Validate(); err != nil {
			t.Fatalf("accepted an invalid advisory: %v", err)
		}
		for _, s := range n.Advisory.Severity {
			if s.Score != nil {
				t.Fatal("score invented")
			}
		}
		if n.Advisory.DataLicense == "" {
			t.Fatal("no data license recorded")
		}
	})
}
