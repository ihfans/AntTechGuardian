// SPDX-License-Identifier: AGPL-3.0-or-later

package kev

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func readFixture(t testing.TB) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "catalog-subset.json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// syntheticEntry is a valid entry with a fake CVE ID.
func syntheticEntry(n int, ransomware string) string {
	return `{"cveID":"` + fmt.Sprintf("CVE-0000-%04d", n) + `","vendorProject":"Example","product":"Example Product",` +
		`"vulnerabilityName":"Synthetic test entry","dateAdded":"2026-01-02","shortDescription":"Synthetic.",` +
		`"requiredAction":"None, test data.","dueDate":"2026-01-23","knownRansomwareCampaignUse":"` + ransomware + `",` +
		`"notes":"","cwes":["CWE-20"]}`
}

// syntheticCatalog builds a catalog document with the given entries.
func syntheticCatalog(count string, entries ...string) string {
	return `{"title":"Synthetic catalog","catalogVersion":"2026.01.02","dateReleased":"2026-01-02T03:04:05.678Z",` +
		`"count":` + count + `,"vulnerabilities":[` + strings.Join(entries, ",") + `]}`
}

func TestParseRealSubset(t *testing.T) {
	c, err := Parse(readFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != "2026.12.22" || c.Count != 5 || len(c.Entries) != 5 || c.Title != "CISA Catalog of Known Exploited Vulnerabilities" {
		t.Fatalf("catalog = %+v", c)
	}
	if want := time.Date(2026, 12, 22, 17, 44, 22, 387_000_000, time.UTC); !c.Released.Equal(want) {
		t.Errorf("released = %v", c.Released)
	}
	if len(c.UnknownFields) != 0 {
		t.Errorf("unknown fields: %v", c.UnknownFields)
	}
	byCVE := map[domain.AdvisoryID]Entry{}
	for _, e := range c.Entries {
		byCVE[e.CVE] = e
	}
	log4j, ok := byCVE["CVE-2021-44228"]
	if !ok {
		t.Fatal("CVE-2021-44228 missing")
	}
	if log4j.VendorProject != "Apache" || log4j.Product != "Log4j2" || log4j.RansomwareUse != domain.RansomwareKnown ||
		strings.Join(log4j.CWEs, ",") != "CWE-20,CWE-400,CWE-502" || log4j.ForensicTriage != "No" {
		t.Errorf("log4j = %+v", log4j)
	}
	if s := log4j.Signal(); !s.DateAdded.Equal(time.Date(2021, 12, 10, 0, 0, 0, 0, time.UTC)) ||
		!s.DueDate.Equal(time.Date(2021, 12, 24, 0, 0, 0, 0, time.UTC)) || s.RansomwareUse != domain.RansomwareKnown {
		t.Errorf("signal = %+v", s)
	}
	if e := byCVE["CVE-2022-22965"]; e.RansomwareUse != domain.RansomwareUnknown {
		t.Errorf("spring = %+v", e)
	}
	if e := byCVE["CVE-2015-3246"]; len(e.CWEs) != 0 {
		t.Errorf("CVE-2015-3246 cwes = %v", e.CWEs)
	}
	if e := byCVE["CVE-2026-138442"]; e.ForensicTriage != "Yes" || !strings.Contains(e.ShortDescription, "\u201cunsafe reflection\u201d") {
		t.Errorf("CVE-2026-138442 = %+v", e)
	}
}

func TestParseOptionalFields(t *testing.T) {
	entry := `{"cveID":"CVE-0000-0001","vendorProject":"","product":"","vulnerabilityName":"","dateAdded":"2026-01-02",` +
		`"shortDescription":"","requiredAction":"","dueDate":"2026-01-01","knownRansomwareCampaignUse":"Unknown","future":1}`
	c, err := Parse([]byte(syntheticCatalog("1", entry)))
	if err != nil {
		t.Fatal(err)
	}
	e := c.Entries[0]
	if e.Notes != "" || e.ForensicTriage != "" || e.CWEs != nil {
		t.Errorf("entry = %+v", e)
	}
	if strings.Join(c.UnknownFields, ",") != "vulnerabilities[].future" {
		t.Errorf("unknown = %v", c.UnknownFields)
	}
	// Optional catalog title and unknown catalog fields.
	doc := `{"catalogVersion":"x","dateReleased":"2026-01-02T03:04:05Z","count":1,"extra":null,"vulnerabilities":[` + syntheticEntry(1, "Known") + `]}`
	c, err = Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if c.Title != "" || strings.Join(c.UnknownFields, ",") != "extra" || c.Entries[0].RansomwareUse != domain.RansomwareKnown {
		t.Errorf("catalog = %+v", c)
	}
}

func TestParseRejects(t *testing.T) {
	ok := syntheticEntry(1, "Unknown")
	replace := func(old, new string) string {
		return syntheticCatalog("1", strings.Replace(ok, old, new, 1))
	}
	drop := func(key string) string {
		e := ok
		i := strings.Index(e, `"`+key+`":`)
		j := strings.Index(e[i:], `",`)
		if j < 0 {
			t.Fatalf("cannot drop %s", key)
		}
		return syntheticCatalog("1", e[:i]+e[i+j+2:])
	}
	tests := map[string]string{
		"not json":              `not json`,
		"empty":                 ``,
		"array":                 `[]`,
		"trailing data":         syntheticCatalog("1", ok) + `{}`,
		"invalid utf8":          replace("Synthetic.", "Synth\xffetic."),
		"count mismatch":        syntheticCatalog("2", ok),
		"count string":          syntheticCatalog(`"1"`, ok),
		"count float":           syntheticCatalog("1.0", ok),
		"count negative":        syntheticCatalog("-1", ok),
		"count missing":         strings.Replace(syntheticCatalog("1", ok), `"count":1,`, "", 1),
		"no entries":            syntheticCatalog("0"),
		"vulns not array":       `{"catalogVersion":"x","dateReleased":"2026-01-02T03:04:05Z","count":0,"vulnerabilities":{}}`,
		"vulns missing":         `{"catalogVersion":"x","dateReleased":"2026-01-02T03:04:05Z","count":0}`,
		"version missing":       strings.Replace(syntheticCatalog("1", ok), `"catalogVersion":"2026.01.02",`, "", 1),
		"version empty":         strings.Replace(syntheticCatalog("1", ok), `"catalogVersion":"2026.01.02"`, `"catalogVersion":""`, 1),
		"released bad":          strings.Replace(syntheticCatalog("1", ok), `2026-01-02T03:04:05.678Z`, `2026-01-02`, 1),
		"duplicate cve":         syntheticCatalog("2", ok, ok),
		"duplicate key":         replace(`"product":"Example Product",`, `"product":"Example Product","product":"Other",`),
		"duplicate top key":     strings.Replace(syntheticCatalog("1", ok), `"count":1,`, `"count":1,"count":1,`, 1),
		"key case":              replace(`"cveID"`, `"CVEID"`),
		"bad cve":               replace(`CVE-0000-0001`, `CVE-0000-001`),
		"cve not string":        replace(`"CVE-0000-0001"`, `1`),
		"cve null":              replace(`"CVE-0000-0001"`, `null`),
		"ransomware lowercase":  replace(`"Unknown"`, `"unknown"`),
		"ransomware other":      replace(`"Unknown"`, `"Suspected"`),
		"ransomware empty":      replace(`"Unknown"`, `""`),
		"ransomware missing":    drop("knownRansomwareCampaignUse"),
		"vendor missing":        drop("vendorProject"),
		"product missing":       drop("product"),
		"name missing":          drop("vulnerabilityName"),
		"description missing":   drop("shortDescription"),
		"action missing":        drop("requiredAction"),
		"date added missing":    drop("dateAdded"),
		"due date missing":      drop("dueDate"),
		"date added bad":        replace(`"2026-01-02"`, `"2026-1-2"`),
		"date added time":       replace(`"2026-01-02"`, `"2026-01-02T00:00:00Z"`),
		"date added invalid":    replace(`"2026-01-02"`, `"2026-02-30"`),
		"due date bad":          replace(`"2026-01-23"`, `"23.01.2026"`),
		"forensic other":        replace(`"notes":""`, `"notes":"","forensicTriage":"Maybe"`),
		"forensic empty":        replace(`"notes":""`, `"notes":"","forensicTriage":""`),
		"notes not string":      replace(`"notes":""`, `"notes":[]`),
		"cwes not array":        replace(`["CWE-20"]`, `"CWE-20"`),
		"cwes null":             replace(`["CWE-20"]`, `null`),
		"cwe bad":               replace(`["CWE-20"]`, `["CWE-20","NVD-CWE-noinfo"]`),
		"cwe not string":        replace(`["CWE-20"]`, `[20]`),
		"entry not object":      syntheticCatalog("1", `"CVE-0000-0001"`),
		"truncated":             syntheticCatalog("1", ok)[:100],
		"entries over the max":  syntheticCatalog("100001", ok),
		"dateReleased not text": strings.Replace(syntheticCatalog("1", ok), `"2026-01-02T03:04:05.678Z"`, `0`, 1),
	}
	for name, doc := range tests {
		t.Run(name, func(t *testing.T) {
			c, err := Parse([]byte(doc))
			if !errors.Is(err, ErrCatalog) {
				t.Fatalf("Parse = %+v, %v; want ErrCatalog", c, err)
			}
			if c != nil {
				t.Error("catalog returned with an error")
			}
		})
	}
}

func TestParseMaxEntries(t *testing.T) {
	old := maxEntries
	maxEntries = 3
	t.Cleanup(func() { maxEntries = old })
	three := []string{syntheticEntry(1, "Known"), syntheticEntry(2, "Known"), syntheticEntry(3, "Known")}
	if _, err := Parse([]byte(syntheticCatalog("3", three...))); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	four := append(slices.Clone(three), syntheticEntry(4, "Known"))
	if _, err := Parse([]byte(syntheticCatalog("3", four...))); !errors.Is(err, ErrCatalog) || !strings.Contains(err.Error(), "more than 3 entries") {
		t.Fatalf("over the limit: %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(readFixture(f))
	f.Add([]byte(syntheticCatalog("1", syntheticEntry(1, "Known"))))
	f.Add([]byte(syntheticCatalog("2", syntheticEntry(1, "Known"), syntheticEntry(2, "Unknown"))))
	f.Add([]byte(`{"count":1}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			if !errors.Is(err, ErrCatalog) || c != nil {
				t.Fatalf("error %v does not match ErrCatalog or catalog returned", err)
			}
			return
		}
		if c.Count != len(c.Entries) || len(c.Entries) == 0 || c.Version == "" || c.Released.IsZero() {
			t.Fatalf("inconsistent catalog: %+v", c)
		}
		seen := map[domain.AdvisoryID]bool{}
		for _, e := range c.Entries {
			if seen[e.CVE] || !cvePattern.MatchString(string(e.CVE)) {
				t.Fatalf("bad or duplicate CVE %q", e.CVE)
			}
			seen[e.CVE] = true
			if e.RansomwareUse != domain.RansomwareKnown && e.RansomwareUse != domain.RansomwareUnknown {
				t.Fatalf("ransomware %q", e.RansomwareUse)
			}
			if e.DateAdded.IsZero() || e.DueDate.IsZero() {
				t.Fatal("zero date")
			}
		}
	})
}
