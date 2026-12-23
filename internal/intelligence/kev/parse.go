// SPDX-License-Identifier: AGPL-3.0-or-later

package kev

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
	"unicode/utf8"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// MaxEntries bounds the number of entries in one catalog. The real
// catalog has a few thousand.
const MaxEntries = 100_000

// maxEntries is MaxEntries; tests lower it.
var maxEntries = MaxEntries

// dateLayout is the format of dateAdded and dueDate.
const dateLayout = "2006-01-02"

// Patterns from the published JSON schema.
var (
	cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	cwePattern = regexp.MustCompile(`^CWE-[0-9]+$`)
)

// Catalog is a parsed KEV catalog.
type Catalog struct {
	// Title is the optional catalog title.
	Title string
	// Version is catalogVersion, for example "2026.12.22".
	Version string
	// Released is dateReleased.
	Released time.Time
	// Count is the count the catalog states; it always equals
	// len(Entries) in a parsed catalog.
	Count int
	// Entries are in catalog order.
	Entries []Entry
	// UnknownFields lists fields the parser does not know, at catalog
	// level and as "vulnerabilities[].<name>" at entry level. The schema
	// allows them; they are reported so that format changes are noticed.
	UnknownFields []string
}

// Entry is one known exploited vulnerability. Values are exactly as
// published; optional fields that are absent are empty.
type Entry struct {
	CVE               domain.AdvisoryID
	VendorProject     string
	Product           string
	VulnerabilityName string
	DateAdded         time.Time
	ShortDescription  string
	RequiredAction    string
	DueDate           time.Time
	RansomwareUse     domain.RansomwareUse
	// ForensicTriage is "Yes", "No" or empty when the field is absent.
	ForensicTriage string
	Notes          string
	CWEs           []string
}

// Signal returns the risk signal of the entry.
func (e *Entry) Signal() domain.KEV {
	return domain.KEV{DateAdded: e.DateAdded, DueDate: e.DueDate, RansomwareUse: e.RansomwareUse}
}

// Parse validates and parses a catalog document. It is strict: anything
// the published schema does not allow, a count that does not match the
// entries, duplicate CVE IDs, duplicate JSON keys, invalid UTF-8 and
// trailing data are errors matching [ErrCatalog]. Nothing is guessed or
// filled in.
//
// One rule is stricter than the schema: knownRansomwareCampaignUse is
// required and must be "Known" or "Unknown", because a missing flag would
// silently turn every entry into "not known to be used by ransomware".
func Parse(data []byte) (*Catalog, error) {
	c, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCatalog, err)
	}
	return c, nil
}

func parse(data []byte) (*Catalog, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("document is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	top, err := readObject(dec, "catalog")
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("unexpected data after the catalog object")
	}

	c := &Catalog{}
	f := fields{m: top, what: "catalog"}
	if c.Title, err = f.str("title", false); err != nil {
		return nil, err
	}
	if c.Version, err = f.str("catalogVersion", true); err != nil {
		return nil, err
	}
	if c.Version == "" {
		return nil, errors.New("catalog: catalogVersion is empty")
	}
	released, err := f.str("dateReleased", true)
	if err != nil {
		return nil, err
	}
	if c.Released, err = time.Parse(time.RFC3339Nano, released); err != nil {
		return nil, fmt.Errorf("catalog: dateReleased %q is not an RFC 3339 date-time", released)
	}
	c.Released = c.Released.UTC()
	if c.Count, err = f.count("count"); err != nil {
		return nil, err
	}
	raw, ok := top["vulnerabilities"]
	if !ok {
		return nil, errors.New("catalog: vulnerabilities is missing")
	}
	unknown := map[string]bool{}
	for k := range top {
		switch k {
		case "title", "catalogVersion", "dateReleased", "count", "vulnerabilities":
		default:
			unknown[k] = true
		}
	}

	vd := json.NewDecoder(bytes.NewReader(raw))
	tok, err := vd.Token()
	if err != nil {
		return nil, fmt.Errorf("catalog: vulnerabilities: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return nil, errors.New("catalog: vulnerabilities is not an array")
	}
	seen := map[domain.AdvisoryID]int{}
	for vd.More() {
		i := len(c.Entries)
		if i >= maxEntries {
			return nil, fmt.Errorf("catalog: more than %d entries", maxEntries)
		}
		what := fmt.Sprintf("vulnerabilities[%d]", i)
		m, err := readObject(vd, what)
		if err != nil {
			return nil, err
		}
		e, err := parseEntry(fields{m: m, what: what}, unknown)
		if err != nil {
			return nil, err
		}
		if j, dup := seen[e.CVE]; dup {
			return nil, fmt.Errorf("%s: duplicate cveID %s (also vulnerabilities[%d])", what, e.CVE, j)
		}
		seen[e.CVE] = i
		c.Entries = append(c.Entries, e)
	}
	if _, err := vd.Token(); err != nil {
		return nil, fmt.Errorf("catalog: vulnerabilities: %w", err)
	}
	if len(c.Entries) == 0 {
		return nil, errors.New("catalog: no entries")
	}
	if c.Count != len(c.Entries) {
		return nil, fmt.Errorf("catalog: count is %d but there are %d entries", c.Count, len(c.Entries))
	}
	for k := range unknown {
		c.UnknownFields = append(c.UnknownFields, k)
	}
	slices.Sort(c.UnknownFields)
	return c, nil
}

func parseEntry(f fields, unknown map[string]bool) (Entry, error) {
	var e Entry
	var err error
	cve, err := f.str("cveID", true)
	if err != nil {
		return e, err
	}
	if !cvePattern.MatchString(cve) {
		return e, fmt.Errorf("%s: cveID %q does not match CVE-YYYY-NNNN", f.what, cve)
	}
	e.CVE = domain.AdvisoryID(cve)
	f.what += " (" + cve + ")"
	for _, s := range []struct {
		key string
		dst *string
	}{
		{"vendorProject", &e.VendorProject},
		{"product", &e.Product},
		{"vulnerabilityName", &e.VulnerabilityName},
		{"shortDescription", &e.ShortDescription},
		{"requiredAction", &e.RequiredAction},
	} {
		if *s.dst, err = f.str(s.key, true); err != nil {
			return e, err
		}
	}
	if e.DateAdded, err = f.date("dateAdded"); err != nil {
		return e, err
	}
	if e.DueDate, err = f.date("dueDate"); err != nil {
		return e, err
	}
	rw, err := f.str("knownRansomwareCampaignUse", true)
	if err != nil {
		return e, err
	}
	switch r := domain.RansomwareUse(rw); r {
	case domain.RansomwareKnown, domain.RansomwareUnknown:
		e.RansomwareUse = r
	default:
		return e, fmt.Errorf("%s: knownRansomwareCampaignUse %q is neither \"Known\" nor \"Unknown\"", f.what, rw)
	}
	if e.ForensicTriage, err = f.str("forensicTriage", false); err != nil {
		return e, err
	}
	switch e.ForensicTriage {
	case "", "Yes", "No":
	default:
		return e, fmt.Errorf("%s: forensicTriage %q is neither \"Yes\" nor \"No\"", f.what, e.ForensicTriage)
	}
	if _, present := f.m["forensicTriage"]; present && e.ForensicTriage == "" {
		return e, fmt.Errorf("%s: forensicTriage is empty", f.what)
	}
	if e.Notes, err = f.str("notes", false); err != nil {
		return e, err
	}
	if e.CWEs, err = f.cwes("cwes"); err != nil {
		return e, err
	}
	for k := range f.m {
		switch k {
		case "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
			"requiredAction", "dueDate", "knownRansomwareCampaignUse", "forensicTriage", "notes", "cwes":
		default:
			unknown["vulnerabilities[]."+k] = true
		}
	}
	return e, nil
}

// readObject reads one JSON object, rejecting duplicate keys. Keys are
// matched exactly afterwards (encoding/json would match them ignoring
// case).
func readObject(dec *json.Decoder, what string) (map[string]json.RawMessage, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("%s: not a JSON object", what)
	}
	m := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", what, err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("%s: invalid object key", what)
		}
		if _, dup := m[key]; dup {
			return nil, fmt.Errorf("%s: duplicate key %q", what, key)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("%s: %s: %w", what, key, err)
		}
		m[key] = raw
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	return m, nil
}

// fields reads typed values from a decoded object.
type fields struct {
	m    map[string]json.RawMessage
	what string
}

// str returns a string field. A missing required field and a value of
// another type (null included) are errors.
func (f fields) str(key string, required bool) (string, error) {
	raw, ok := f.m[key]
	if !ok {
		if required {
			return "", fmt.Errorf("%s: %s is missing", f.what, key)
		}
		return "", nil
	}
	if len(raw) == 0 || raw[0] != '"' {
		return "", fmt.Errorf("%s: %s is not a string", f.what, key)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%s: %s: %w", f.what, key, err)
	}
	return s, nil
}

// count returns a required non-negative integer field.
func (f fields) count(key string) (int, error) {
	raw, ok := f.m[key]
	if !ok {
		return 0, fmt.Errorf("%s: %s is missing", f.what, key)
	}
	var n int64
	if len(raw) == 0 || raw[0] < '0' || raw[0] > '9' || json.Unmarshal(raw, &n) != nil || n > int64(maxEntries) {
		return 0, fmt.Errorf("%s: %s %s is not an entry count", f.what, key, truncate(raw))
	}
	return int(n), nil
}

// date returns a required YYYY-MM-DD field as midnight UTC.
func (f fields) date(key string) (time.Time, error) {
	s, err := f.str(key, true)
	if err != nil {
		return time.Time{}, err
	}
	t, err := time.Parse(dateLayout, s)
	if err != nil || t.Format(dateLayout) != s {
		return time.Time{}, fmt.Errorf("%s: %s %q is not a YYYY-MM-DD date", f.what, key, s)
	}
	return t, nil
}

// cwes returns the optional cwes array.
func (f fields) cwes(key string) ([]string, error) {
	raw, ok := f.m[key]
	if !ok {
		return nil, nil
	}
	if len(raw) == 0 || raw[0] != '[' {
		return nil, fmt.Errorf("%s: %s is not an array", f.what, key)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("%s: %s: %w", f.what, key, err)
	}
	var out []string
	for i, it := range items {
		var s string
		if len(it) == 0 || it[0] != '"' || json.Unmarshal(it, &s) != nil || !cwePattern.MatchString(s) {
			return nil, fmt.Errorf("%s: %s[%d] %s is not a CWE-NNN identifier", f.what, key, i, truncate(it))
		}
		out = append(out, s)
	}
	return out, nil
}

func truncate(raw []byte) string {
	const maxLen = 40
	if len(raw) > maxLen {
		return strings.ToValidUTF8(string(raw[:maxLen]), "") + "..."
	}
	return strings.ToValidUTF8(string(raw), "")
}
