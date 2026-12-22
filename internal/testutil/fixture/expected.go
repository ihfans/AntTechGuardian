// SPDX-License-Identifier: AGPL-3.0-or-later

// Package fixture loads and validates the regression fixture corpus under
// testdata/fixtures.
//
// Every case lives in testdata/fixtures/<ecosystem>/<case>/ and holds the
// input files of a scan plus an expected.json describing what antguard must
// report for them: packages, findings, coverage and exit code. The format is
// documented by testdata/fixtures/schema/expected.schema.json; this package
// enforces the same rules plus the cross-field checks a JSON Schema cannot
// express.
package fixture

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// SchemaVersion is the only expected.json schema version understood here.
const SchemaVersion = 1

// MaxExpectedSize bounds the size of an expected.json file.
const MaxExpectedSize = 1 << 20

// Exit codes as defined by the antguard CLI contract.
const (
	ExitOK         = 0 // passed
	ExitPolicyFail = 1 // policy failed
	ExitUsage      = 2 // usage error
	ExitIncomplete = 3 // incomplete scan, scan error, stale or unverified DB, invalid policy
)

// Finding status values, aligned with VEX status names.
const (
	StatusAffected           = "affected"
	StatusNotAffected        = "not_affected"
	StatusFixed              = "fixed"
	StatusUnderInvestigation = "under_investigation"
)

// Coverage status values.
const (
	CoverageComplete    = "complete"
	CoveragePartial     = "partial"
	CoverageUnsupported = "unsupported"
)

// Expected is the decoded content of an expected.json file.
type Expected struct {
	SchemaVersion int       `json:"schema_version"`
	Description   string    `json:"description"`
	Ecosystem     string    `json:"ecosystem"`
	Synthetic     bool      `json:"synthetic,omitempty"`
	Inputs        []string  `json:"inputs"`
	Args          []string  `json:"args,omitempty"`
	ExitCode      int       `json:"exit_code"`
	ExitReasons   []string  `json:"exit_reasons,omitempty"`
	Packages      []Package `json:"packages"`
	Findings      []Finding `json:"findings"`
	Coverage      Coverage  `json:"coverage"`
	Tags          []string  `json:"tags,omitempty"`
	References    []string  `json:"references,omitempty"`
	Notes         string    `json:"notes,omitempty"`
}

// Package is a package the scan must report.
type Package struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Direct    *bool  `json:"direct,omitempty"`
	Source    string `json:"source,omitempty"`
}

// Finding is an advisory match the scan must report.
type Finding struct {
	AdvisoryID    string     `json:"advisory_id"`
	Aliases       []string   `json:"aliases,omitempty"`
	Package       string     `json:"package"`
	Version       string     `json:"version"`
	Status        string     `json:"status"`
	FixedVersions []string   `json:"fixed_versions,omitempty"`
	Evidence      []Evidence `json:"evidence,omitempty"`
}

// Evidence names where the scan must locate a finding.
type Evidence struct {
	Path   string `json:"path"`
	Detail string `json:"detail,omitempty"`
}

// Coverage describes which inputs the scan must have handled.
type Coverage struct {
	Status                  string   `json:"status"`
	Parsed                  []string `json:"parsed,omitempty"`
	Failed                  []string `json:"failed,omitempty"`
	Unsupported             []string `json:"unsupported,omitempty"`
	AcknowledgedUnsupported []string `json:"acknowledged_unsupported,omitempty"`
}

var (
	ecosystemRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*$`)
	exitReasonRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	advisoryIDRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9][A-Za-z0-9._:-]*$`)
)

// ValidationError lists every problem found in an expected.json.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return "invalid expected.json: " + strings.Join(e.Problems, "; ")
}

// Parse decodes and validates an expected.json document. Unknown fields,
// trailing data and documents larger than MaxExpectedSize are rejected.
func Parse(data []byte) (*Expected, error) {
	if len(data) > MaxExpectedSize {
		return nil, fmt.Errorf("expected.json is %d bytes, limit is %d", len(data), MaxExpectedSize)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var e Expected
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("decode expected.json: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode expected.json: trailing data after the top-level object")
	}
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return &e, nil
}

// Validate checks e against the schema rules and the cross-field rules:
// findings must refer to listed packages, coverage must agree with the exit
// code (incomplete coverage fails closed with exit 3 unless every unsupported
// input is acknowledged), and all paths must be relative and stay inside the
// case directory.
func (e *Expected) Validate() error {
	var p []string
	add := func(format string, args ...any) { p = append(p, fmt.Sprintf(format, args...)) }

	if e.SchemaVersion != SchemaVersion {
		add("schema_version is %d, want %d", e.SchemaVersion, SchemaVersion)
	}
	if strings.TrimSpace(e.Description) == "" {
		add("description is required")
	}
	if !ecosystemRe.MatchString(e.Ecosystem) {
		add("ecosystem %q must match %s", e.Ecosystem, ecosystemRe)
	}
	if e.Inputs == nil {
		add("inputs is required")
	}
	checkPaths(add, "inputs", e.Inputs)
	if e.ExitCode < ExitOK || e.ExitCode > ExitIncomplete {
		add("exit_code %d is not one of 0, 1, 2, 3", e.ExitCode)
	}
	for i, r := range e.ExitReasons {
		if !exitReasonRe.MatchString(r) {
			add("exit_reasons[%d] %q must match %s", i, r, exitReasonRe)
		}
	}
	if e.ExitCode != ExitOK && len(e.ExitReasons) == 0 {
		add("exit_reasons must explain a non-zero exit_code")
	}
	if e.ExitCode == ExitOK && len(e.ExitReasons) != 0 {
		add("exit_reasons must be empty when exit_code is 0")
	}

	if e.Packages == nil {
		add("packages is required (use [] for none)")
	}
	type key struct{ name, version string }
	pkgs := map[key]bool{}
	for i, pk := range e.Packages {
		if strings.TrimSpace(pk.Name) == "" {
			add("packages[%d].name is required", i)
		}
		if strings.TrimSpace(pk.Version) == "" {
			add("packages[%d].version is required", i)
		}
		if pk.Ecosystem != "" && !ecosystemRe.MatchString(pk.Ecosystem) {
			add("packages[%d].ecosystem %q must match %s", i, pk.Ecosystem, ecosystemRe)
		}
		if pk.Source != "" {
			checkPaths(add, fmt.Sprintf("packages[%d].source", i), []string{pk.Source})
		}
		k := key{pk.Name, pk.Version}
		if pkgs[k] {
			add("packages[%d] %s@%s is listed twice", i, pk.Name, pk.Version)
		}
		pkgs[k] = true
	}

	if e.Findings == nil {
		add("findings is required (use [] for none)")
	}
	for i, f := range e.Findings {
		if !advisoryIDRe.MatchString(f.AdvisoryID) {
			add("findings[%d].advisory_id %q must match %s", i, f.AdvisoryID, advisoryIDRe)
		}
		for j, a := range f.Aliases {
			if !advisoryIDRe.MatchString(a) {
				add("findings[%d].aliases[%d] %q must match %s", i, j, a, advisoryIDRe)
			}
		}
		switch f.Status {
		case StatusAffected, StatusNotAffected, StatusFixed, StatusUnderInvestigation:
		default:
			add("findings[%d].status %q is not one of affected, not_affected, fixed, under_investigation", i, f.Status)
		}
		if !pkgs[key{f.Package, f.Version}] {
			add("findings[%d] refers to %s@%s, which is not in packages", i, f.Package, f.Version)
		}
		checkUnique(add, fmt.Sprintf("findings[%d].aliases", i), f.Aliases)
		checkUnique(add, fmt.Sprintf("findings[%d].fixed_versions", i), f.FixedVersions)
		for j, v := range f.FixedVersions {
			if strings.TrimSpace(v) == "" {
				add("findings[%d].fixed_versions[%d] is empty", i, j)
			}
		}
		for j, ev := range f.Evidence {
			checkPaths(add, fmt.Sprintf("findings[%d].evidence[%d].path", i, j), []string{ev.Path})
		}
	}

	checkUnique(add, "exit_reasons", e.ExitReasons)
	checkUnique(add, "tags", e.Tags)
	checkUnique(add, "references", e.References)
	for i, tag := range e.Tags {
		if strings.TrimSpace(tag) == "" {
			add("tags[%d] is empty", i)
		}
	}
	for i, ref := range e.References {
		if u, err := url.Parse(ref); err != nil || u.Scheme == "" || u.Host == "" {
			add("references[%d] %q is not an absolute URL", i, ref)
		}
	}

	e.validateCoverage(add)
	e.validateInputRefs(add)

	if len(p) > 0 {
		return &ValidationError{Problems: p}
	}
	return nil
}

func (e *Expected) validateCoverage(add func(string, ...any)) {
	c := e.Coverage
	checkPaths(add, "coverage.parsed", c.Parsed)
	checkPaths(add, "coverage.failed", c.Failed)
	checkPaths(add, "coverage.unsupported", c.Unsupported)
	checkPaths(add, "coverage.acknowledged_unsupported", c.AcknowledgedUnsupported)

	unsupported := map[string]bool{}
	for _, u := range c.Unsupported {
		unsupported[u] = true
	}
	for i, a := range c.AcknowledgedUnsupported {
		if !unsupported[a] {
			add("coverage.acknowledged_unsupported[%d] %q is not listed in coverage.unsupported", i, a)
		}
	}
	unacknowledged := len(c.Unsupported) - len(c.AcknowledgedUnsupported)

	switch c.Status {
	case CoverageComplete:
		if len(c.Failed) > 0 || len(c.Unsupported) > 0 {
			add("coverage.status is complete but failed or unsupported inputs are listed")
		}
	case CoveragePartial, CoverageUnsupported:
		if len(c.Failed) == 0 && len(c.Unsupported) == 0 {
			add("coverage.status is %s but no failed or unsupported inputs are listed", c.Status)
		}
		// Fail closed: parse failures can never be acknowledged, and
		// unacknowledged unsupported inputs must also yield exit 3. Exit 2
		// takes precedence over 3.
		mustFail := len(c.Failed) > 0 || unacknowledged > 0
		if mustFail && e.ExitCode != ExitIncomplete && e.ExitCode != ExitUsage {
			add("coverage is incomplete, so exit_code must be 3 (or 2), not %d", e.ExitCode)
		}
	default:
		add("coverage.status %q is not one of complete, partial, unsupported", c.Status)
	}
}

// checkPaths reports paths that are empty, absolute, use backslashes or
// escape the case directory. Paths in expected.json always use "/".
func checkPaths(add func(string, ...any), field string, paths []string) {
	seen := map[string]bool{}
	for i, p := range paths {
		switch {
		case p == "":
			add("%s[%d] is empty", field, i)
		case strings.Contains(p, `\`):
			add("%s[%d] %q must use forward slashes", field, i, p)
		case path.IsAbs(p) || (len(p) >= 2 && p[1] == ':'):
			add("%s[%d] %q must be relative to the case directory", field, i, p)
		case p != path.Clean(p) || p == "." || p == ".." || strings.HasPrefix(p, "../"):
			add("%s[%d] %q must be a clean path inside the case directory", field, i, p)
		case seen[p]:
			add("%s[%d] %q is listed twice", field, i, p)
		}
		seen[p] = true
	}
}

// validateInputRefs checks that every path mentioned outside inputs is one
// of the declared inputs, so a case cannot silently refer to a file the scan
// is never given.
func (e *Expected) validateInputRefs(add func(string, ...any)) {
	inputs := map[string]bool{}
	for _, in := range e.Inputs {
		inputs[in] = true
	}
	check := func(field, p string) {
		if p != "" && !inputs[p] {
			add("%s %q is not listed in inputs", field, p)
		}
	}
	for i, pk := range e.Packages {
		check(fmt.Sprintf("packages[%d].source", i), pk.Source)
	}
	for i, f := range e.Findings {
		for j, ev := range f.Evidence {
			check(fmt.Sprintf("findings[%d].evidence[%d].path", i, j), ev.Path)
		}
	}
	for _, l := range []struct {
		field string
		list  []string
	}{
		{"coverage.parsed", e.Coverage.Parsed},
		{"coverage.failed", e.Coverage.Failed},
		{"coverage.unsupported", e.Coverage.Unsupported},
	} {
		for i, p := range l.list {
			check(fmt.Sprintf("%s[%d]", l.field, i), p)
		}
	}
}

// checkUnique reports values that occur more than once in list.
func checkUnique(add func(string, ...any), field string, list []string) {
	seen := map[string]bool{}
	for i, v := range list {
		if seen[v] {
			add("%s[%d] %q is listed twice", field, i, v)
		}
		seen[v] = true
	}
}
