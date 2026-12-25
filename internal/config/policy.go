// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"
	"golang.org/x/mod/module"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/pkgpattern"
	"github.com/ihfans/AntTechGuardian/internal/version/golang"
	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

// keyPolicy is the policy section. It is read from the configuration file
// only, so that every relaxation is written down where it is reviewed.
const keyPolicy = "policy"

// Rules that accept exceptions. Every other rule always applies.
const (
	// PolicyReleaseCooldown is the policy rule for the release cooldown.
	PolicyReleaseCooldown = "release-cooldown"
	// PolicyConfusionPublic and PolicyConfusionSearched are the dependency
	// confusion rules. Each needs its own exception: that a package may
	// come from a public registry says nothing about where else it is
	// searched.
	PolicyConfusionPublic   = "AG-DEPCONF-001"
	PolicyConfusionSearched = "AG-DEPCONF-002"
)

// ExceptionRules returns the rules that accept exceptions.
func ExceptionRules() []string {
	return []string{PolicyReleaseCooldown, PolicyConfusionPublic, PolicyConfusionSearched}
}

// DefaultFailSeverity is the lowest risk level that fails a scan when
// policy.fail_severity is not set.
const DefaultFailSeverity = domain.RiskHigh

// MaxExceptionTerm is the longest a policy exception may stay valid,
// counted from the time of the scan.
const MaxExceptionTerm = 90 * 24 * time.Hour

// maxExceptions bounds the number of policy exceptions.
const maxExceptions = 1000

// Policy is the "policy" section of the configuration file.
type Policy struct {
	// FailSeverity is the lowest risk level that fails the scan.
	FailSeverity domain.RiskLevel
	// Exceptions are the accepted violations.
	Exceptions []PolicyException
	// Err is set when the section is invalid. It is not a load error:
	// commands that evaluate no policy work without it, and a scan reports
	// it as an invalid policy.
	Err error
}

// PolicyException accepts the violation of one rule by one package version
// until it expires.
type PolicyException struct {
	// Rule is one of [ExceptionRules].
	Rule string
	// Package is the canonical Package URL with version.
	Package string
	// Reason says why the violation is accepted.
	Reason string
	// Expires is when the exception stops applying. A date means 00:00 UTC
	// of that day.
	Expires time.Time
}

// parsePolicy reads the policy section strictly: a key that is not
// understood is an error, because ignoring it would silently drop a rule
// somebody relies on.
func parsePolicy(v any) Policy {
	p := Policy{FailSeverity: DefaultFailSeverity}
	if v == nil {
		return p
	}
	m, ok := v.(map[string]any)
	if !ok {
		p.Err = errors.New("policy must be a section with the keys fail_severity and exceptions")
		return p
	}
	errs := []error{checkKeys("policy", m, "fail_severity", "exceptions")}
	if raw, set := m["fail_severity"]; set {
		s, _ := raw.(string)
		level := domain.RiskUnknown
		if err := level.UnmarshalText([]byte(strings.TrimSpace(s))); err != nil || level < domain.RiskLow {
			errs = append(errs, fmt.Errorf("policy.fail_severity: %q is not one of critical, high, medium, low", fmt.Sprint(raw)))
		} else {
			p.FailSeverity = level
		}
	}
	if raw, set := m["exceptions"]; set && raw != nil {
		list, ok := raw.([]any)
		switch {
		case !ok:
			errs = append(errs, errors.New("policy.exceptions must be a list"))
		case len(list) > maxExceptions:
			errs = append(errs, fmt.Errorf("policy.exceptions has %d entries, more than the limit of %d", len(list), maxExceptions))
		default:
			type key struct{ rule, pkg string }
			seen := map[key]int{}
			for i, item := range list {
				where := fmt.Sprintf("policy.exceptions[%d]", i)
				x, err := parseException(item)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", where, err))
					continue
				}
				k := key{x.Rule, x.Package}
				if first, dup := seen[k]; dup {
					errs = append(errs, fmt.Errorf("%s: %s already has an exception from %s in entry %d", where, x.Package, x.Rule, first))
					continue
				}
				seen[k] = i
				p.Exceptions = append(p.Exceptions, x)
			}
		}
	}
	p.Err = errors.Join(errs...)
	return p
}

func parseException(v any) (PolicyException, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return PolicyException{}, errors.New("must have the keys rule, package, reason and expires")
	}
	errs := []error{checkKeys("", m, "rule", "package", "reason", "expires")}
	text := func(key string) string {
		s, _ := m[key].(string)
		return strings.TrimSpace(s)
	}
	x := PolicyException{Rule: text("rule"), Reason: text("reason")}
	if !slices.Contains(ExceptionRules(), x.Rule) {
		errs = append(errs, fmt.Errorf("rule %q does not accept exceptions (only %s do)", x.Rule, strings.Join(ExceptionRules(), ", ")))
	}
	var err error
	x.Package, err = exceptionPackage(text("package"))
	if err == nil && slices.Contains(ExceptionRules(), x.Rule) {
		x.Package, err = reportedPackage(x.Rule, x.Package)
	}
	if err != nil {
		errs = append(errs, fmt.Errorf("package %w", err))
	}
	if err := checkReason(x.Reason); err != nil {
		errs = append(errs, err)
	}
	if x.Expires, err = parseExpires(m["expires"]); err != nil {
		errs = append(errs, fmt.Errorf("expires %w", err))
	}
	return x, errors.Join(errs...)
}

// exceptionPackage returns the canonical form of the Package URL of an
// exception. The version is required: an exception for every version would
// also accept the next, possibly malicious, release.
func exceptionPackage(s string) (string, error) {
	if s == "" {
		return "", errors.New("is required (a Package URL such as pkg:pypi/requests@2.32.0)")
	}
	p, err := domain.ParsePURL(s)
	if err != nil {
		return "", fmt.Errorf("%q is not a Package URL such as pkg:pypi/requests@2.32.0", s)
	}
	if _, known := domain.EcosystemForPURLType(p.Type); !known {
		return "", fmt.Errorf("%q has an unknown Package URL type", s)
	}
	switch {
	case p.Version == "" || strings.ContainsAny(p.Version, "*<>|, "):
		return "", fmt.Errorf("%q must name one exact version", s)
	case len(p.Qualifiers) > 0 || p.Subpath != "":
		return "", fmt.Errorf("%q must not have qualifiers or a subpath", s)
	}
	return p.ToString(), nil
}

// reportedPackage returns the form in which a scan reports the package of an
// exception for rule. Names and versions that no scanned file can have, and
// ecosystems the rule never covers, are errors: such an exception would never
// apply.
func reportedPackage(rule, s string) (string, error) {
	p, err := domain.ParsePURL(s)
	if err != nil {
		return "", err
	}
	eco, _ := domain.EcosystemForPURLType(p.Type)
	switch {
	case eco == domain.EcosystemGo && rule == PolicyReleaseCooldown:
		return modulePackage(s, p)
	case pkgpattern.Supported(eco):
	case rule == PolicyReleaseCooldown:
		return "", fmt.Errorf("%q: the release cooldown only covers npm, pypi, cargo and golang packages", s)
	default:
		return "", fmt.Errorf("%q: the dependency confusion rules only cover npm, pypi and cargo packages", s)
	}
	name := p.Name
	if p.Namespace != "" {
		name = p.Namespace + "/" + name
	}
	pat, err := pkgpattern.Parse(eco, name)
	switch {
	case err != nil:
		return "", fmt.Errorf("%q: %w", s, err)
	case strings.HasSuffix(pat.String(), "*"):
		return "", fmt.Errorf("%q must name one package, not a scope or prefix", s)
	}
	if eco == domain.EcosystemPyPI {
		name = pkgpattern.Normalize(eco, name)
		p.Version, err = pep440.Normalize(p.Version)
	} else {
		_, err = semver.Parse(p.Version)
	}
	if err != nil {
		return "", fmt.Errorf("%q must name one exact version: %w", s, err)
	}
	// A scope can also be written with an encoded slash.
	p.Namespace, p.Name = "", name
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		p.Namespace, p.Name = name[:i], name[i+1:]
	}
	return p.ToString(), nil
}

// modulePackage checks the path and version of a Go module. The Package URL
// is in lower case already, like the one a scan reports.
func modulePackage(s string, p packageurl.PackageURL) (string, error) {
	path := p.Name
	if p.Namespace != "" {
		path = p.Namespace + "/" + path
	}
	if err := module.CheckPath(path); err != nil {
		return "", fmt.Errorf("%q must name one Go module: %w", s, err)
	}
	if v, err := golang.Canonical(p.Version); err != nil || v != p.Version {
		return "", fmt.Errorf("%q must name one exact version as go.mod writes it, such as v1.2.3", s)
	}
	if err := module.Check(path, p.Version); err != nil {
		return "", fmt.Errorf("%q: %w", s, err)
	}
	return p.ToString(), nil
}

// checkReason validates the justification of an accepted gap or exception.
func checkReason(s string) error {
	switch {
	case s == "":
		return errors.New("reason is required")
	case len(s) > maxReasonLen:
		return fmt.Errorf("reason is longer than %d bytes", maxReasonLen)
	case !printable(s):
		return errors.New("reason contains control characters")
	}
	return nil
}

func checkKeys(section string, m map[string]any, known ...string) error {
	var errs []error
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if !slices.Contains(known, k) {
			name := k
			if section != "" {
				name = section + "." + k
			}
			errs = append(errs, fmt.Errorf("unknown key %q (want %s)", name, strings.Join(known, ", ")))
		}
	}
	return errors.Join(errs...)
}
