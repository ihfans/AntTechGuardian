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
	"github.com/ihfans/AntTechGuardian/internal/i18n"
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
		p.Err = i18n.NewError("cfg_policy_section")
		return p
	}
	errs := []error{checkKeys("policy", m, "fail_severity", "exceptions")}
	if raw, set := m["fail_severity"]; set {
		s, _ := raw.(string)
		level := domain.RiskUnknown
		if err := level.UnmarshalText([]byte(strings.TrimSpace(s))); err != nil || level < domain.RiskLow {
			errs = append(errs, fmt.Errorf("policy.fail_severity: %w", i18n.NewError("cfg_policy_severity", map[string]any{"Value": fmt.Sprintf("%q", fmt.Sprint(raw))})))
		} else {
			p.FailSeverity = level
		}
	}
	if raw, set := m["exceptions"]; set && raw != nil {
		list, ok := raw.([]any)
		switch {
		case !ok:
			errs = append(errs, i18n.NewError("cfg_type_list", map[string]any{"Key": "policy.exceptions"}))
		case len(list) > maxExceptions:
			errs = append(errs, i18n.NewError("cfg_too_many", map[string]any{"Key": "policy.exceptions", "Count": len(list), "Max": maxExceptions}))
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
					errs = append(errs, fmt.Errorf("%s: %w", where, i18n.NewError("cfg_exception_duplicate", map[string]any{"Package": x.Package, "Rule": x.Rule, "Entry": first})))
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
		return PolicyException{}, i18n.NewError("cfg_exception_keys")
	}
	errs := []error{checkKeys("", m, "rule", "package", "reason", "expires")}
	text := func(key string) string {
		s, _ := m[key].(string)
		return strings.TrimSpace(s)
	}
	x := PolicyException{Rule: text("rule"), Reason: text("reason")}
	if !slices.Contains(ExceptionRules(), x.Rule) {
		errs = append(errs, i18n.NewError("cfg_exception_rule", map[string]any{"Rule": fmt.Sprintf("%q", x.Rule), "Rules": strings.Join(ExceptionRules(), ", ")}))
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
		return "", i18n.NewError("cfg_purl_required")
	}
	p, err := domain.ParsePURL(s)
	if err != nil {
		return "", i18n.NewError("cfg_purl_invalid", map[string]any{"Value": fmt.Sprintf("%q", s)})
	}
	if _, known := domain.EcosystemForPURLType(p.Type); !known {
		return "", i18n.NewError("cfg_purl_type", map[string]any{"Value": fmt.Sprintf("%q", s)})
	}
	switch {
	case p.Version == "" || strings.ContainsAny(p.Version, "*<>|, "):
		return "", i18n.NewError("cfg_purl_version", map[string]any{"Value": fmt.Sprintf("%q", s)})
	case len(p.Qualifiers) > 0 || p.Subpath != "":
		return "", i18n.NewError("cfg_purl_qualifiers", map[string]any{"Value": fmt.Sprintf("%q", s)})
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
		return "", i18n.NewError("cfg_purl_cooldown", map[string]any{"Value": fmt.Sprintf("%q", s)})
	default:
		return "", i18n.NewError("cfg_purl_confusion", map[string]any{"Value": fmt.Sprintf("%q", s)})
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
		return "", i18n.NewError("cfg_purl_one_package", map[string]any{"Value": fmt.Sprintf("%q", s)})
	}
	form := "Semantic Versioning"
	if eco == domain.EcosystemPyPI {
		form = "PEP 440"
		name = pkgpattern.Normalize(eco, name)
		p.Version, err = pep440.Normalize(p.Version)
	} else {
		_, err = semver.Parse(p.Version)
	}
	if err != nil {
		return "", i18n.NewError("cfg_purl_version_form", map[string]any{"Value": fmt.Sprintf("%q", s), "Form": form})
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
		return "", i18n.NewError("cfg_purl_module", map[string]any{"Value": fmt.Sprintf("%q", s), "Error": err})
	}
	if v, err := golang.Canonical(p.Version); err != nil || v != p.Version {
		return "", i18n.NewError("cfg_purl_module_version", map[string]any{"Value": fmt.Sprintf("%q", s)})
	}
	if err := module.Check(path, p.Version); err != nil { // path and version are valid on their own
		return "", i18n.NewError("cfg_purl_module_major", map[string]any{"Value": fmt.Sprintf("%q", s)})
	}
	return p.ToString(), nil
}

// checkReason validates the justification of an accepted gap or exception.
func checkReason(s string) error {
	switch {
	case s == "":
		return fmt.Errorf("reason %w", i18n.NewError("cfg_required"))
	case len(s) > maxReasonLen:
		return fmt.Errorf("reason %w", i18n.NewError("cfg_reason_long", map[string]any{"Max": maxReasonLen}))
	case !printable(s):
		return fmt.Errorf("reason %w", i18n.NewError("cfg_control_characters"))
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
			errs = append(errs, i18n.NewError("cfg_unknown_key", map[string]any{"Value": fmt.Sprintf("%q", name), "Want": strings.Join(known, ", ")}))
		}
	}
	return errors.Join(errs...)
}
