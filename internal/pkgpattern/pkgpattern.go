// SPDX-License-Identifier: AGPL-3.0-or-later

// Package pkgpattern parses and matches the patterns with which a project
// declares package names as its own: an npm scope, a name prefix or an
// exact name.
//
// The syntax is deliberately small. A pattern that would match much more
// than one organisation's names, or that can never match a valid name, is
// an error, because a declaration that silently matches nothing looks like
// protection and gives none.
package pkgpattern

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

// maxLength bounds a pattern. The longest npm name has 214 characters.
const maxLength = 214

// minStem is how many characters an unscoped prefix needs before its
// final separator.
const minStem = 2

// Pattern is a parsed pattern of one ecosystem.
type Pattern struct {
	ecosystem domain.Ecosystem
	text      string // normalized, without the final "*"
	prefix    bool
}

var (
	npmScope  = regexp.MustCompile(`^@[a-z0-9~-][a-z0-9._~-]*$`)
	npmName   = regexp.MustCompile(`^[a-z0-9~-][a-z0-9._~-]*$`)
	pypiName  = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)
	cargoName = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
	pypiSeps  = regexp.MustCompile(`[-_.]+`)
)

// Supported reports whether packages of e can be declared.
func Supported(e domain.Ecosystem) bool {
	switch e {
	case domain.EcosystemNPM, domain.EcosystemPyPI, domain.EcosystemCratesIO:
		return true
	}
	return false
}

// Normalize returns the form in which names of e are compared: PEP 503 for
// PyPI; lower case with "-" for "_" for crates.io, which treats such names
// as the same crate; lower case for npm.
func Normalize(e domain.Ecosystem, name string) string {
	name = strings.ToLower(name)
	switch e {
	case domain.EcosystemPyPI:
		return pypiSeps.ReplaceAllString(name, "-")
	case domain.EcosystemCratesIO:
		return strings.ReplaceAll(name, "_", "-")
	}
	return name
}

// Parse parses a pattern: "name", "prefix-*" and, for npm, "@scope" (the
// same as "@scope/*"), "@scope/name" and "@scope/prefix*".
func Parse(e domain.Ecosystem, raw string) (Pattern, error) {
	switch {
	case !Supported(e):
		return Pattern{}, fmt.Errorf("ecosystem %q is not supported", e)
	case raw == "":
		return Pattern{}, i18n.NewError("pattern_empty")
	case len(raw) > maxLength:
		return Pattern{}, i18n.NewError("pattern_long", map[string]any{"Max": maxLength})
	case strings.Trim(raw, "*") == "":
		return Pattern{}, i18n.NewError("pattern_everything", map[string]any{"Value": fmt.Sprintf("%q", raw)})
	}
	stem, prefix := strings.CutSuffix(raw, "*")
	if strings.ContainsAny(stem, "*?[]{}^$|\\") {
		return Pattern{}, i18n.NewError("pattern_star", map[string]any{"Value": fmt.Sprintf("%q", raw)})
	}
	p := Pattern{ecosystem: e, prefix: prefix}
	lower := strings.ToLower(stem)
	if e == domain.EcosystemNPM && strings.HasPrefix(lower, "@") {
		return parseScoped(p, raw, lower)
	}
	valid, invalid := npmName, "pattern_not_npm"
	switch e {
	case domain.EcosystemPyPI:
		valid, invalid = pypiName, "pattern_not_pypi"
	case domain.EcosystemCratesIO:
		valid, invalid = cargoName, "pattern_not_cargo"
	}
	name := lower
	if prefix {
		name = strings.TrimRight(lower, "-_.")
		switch {
		case name == lower && valid.MatchString(name):
			return Pattern{}, i18n.NewError("pattern_separator", map[string]any{"Value": fmt.Sprintf("%q", raw), "Example": fmt.Sprintf("%q", stem+"-*")})
		case valid.MatchString(name) && len(name) < minStem:
			return Pattern{}, i18n.NewError("pattern_short", map[string]any{"Value": fmt.Sprintf("%q", raw), "Min": minStem})
		}
		// Separators a name of the ecosystem cannot have are an error too.
		if e == domain.EcosystemCratesIO && strings.Contains(lower, ".") {
			name = ""
		}
	}
	if !valid.MatchString(name) {
		return Pattern{}, i18n.NewError(invalid, map[string]any{"Value": fmt.Sprintf("%q", raw)})
	}
	p.text = Normalize(e, lower)
	return p, nil
}

func parseScoped(p Pattern, raw, lower string) (Pattern, error) {
	scope, name, slash := strings.Cut(lower, "/")
	switch {
	case !slash && p.prefix:
		return Pattern{}, i18n.NewError("pattern_all_scopes", map[string]any{"Value": fmt.Sprintf("%q", raw)})
	case !npmScope.MatchString(scope):
		return Pattern{}, i18n.NewError("pattern_no_scope", map[string]any{"Value": fmt.Sprintf("%q", raw)})
	case !slash:
		p.text, p.prefix = scope+"/", true
		return p, nil
	case name == "" && p.prefix:
	case !npmName.MatchString(name):
		return Pattern{}, i18n.NewError("pattern_scoped", map[string]any{"Value": fmt.Sprintf("%q", raw)})
	}
	p.text = lower
	return p, nil
}

// Ecosystem returns the ecosystem of the pattern.
func (p Pattern) Ecosystem() domain.Ecosystem { return p.ecosystem }

// String returns the normalized pattern.
func (p Pattern) String() string {
	if p.prefix {
		return p.text + "*"
	}
	return p.text
}

// Match reports whether the pattern covers a package name of its
// ecosystem.
func (p Pattern) Match(name string) bool { return p.MatchNormalized(Normalize(p.ecosystem, name)) }

// MatchNormalized is like Match for a name that [Normalize] returned.
func (p Pattern) MatchNormalized(name string) bool {
	if p.text == "" {
		return false
	}
	if p.prefix {
		return len(name) > len(p.text) && strings.HasPrefix(name, p.text)
	}
	return name == p.text
}
