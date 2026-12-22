// SPDX-License-Identifier: AGPL-3.0-or-later

// Package golang implements version comparison for the Go ecosystem: Go
// module versions (https://go.dev/ref/mod#versions) and Go toolchain
// (standard library) versions, using golang.org/x/mod.
//
// Accepted forms:
//
//   - Canonical module versions: "v1.2.3", "v1.2.3-rc.1",
//     "v2.0.0+incompatible", and pseudo-versions in all three forms
//     ("v0.0.0-20191109021931-daa7c04131f5",
//     "v1.2.4-0.20191109021931-daa7c04131f5" after release v1.2.3, and
//     "v1.2.3-pre.0.20191109021931-daa7c04131f5" after pre-release
//     v1.2.3-pre).
//   - The same without the "v" prefix, as OSV records for the Go
//     ecosystem write them ("1.2.3", "0.0.0-20191109021931-daa7c04131f5").
//   - Go release tags such as "go1.21", "go1.21.3", "go1.21rc2" or
//     "go1.19beta1", mapped to semantic versions the way the Go
//     vulnerability database (golang.org/x/vuln) maps standard library
//     versions: "go1.21" is v1.21.0, "go1.21rc2" is v1.21.0-rc.2.
//
// Shorthand versions such as "v1" or "v1.2", build metadata other than
// "+incompatible", and "+incompatible" on major version 0 or 1 are
// rejected: none of them is a valid module version. Ordering is semantic
// version precedence, which places pseudo-versions correctly relative to
// tagged versions; "+incompatible" does not affect precedence.
package golang

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// ErrInvalid is wrapped by every error for a version that is not a valid
// Go module or toolchain version.
var ErrInvalid = errors.New("invalid Go version")

// goTag matches Go release tags; it is the expression the Go vulnerability
// database uses to convert them to semantic versions.
var goTag = regexp.MustCompile(`^go(\d+\.\d+)(\.\d+|)((beta|rc|-pre)(\d+))?$`)

// ToolchainToSemver converts a Go release tag such as "go1.21rc2" to its
// semantic version ("v1.21.0-rc.2").
func ToolchainToSemver(tag string) (string, error) {
	switch tag {
	case "go1":
		return "v1.0.0", nil
	case "go1.0":
		return "", fmt.Errorf("%w: %q is not a Go release tag", ErrInvalid, tag)
	}
	m := goTag.FindStringSubmatch(tag)
	if m == nil {
		return "", fmt.Errorf("%w: %q is not a Go release tag", ErrInvalid, tag)
	}
	v := "v" + m[1]
	if m[2] != "" {
		v += m[2]
	} else {
		v += ".0"
	}
	if m[3] != "" {
		if !strings.HasPrefix(m[4], "-") {
			v += "-"
		}
		v += m[4] + "." + m[5]
	}
	if !semver.IsValid(v) {
		return "", fmt.Errorf("%w: %q", ErrInvalid, tag)
	}
	return v, nil
}

// Canonical validates s and returns it as a canonical module version with
// the "v" prefix, keeping "+incompatible".
func Canonical(s string) (string, error) {
	if strings.HasPrefix(s, "go") {
		return ToolchainToSemver(s)
	}
	v := s
	if !strings.HasPrefix(v, "v") {
		v = "v" + v
	}
	if !semver.IsValid(v) {
		return "", fmt.Errorf("%w: %q is not a semantic version", ErrInvalid, s)
	}
	if module.CanonicalVersion(v) != v {
		if semver.Build(v) != "" && semver.Build(v) != "+incompatible" {
			return "", fmt.Errorf("%w: %q has build metadata other than +incompatible", ErrInvalid, s)
		}
		return "", fmt.Errorf("%w: %q is not a complete MAJOR.MINOR.PATCH version", ErrInvalid, s)
	}
	if semver.Build(v) == "+incompatible" {
		if m := semver.Major(v); m == "v0" || m == "v1" {
			return "", fmt.Errorf("%w: %q: +incompatible requires major version 2 or higher", ErrInvalid, s)
		}
	}
	return v, nil
}

// Compare validates a and b and compares them by semantic version
// precedence.
func Compare(a, b string) (int, error) {
	va, err := Canonical(a)
	if err != nil {
		return 0, err
	}
	vb, err := Canonical(b)
	if err != nil {
		return 0, err
	}
	return semver.Compare(va, vb), nil
}

// IsPseudoVersion reports whether s (with or without the "v" prefix) is a
// pseudo-version.
func IsPseudoVersion(s string) bool {
	v, err := Canonical(s)
	return err == nil && module.IsPseudoVersion(v)
}

// Comparator orders Go module and toolchain versions. It implements
// domain.VersionComparator.
type Comparator struct{}

var _ domain.VersionComparator = Comparator{}

// Ecosystem returns domain.EcosystemGo.
func (Comparator) Ecosystem() domain.Ecosystem { return domain.EcosystemGo }

// Compare compares two Go versions; see [Compare].
func (Comparator) Compare(a, b string) (int, error) { return Compare(a, b) }
