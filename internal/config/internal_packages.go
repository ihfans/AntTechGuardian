// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/pkgpattern"
)

// KeyInternalPackages declares the package names that belong to the
// project's organisation. It is read from the configuration file only.
const KeyInternalPackages = "internal_packages"

// maxInternalPackages bounds the patterns of one ecosystem.
const maxInternalPackages = 500

// InternalPackages is the "internal_packages" section: for each of "npm",
// "pypi" and "cargo" the scopes, prefixes and names of packages that are
// only published to a private registry. See package pkgpattern for the
// syntax.
type InternalPackages map[string][]string

// resolve validates the section. raw is the whole configuration: a section
// that is present but declares nothing, or whose name is misspelled, is an
// error, because the check would silently not run.
func (p InternalPackages) resolve(raw map[string]any) error {
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(raw)) {
		if key != KeyInternalPackages && strings.HasPrefix(strings.ToLower(key), "internal") {
			errs = append(errs, i18n.NewError("cfg_did_you_mean", map[string]any{"Value": fmt.Sprintf("%q", key), "Suggestion": KeyInternalPackages}))
		}
	}
	if _, ok := raw[KeyInternalPackages]; ok && len(p) == 0 {
		errs = append(errs, i18n.NewError("cfg_internal_empty", map[string]any{"Key": KeyInternalPackages}))
	}
	_, err := p.Patterns()
	return errors.Join(append(errs, err)...)
}

// Patterns returns the declared patterns, ordered by ecosystem key and then
// as written.
func (p InternalPackages) Patterns() ([]pkgpattern.Pattern, error) {
	var (
		out  []pkgpattern.Pattern
		errs []error
	)
	seen := map[pkgpattern.Pattern]string{}
	for _, key := range slices.Sorted(maps.Keys(p)) {
		where := KeyInternalPackages + "." + key
		eco, ok := registryEcosystems[key]
		if !ok {
			if strings.EqualFold(key, string(domain.EcosystemGo)) {
				errs = append(errs, i18n.NewError("cfg_internal_go", map[string]any{"Key": where}))
				continue
			}
			errs = append(errs, i18n.NewError("cfg_unknown_ecosystem", map[string]any{"Key": KeyInternalPackages, "Value": fmt.Sprintf("%q", key), "Want": strings.Join(slices.Sorted(maps.Keys(registryEcosystems)), ", ")}))
			continue
		}
		switch n := len(p[key]); {
		case n == 0:
			errs = append(errs, i18n.NewError("cfg_internal_empty", map[string]any{"Key": where}))
		case n > maxInternalPackages:
			errs = append(errs, i18n.NewError("cfg_too_many", map[string]any{"Key": where, "Count": n, "Max": maxInternalPackages}))
			continue
		}
		for i, raw := range p[key] {
			at := fmt.Sprintf("%s[%d]", where, i)
			pat, err := pkgpattern.Parse(eco, raw)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", at, err))
				continue
			}
			if first, dup := seen[pat]; dup {
				errs = append(errs, fmt.Errorf("%s: %w", at, i18n.NewError("cfg_internal_same", map[string]any{"Value": fmt.Sprintf("%q", raw), "First": first})))
				continue
			}
			seen[pat] = at
			out = append(out, pat)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return out, nil
}
