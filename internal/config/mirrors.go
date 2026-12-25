// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// KeyPublicMirrors declares mirrors of the public registries. It is read from
// the configuration file only.
const KeyPublicMirrors = "public_mirrors"

// PublicMirrors is the "public_mirrors" section: for each of "npm", "pypi"
// and "cargo" the https URLs below which a registry serves the packages of
// the public one. It does not allow a registry; see [Registries].
type PublicMirrors map[string][]string

// resolve validates the section. raw is the whole configuration: a section
// that is empty or whose name is misspelled is an error, because the
// declaration would have no effect.
func (m PublicMirrors) resolve(raw map[string]any) error {
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(raw)) {
		if key != KeyPublicMirrors && strings.Contains(strings.ToLower(key), "mirror") {
			errs = append(errs, i18n.NewError("cfg_did_you_mean", map[string]any{"Value": fmt.Sprintf("%q", key), "Suggestion": KeyPublicMirrors}))
		}
	}
	if _, ok := raw[KeyPublicMirrors]; ok && len(m) == 0 {
		errs = append(errs, i18n.NewError("cfg_mirrors_none", map[string]any{"Key": KeyPublicMirrors}))
	}
	_, err := m.ByEcosystem()
	return errors.Join(append(errs, err)...)
}

// ByEcosystem returns the declared mirrors. Errors never repeat a URL, which
// could hold credentials.
func (m PublicMirrors) ByEcosystem() (lockintegrity.Mirrors, error) {
	out := lockintegrity.Mirrors{}
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(m)) {
		where := KeyPublicMirrors + "." + key
		eco, ok := registryEcosystems[key]
		if !ok {
			errs = append(errs, i18n.NewError("cfg_unknown_ecosystem", map[string]any{"Key": KeyPublicMirrors, "Value": fmt.Sprintf("%q", key), "Want": strings.Join(slices.Sorted(maps.Keys(registryEcosystems)), ", ")}))
			continue
		}
		switch n := len(m[key]); {
		case n == 0:
			errs = append(errs, i18n.NewError("cfg_mirrors_empty", map[string]any{"Key": where}))
		case n > maxRegistries:
			errs = append(errs, i18n.NewError("cfg_too_many", map[string]any{"Key": where, "Count": n, "Max": maxRegistries}))
			continue
		}
		for i, raw := range m[key] {
			u, err := registryurl.ParseRegistry(raw)
			if err == nil {
				err = lockintegrity.CheckMirror(eco, u)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s[%d] %w", where, i, err))
				continue
			}
			if j := slices.IndexFunc(out[eco], func(o registryurl.URL) bool { return u.Within(o) || o.Within(u) }); j >= 0 {
				errs = append(errs, fmt.Errorf("%s[%d] %w", where, i, i18n.NewError("cfg_mirrors_overlap")))
				continue
			}
			out[eco] = append(out[eco], u)
		}
	}
	return out, errors.Join(errs...)
}
