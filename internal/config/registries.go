// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
)

// maxRegistries bounds the registries of one ecosystem.
const maxRegistries = 100

// registryEcosystems maps the keys of "registries" to ecosystems.
var registryEcosystems = map[string]domain.Ecosystem{
	"npm":   domain.EcosystemNPM,
	"pypi":  domain.EcosystemPyPI,
	"cargo": domain.EcosystemCratesIO,
}

// Registries is the "registries" section: for each of "npm", "pypi" and
// "cargo" the https URLs below which packages and their files may be
// downloaded. A list replaces the built-in public registry of the
// ecosystem.
type Registries map[string][]string

// resolve validates the section. Errors never repeat a URL, which could
// hold credentials.
func (r Registries) resolve() error {
	var errs []error
	for _, key := range slices.Sorted(maps.Keys(r)) {
		if _, ok := registryEcosystems[key]; !ok {
			errs = append(errs, fmt.Errorf("registries: unknown ecosystem %q (want %s)", key,
				strings.Join(slices.Sorted(maps.Keys(registryEcosystems)), ", ")))
			continue
		}
		switch n := len(r[key]); {
		case n == 0:
			errs = append(errs, fmt.Errorf("registries.%s is empty; list at least one URL or remove it to use the public registry", key))
		case n > maxRegistries:
			errs = append(errs, fmt.Errorf("registries.%s has %d entries, more than the limit of %d", key, n, maxRegistries))
			continue
		}
		for i, raw := range r[key] {
			if _, err := registryurl.ParseRegistry(raw); err != nil {
				errs = append(errs, fmt.Errorf("registries.%s[%d] %w", key, i, err))
			}
		}
	}
	return errors.Join(errs...)
}

// ByEcosystem returns the configured registries, without the ecosystems
// that have none.
func (r Registries) ByEcosystem() (map[domain.Ecosystem][]registryurl.URL, error) {
	out := make(map[domain.Ecosystem][]registryurl.URL, len(r))
	for key, raws := range r {
		eco, ok := registryEcosystems[key]
		if !ok {
			return nil, fmt.Errorf("registries: unknown ecosystem %q", key)
		}
		for _, raw := range raws {
			u, err := registryurl.ParseRegistry(raw)
			if err != nil {
				return nil, fmt.Errorf("registries.%s: a URL %w", key, err)
			}
			out[eco] = append(out[eco], u)
		}
	}
	return out, nil
}
