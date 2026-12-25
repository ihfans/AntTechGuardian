// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

// KeyRegistryLookup allows a scan to ask the public registries about the
// packages of the project, which tells them the names. It is off unless
// ANTGUARD_REGISTRY_LOOKUP or --registry-lookup turns it on. The
// configuration file cannot: it is usually part of the scanned project, and
// whoever can change the project must not decide what leaves the machine.
const KeyRegistryLookup = "registry_lookup"

// registryLookup reads the setting from the flags and the environment only.
func registryLookup(src Source) (bool, error) {
	if v, ok := src.Flags[KeyRegistryLookup].(bool); ok {
		return v, nil
	}
	name := envName(KeyRegistryLookup)
	v := ""
	for _, kv := range src.Environ {
		// Names are compared like those of the other variables.
		if n, value, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(n, EnvPrefix) && envKey(n) == KeyRegistryLookup {
			v = strings.TrimSpace(value)
		}
	}
	if v == "" {
		return false, nil
	}
	on, err := strconv.ParseBool(v)
	if err != nil {
		return false, i18n.NewError("cfg_type_bool", map[string]any{"Key": fmt.Sprintf("%q", name)})
	}
	return on, nil
}

// fileLookup returns a warning when the configuration file has the setting.
func fileLookup(file string, values map[string]any) []Warning {
	var out []Warning
	for _, key := range slices.Sorted(maps.Keys(values)) {
		if strings.EqualFold(key, KeyRegistryLookup) {
			out = append(out, Warning{Code: WarnNotFromFile, File: file, Name: key, Suggestion: envName(KeyRegistryLookup)})
		}
	}
	return out
}
