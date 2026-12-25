// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

// KeyMinimumReleaseAge sets the release cooldown: how long ago a package
// version must have been published, for example "3d". Zero turns the
// cooldown off. ANTGUARD_MINIMUM_RELEASE_AGE sets it too.
const KeyMinimumReleaseAge = "minimum_release_age"

// DefaultMinimumReleaseAge is the cooldown when none is configured.
const DefaultMinimumReleaseAge = "3d"

// MaxMinimumReleaseAge is the longest cooldown accepted: the release index
// never reaches further back.
const MaxMinimumReleaseAge = 90 * 24 * time.Hour

// ReleaseAge is the resolved minimum_release_age.
type ReleaseAge struct {
	// Text is the value as configured, or the default.
	Text string
	// Age is the cooldown; zero means it is turned off.
	Age time.Duration
}

// parseReleaseAge parses minimum_release_age. An absent or empty value is
// the default, so that only an explicit zero turns the cooldown off.
func parseReleaseAge(v any) (ReleaseAge, error) {
	var s string
	switch x := v.(type) {
	case nil:
	case string:
		s = strings.TrimSpace(x)
	case int:
		if x != 0 {
			return ReleaseAge{}, invalidReleaseAge(i18n.NewError("cfg_age_no_unit", map[string]any{"Value": x}))
		}
		s = "0"
	default:
		return ReleaseAge{}, invalidReleaseAge(i18n.NewError("cfg_age_format", map[string]any{"Value": v, "Example": DefaultMinimumReleaseAge}))
	}
	switch s {
	case "":
		s = DefaultMinimumReleaseAge
	case "0", "0d", "0h", "0m", "0s":
		return ReleaseAge{Text: s}, nil
	}
	age, err := ParseAge(s)
	switch {
	case err != nil:
		return ReleaseAge{}, invalidReleaseAge(err)
	case age > MaxMinimumReleaseAge:
		return ReleaseAge{}, invalidReleaseAge(i18n.NewError("cfg_age_release_long", map[string]any{"Value": fmt.Sprintf("%q", s)}))
	case age%time.Second != 0:
		return ReleaseAge{}, invalidReleaseAge(i18n.NewError("cfg_age_fraction"))
	}
	return ReleaseAge{Text: s, Age: age}, nil
}

func invalidReleaseAge(err error) error {
	return i18n.NewError("cfg_invalid_key", map[string]any{"Key": KeyMinimumReleaseAge, "Error": err})
}
