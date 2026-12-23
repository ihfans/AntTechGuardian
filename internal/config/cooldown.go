// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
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
			return ReleaseAge{}, fmt.Errorf("invalid %s: %d has no unit (write %dd for days)", KeyMinimumReleaseAge, x, x)
		}
		s = "0"
	default:
		return ReleaseAge{}, fmt.Errorf("invalid %s: %v is not a duration such as 3d or 36h", KeyMinimumReleaseAge, v)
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
		return ReleaseAge{}, fmt.Errorf("invalid %s: %w", KeyMinimumReleaseAge, err)
	case age > MaxMinimumReleaseAge:
		return ReleaseAge{}, fmt.Errorf("invalid %s: %q is longer than 90 days, the most the release index can cover", KeyMinimumReleaseAge, s)
	case age%time.Second != 0:
		return ReleaseAge{}, errors.New("invalid " + KeyMinimumReleaseAge + ": fractions of a second are not supported")
	}
	return ReleaseAge{Text: s, Age: age}, nil
}
