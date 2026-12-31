// SPDX-License-Identifier: AGPL-3.0-or-later

package osvrange

import (
	"regexp"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// maxUnread bounds how many events of one range may need [readings], and
// with it the number of combinations (two readings each).
const maxUnread = 4

// maxPatch is higher than the patch number of any release. npm accepts no
// higher number.
const maxPatch = "9007199254740991"

var (
	threeParts = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$`)
	twoParts   = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

// readings returns the versions that a bound which is not a semantic version
// can mean, or nil when that is not known. It covers the ecosystems whose
// package versions are semantic versions:
//
//   - "19.03.9" is 19.3.9;
//   - "17.06.0-ce" is 17.6.0-ce or, because the suffix of a product release
//     is no pre-release, 17.6.0;
//   - "13.0" as a start or a fix is 13.0.0, with or without its
//     pre-releases, and as the last affected version 13.0.0 or all of 13.0.
//
// Installed versions are never read this way.
func readings(eco domain.Ecosystem, kind int, s string) []string {
	switch eco {
	case domain.EcosystemGo, domain.EcosystemNPM, domain.EcosystemCratesIO:
	default:
		return nil
	}
	if kind == kindLimit || len(s) > maxBound {
		return nil
	}
	if m := threeParts.FindStringSubmatch(s); m != nil {
		release := trimZeros(m[1]) + "." + trimZeros(m[2]) + "." + trimZeros(m[3])
		if m[4] == "" {
			return []string{release}
		}
		return []string{release + m[4], release}
	}
	if m := twoParts.FindStringSubmatch(s); m != nil {
		series := m[1] + "." + m[2]
		if kind == kindLastAffected {
			return []string{series + ".0", series + "." + maxPatch}
		}
		return []string{series + ".0-0", series + ".0"}
	}
	return nil
}

func trimZeros(s string) string {
	if t := strings.TrimLeft(s, "0"); t != "" {
		return t
	}
	return "0"
}

// parseReadings returns the parsed readings of s, or nil when there are none
// or one of them does not parse either.
func parseReadings(eco domain.Ecosystem, ord ordering, kind int, s string) []any {
	var out []any
	for _, r := range readings(eco, kind, s) {
		pv, err := ord.parse(r)
		if err != nil {
			return nil
		}
		out = append(out, pv)
	}
	return out
}
