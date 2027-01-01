// SPDX-License-Identifier: AGPL-3.0-or-later

package osvrange

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// maxUnread bounds how many events of one range may need [readings], and
// with it the number of combinations (two readings each).
const maxUnread = 4

// maxPatch is higher than the patch number of any release. npm accepts no
// higher number.
const maxPatch = "9007199254740991"

// endless is the reading of a bound that is above every version. No
// ecosystem accepts it as a version.
const endless = "*"

var (
	threeParts = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$`)
	twoParts   = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(?:alpha|beta|rc)(?:\.?(?:0|[1-9][0-9]*))?)?$`)
	// betweenPatches matches what comes after one release and before the
	// next one: a fourth number, a pre-release written the Python way, or
	// build metadata.
	betweenPatches = regexp.MustCompile(`^v?((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.)(0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)|((?:a|b|rc)(?:0|[1-9][0-9]*))|(\+[0-9A-Za-z.-]+))$`)

	// pythonRelease splits a bound into a release number of at least two
	// parts and the text that makes it an invalid version.
	pythonRelease = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)+)([-.a-z].*)$`)
	// cudaBuild matches a build for a CUDA version: a local version with the
	// wrong separator.
	cudaBuild = regexp.MustCompile(`^-cu[0-9]+$`)
)

// readings returns the versions that a bound which is not a valid version
// can mean, or nil when that is not known. Installed versions are never read
// this way.
func readings(eco domain.Ecosystem, kind int, s string) []string {
	if kind == kindLimit || len(s) > maxBound {
		return nil
	}
	switch eco {
	case domain.EcosystemGo, domain.EcosystemNPM, domain.EcosystemCratesIO:
		return semverReadings(kind, s)
	case domain.EcosystemPyPI:
		return pythonReadings(kind, s)
	}
	return nil
}

// semverReadings covers the ecosystems whose package versions are semantic
// versions:
//
//   - "19.03.9" is 19.3.9;
//   - "17.06.0-ce" is 17.6.0-ce or, because the suffix of a product release
//     is no pre-release, 17.6.0;
//   - "13.0" as a start or a fix is 13.0.0, with or without its
//     pre-releases, and as the last affected version 13.0.0 or all of 13.0;
//   - "2.10-rc2" is 2.10.0-rc2 or what "2.10" is;
//   - "0.9.1.3" is anything from the first pre-release of 0.9.1 to the last
//     version before 0.9.2;
//   - "9.6.0b1" as a start is a pre-release of 9.6.0 or 9.6.0 itself, and
//     otherwise the same as with a fourth number;
//   - "11.0.6+security-01" is 11.0.6 or a later build of it, before 11.0.7.
func semverReadings(kind int, s string) []string {
	if m := threeParts.FindStringSubmatch(s); m != nil {
		release := trimZeros(m[1]) + "." + trimZeros(m[2]) + "." + trimZeros(m[3])
		if m[4] == "" {
			return []string{release}
		}
		return []string{release + m[4], release}
	}
	if m := twoParts.FindStringSubmatch(s); m != nil {
		series := m[1] + "." + m[2]
		first := series + ".0-0"
		if m[3] != "" {
			first = series + ".0" + m[3]
		}
		if kind == kindLastAffected {
			if m[3] == "" {
				first = series + ".0"
			}
			return []string{first, series + "." + maxPatch}
		}
		return []string{first, series + ".0"}
	}
	if m := betweenPatches.FindStringSubmatch(s); m != nil {
		patch, err := strconv.ParseUint(m[2], 10, 53)
		if err != nil {
			return nil
		}
		release := m[1] + m[2]
		next := m[1] + strconv.FormatUint(patch+1, 10) + "-0"
		switch {
		case m[3] != "" && kind == kindIntroduced:
			return []string{release + "-0", release}
		case m[4] != "":
			return []string{release, next}
		}
		return []string{release + "-0", next}
	}
	return nil
}

// pythonReadings covers PyPI, where a bound that is not a version comes from
// another numbering: the product's, or that of a Linux distribution.
//
//   - "2.6.0-NA" is 2.6.0 or a later build of it. NA is how vulnerability
//     databases write that a product version has no update level;
//   - "2.6.0-cu124" is somewhere within 2.6.0, from the first pre-release to
//     the last post-release;
//   - with any other suffix, such as "0.8.3ubuntu7.5", only the lower end is
//     known. A distribution adds a fix to an old release, and that says
//     nothing about the releases after it.
//
// A start is not read, and neither is a date ("2024-09-25").
func pythonReadings(kind int, s string) []string {
	m := pythonRelease.FindStringSubmatch(s)
	if m == nil || kind == kindIntroduced {
		return nil
	}
	first, last := m[1]+".dev0", m[1]+".post"+maxPatch
	switch {
	case m[2] == "-NA":
		return []string{m[1], last}
	case cudaBuild.MatchString(m[2]):
		return []string{first, last}
	}
	return []string{first, endless}
}

func trimZeros(s string) string {
	if t := strings.TrimLeft(s, "0"); t != "" {
		return t
	}
	return "0"
}

// parseReadings returns one event for every reading of s, or nil when there
// are none or one of them does not parse either. Every later reading of a
// last affected version includes the versions from the first one on.
func parseReadings(eco domain.Ecosystem, ord ordering, kind int, s string) []event {
	var out []event
	for _, r := range readings(eco, kind, s) {
		e := event{kind: kind, inf: r == endless}
		if !e.inf {
			pv, err := ord.parse(r)
			if err != nil {
				return nil
			}
			e.ver = pv
		}
		if kind == kindLastAffected && len(out) > 0 {
			e.from = out[0].ver
		}
		out = append(out, e)
	}
	return out
}
