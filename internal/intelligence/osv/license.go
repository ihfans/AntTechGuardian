// SPDX-License-Identifier: AGPL-3.0-or-later

package osv

import (
	"regexp"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// LicenseNoAssertion is recorded when neither the record nor the OSV
// documentation states the license of a record.
const LicenseNoAssertion = "NOASSERTION"

// DataSourcesURL documents the data sources aggregated by OSV.dev and the
// license of each of them.
const DataSourcesURL = "https://google.github.io/osv.dev/data/"

// SourceListURL maps OSV identifier prefixes to the database that publishes
// them.
const SourceListURL = "https://github.com/google/osv.dev/blob/master/source.yaml"

// Source is an upstream database whose records OSV.dev republishes.
type Source struct {
	// Name is a short stable name, used as the severity source and in the
	// data license table.
	Name string
	// Title is the human-readable name used in attribution notices.
	Title string
	// License is the SPDX identifier of the data license.
	License string
}

// sources maps identifier prefixes to their database.
//
// OSV.dev does not publish one license for its aggregate: every source keeps
// its own license. The prefixes come from OSV's source list (SourceListURL,
// field db_prefix) and the licenses from the OSV data page (DataSourcesURL),
// both accessed 2026-12-23. Sources whose license is not stated there as a
// single SPDX license (for example "BSD" without a variant, or a
// non-commercial license with a separate commercial grant) are left out and
// recorded as NOASSERTION unless the record itself names its license.
var sources = map[string]Source{
	"GHSA-":       {"ghsa", "GitHub Advisory Database", "CC-BY-4.0"},
	"PYSEC-":      {"pysec", "PyPI Advisory Database", "CC-BY-4.0"},
	"GO-":         {"go", "Go Vulnerability Database", "CC-BY-4.0"},
	"RUSTSEC-":    {"rustsec", "Rust Advisory Database", "CC0-1.0"},
	"DRUPAL-":     {"drupal", "Drupal Advisory Database", "MIT"},
	"OSV-":        {"oss-fuzz", "OSS-Fuzz", "CC-BY-4.0"},
	"ALSA-":       {"almalinux", "AlmaLinux", "MIT"},
	"ALBA-":       {"almalinux", "AlmaLinux", "MIT"},
	"ALEA-":       {"almalinux", "AlmaLinux", "MIT"},
	"HSEC-":       {"haskell", "Haskell Security Advisories", "CC0-1.0"},
	"RSEC-":       {"r", "RConsortium Advisory Database", "Apache-2.0"},
	"MAL-":        {"malicious-packages", "OpenSSF Malicious Packages", "Apache-2.0"},
	"PSF-":        {"psf", "Python Software Foundation Database", "CC-BY-4.0"},
	"BIT-":        {"bitnami", "Bitnami Vulnerability Database", "Apache-2.0"},
	"OSEC-":       {"opam", "opam Security Advisories", "CC0-1.0"},
	"EEF-":        {"eef", "Erlang Ecosystem Foundation CNA", "CC-BY-4.0"},
	"A-":          {"android", "Android", "CC-BY-4.0"},
	"ASB-A":       {"android", "Android", "CC-BY-4.0"},
	"PUB-A":       {"android", "Android", "CC-BY-4.0"},
	"AZL-":        {"azurelinux", "Azure Linux", "MIT"},
	"BELL-":       {"bellsoft", "BellSoft", "MIT"},
	"CLEANSTART-": {"cleanstart", "CleanStart", "Apache-2.0"},
	"CURL-":       {"curl", "curl", "MIT"},
	"DHI-":        {"dhi", "Docker Hardened Images", "Apache-2.0"},
	"ECHO-":       {"echo", "Echo", "CC-BY-4.0"},
	"GRADLE-":     {"gradle", "Gradle Advisory Database", "Apache-2.0"},
	"JLSEC-":      {"julia", "Julia Security Advisories", "CC-BY-4.0"},
	"MINI-":       {"minimos", "MinimOS", "CC-BY-4.0"},
	"OESA-":       {"openeuler", "openEuler", "CC-BY-4.0"},
	"RHSA-":       {"redhat", "Red Hat Security Data", "CC-BY-4.0"},
	"RHBA-":       {"redhat", "Red Hat Security Data", "CC-BY-4.0"},
	"RHEA-":       {"redhat", "Red Hat Security Data", "CC-BY-4.0"},
	"RHLW-":       {"lightwell", "Red Hat Lightwell", "CC-BY-4.0"},
	"SUSE-":       {"suse", "SUSE / openSUSE", "CC-BY-4.0"},
	"openSUSE-":   {"suse", "SUSE / openSUSE", "CC-BY-4.0"},
	"DEBIAN-":     {"debian", "Debian Security Advisories (converted)", "CC-BY-4.0"},
	"DSA-":        {"debian", "Debian Security Advisories (converted)", "CC-BY-4.0"},
	"DLA-":        {"debian", "Debian Security Advisories (converted)", "CC-BY-4.0"},
	"DTSA-":       {"debian", "Debian Security Advisories (converted)", "CC-BY-4.0"},
	"ALPINE-":     {"alpine", "Alpine SecDB (converted)", "CC-BY-SA-4.0"},
	"CVE-":        {"cve-osv", "NVD and CVE List records for open source software (converted)", "CC-BY-4.0"},
	"UBUNTU-":     {"ubuntu", "Ubuntu", "CC-BY-SA-4.0"},
	"USN-":        {"ubuntu", "Ubuntu", "CC-BY-SA-4.0"},
	"LSN-":        {"ubuntu", "Ubuntu", "CC-BY-SA-4.0"},
	"GSD-":        {"gsd", "Global Security Database", "CC0-1.0"},
	"V8-":         {"v8", "V8 / Chromium", "Apache-2.0"},
}

// unknownSource is used for identifiers without a documented prefix.
var unknownSource = Source{Name: "osv", Title: "OSV.dev", License: LicenseNoAssertion}

// spdxLike accepts SPDX license identifiers and simple expressions as
// published in database_specific.license by some sources.
var spdxLike = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+:() -]{0,127}$`)

// SourceForID returns the upstream database that publishes id, based on the
// identifier prefix. Unknown prefixes return a source named "osv" with
// license NOASSERTION.
func SourceForID(id domain.AdvisoryID) Source {
	s := string(id)
	best := ""
	for prefix := range sources {
		if strings.HasPrefix(s, prefix) && len(prefix) > len(best) {
			best = prefix
		}
	}
	if best == "" {
		return unknownSource
	}
	return sources[best]
}

// recordLicense returns the license a record states for itself in
// database_specific.license, or "" if it states none or the value does not
// look like an SPDX expression.
func recordLicense(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	s, ok := m["license"].(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if !spdxLike.MatchString(s) {
		return ""
	}
	return s
}
