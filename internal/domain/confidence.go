// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

// ConfidenceLevel expresses how certain one conclusion is. The zero value
// [ConfidenceNotAvailable] means no evidence was available for the
// conclusion. Levels are ordered: a larger value is more certain.
type ConfidenceLevel int

// Confidence levels.
const (
	ConfidenceNotAvailable ConfidenceLevel = iota
	ConfidenceLow
	ConfidenceMedium
	ConfidenceHigh
)

var confidenceNames = []string{"not_available", "low", "medium", "high"}

// String returns the snake_case name of the level.
func (c ConfidenceLevel) String() string {
	return enumName("ConfidenceLevel", confidenceNames, int(c))
}

// MarshalText implements [encoding.TextMarshaler].
func (c ConfidenceLevel) MarshalText() ([]byte, error) {
	return enumMarshal("confidence level", confidenceNames, int(c))
}

// UnmarshalText implements [encoding.TextUnmarshaler].
func (c *ConfidenceLevel) UnmarshalText(b []byte) error {
	i, err := enumParse("confidence level", confidenceNames, string(b))
	*c = ConfidenceLevel(i)
	return err
}

// Valid reports whether c is a defined level.
func (c ConfidenceLevel) Valid() bool { return c >= 0 && int(c) < len(confidenceNames) }

// Confidence holds the five independent confidence dimensions of a finding.
// They are deliberately not combined into one number: a confident package
// match says nothing about whether the vulnerability is exploitable.
type Confidence struct {
	// PackageIdentification is how certain the package identity (ecosystem,
	// name, version) is, for example high for a lockfile entry.
	PackageIdentification ConfidenceLevel
	// VulnerabilityMatch is how certain the advisory applies to this
	// package identity.
	VulnerabilityMatch ConfidenceLevel
	// AffectedVersion is how certain the installed version lies in the
	// affected range.
	AffectedVersion ConfidenceLevel
	// Reachability is how strong the evidence about reachability is.
	Reachability ConfidenceLevel
	// Remediation is how certain the proposed fix resolves the finding.
	Remediation ConfidenceLevel
}

// Valid reports whether every dimension holds a defined level.
func (c Confidence) Valid() bool {
	return c.PackageIdentification.Valid() && c.VulnerabilityMatch.Valid() &&
		c.AffectedVersion.Valid() && c.Reachability.Valid() && c.Remediation.Valid()
}
