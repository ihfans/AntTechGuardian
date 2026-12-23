// SPDX-License-Identifier: AGPL-3.0-or-later

package domain

import "github.com/package-url/packageurl-go"

// Ecosystem identifies a package ecosystem. Values use the ecosystem names of
// the OSV schema (for example "npm", "PyPI" or "crates.io") so that packages
// and advisories can be compared without translation. The few ecosystems
// that OSV does not define (see [EcosystemContainerImage]) use a lowercase
// name that is not an OSV ecosystem name.
type Ecosystem string

// Ecosystems known to AntTechGuardian. The list grows as adapters are added;
// adding a value is a backwards compatible change.
const (
	EcosystemGo            Ecosystem = "Go"
	EcosystemNPM           Ecosystem = "npm"
	EcosystemPyPI          Ecosystem = "PyPI"
	EcosystemCratesIO      Ecosystem = "crates.io"
	EcosystemGitHubActions Ecosystem = "GitHub Actions"
	EcosystemPackagist     Ecosystem = "Packagist"
	EcosystemMaven         Ecosystem = "Maven"
	EcosystemNuGet         Ecosystem = "NuGet"
	EcosystemRubyGems      Ecosystem = "RubyGems"
	EcosystemPub           Ecosystem = "Pub"
	// EcosystemContainerImage identifies container images referenced by
	// Dockerfiles and Compose files (base images, images copied from or
	// mounted during a build, and the images of Compose services). It is
	// not an OSV ecosystem: OSV publishes no advisories keyed by container
	// image name, so packages of this ecosystem have no advisory source.
	// They are reported with the Package URL type "docker".
	EcosystemContainerImage Ecosystem = "container-image"
)

// ecosystemPURLTypes maps each known ecosystem to its Package URL type.
// GitHub Actions has no dedicated PURL type in the specification; the
// "github" type (pkg:github/owner/repo@ref) is used, as other tools do.
var ecosystemPURLTypes = map[Ecosystem]string{
	EcosystemGo:             packageurl.TypeGolang,
	EcosystemNPM:            packageurl.TypeNPM,
	EcosystemPyPI:           packageurl.TypePyPi,
	EcosystemCratesIO:       packageurl.TypeCargo,
	EcosystemGitHubActions:  packageurl.TypeGithub,
	EcosystemPackagist:      packageurl.TypeComposer,
	EcosystemMaven:          packageurl.TypeMaven,
	EcosystemNuGet:          packageurl.TypeNuget,
	EcosystemRubyGems:       packageurl.TypeGem,
	EcosystemPub:            packageurl.TypePub,
	EcosystemContainerImage: packageurl.TypeDocker,
}

var purlTypeEcosystems = func() map[string]Ecosystem {
	m := make(map[string]Ecosystem, len(ecosystemPURLTypes))
	for e, t := range ecosystemPURLTypes {
		m[t] = e
	}
	return m
}()

// Known reports whether e is one of the ecosystems defined in this package.
func (e Ecosystem) Known() bool {
	_, ok := ecosystemPURLTypes[e]
	return ok
}

// PURLType returns the Package URL type used for packages of ecosystem e and
// whether e is known.
func (e Ecosystem) PURLType() (string, bool) {
	t, ok := ecosystemPURLTypes[e]
	return t, ok
}

// EcosystemForPURLType returns the ecosystem that uses the given Package URL
// type and whether such an ecosystem is known.
func EcosystemForPURLType(purlType string) (Ecosystem, bool) {
	e, ok := purlTypeEcosystems[purlType]
	return e, ok
}
