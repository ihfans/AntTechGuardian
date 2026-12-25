// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

func init() {
	scanner.Register(Adapter{})
}

// maxFileSize bounds the files the adapter reads. Dockerfiles and Compose
// files are small; the bound leaves room for long here-documents.
const maxFileSize = 8 << 20

// Adapter reads the container image references of Dockerfiles,
// Containerfiles and Compose files. The zero value is ready to use.
type Adapter struct{}

var _ domain.EcosystemAdapter = Adapter{}

// Name implements the scanner's Namer interface.
func (Adapter) Name() string { return "docker" }

// Ecosystem implements [domain.EcosystemAdapter].
func (Adapter) Ecosystem() domain.Ecosystem { return domain.EcosystemContainerImage }

// Handles implements [domain.EcosystemAdapter]. The file names are the
// container image formats the scanner recognizes, so that every file it
// classifies as one is parsed and none is reported as unsupported.
func (Adapter) Handles(p string) bool {
	f, ok := scanner.Classify(p)
	return ok && f.Ecosystem == domain.EcosystemContainerImage
}

// isCompose reports whether base names a Compose file:
// "docker-compose*.yml", "docker-compose*.yaml", "compose.yml",
// "compose.yaml", "compose.*.yml" and "compose.*.yaml".
func isCompose(base string) bool {
	for _, ext := range []string{".yml", ".yaml"} {
		stem, ok := strings.CutSuffix(base, ext)
		if ok && (strings.HasPrefix(stem, "docker-compose") || stem == "compose" || strings.HasPrefix(stem, "compose.")) {
			return true
		}
	}
	return false
}

// Parse implements [domain.EcosystemAdapter].
func (Adapter) Parse(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := fs.Stat(fsys, p)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxFileSize {
		return nil, fmt.Errorf("file is larger than %d MiB", maxFileSize>>20)
	}
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("file is larger than %d MiB", maxFileSize>>20)
	}
	var uses []imageUse
	if isCompose(path.Base(p)) {
		uses, err = parseCompose(ctx, data)
	} else {
		uses, err = parseDockerfile(ctx, data)
	}
	if err != nil {
		return nil, err
	}
	res, err := buildResult(p, uses)
	if err != nil || isCompose(path.Base(p)) {
		return res, err
	}
	return res, addInstalls(ctx, fsys, p, data, res)
}

func containsUnknown(s string) bool { return strings.Contains(s, unknownMark) }

// buildResult turns image references into packages and, for references
// that the file does not determine, unresolved requirements.
//
// Every image is a direct dependency of the project. A reference with a
// digest identifies the image content; the digest is the version and the
// integrity value. A reference without a digest is identified by its tag.
// A reference with neither a digest nor a tag means "latest", and
// "latest" names no particular release, so such a package is marked
// unresolved.
func buildResult(p string, uses []imageUse) (*domain.ParseResult, error) {
	g := domain.NewDependencyGraph()
	res := &domain.ParseResult{Graph: g}
	for _, u := range uses {
		loc := domain.Location{Path: p, Line: u.line}
		if containsUnknown(u.expanded) {
			res.Requirements = append(res.Requirements, unresolvedRequirement(u, loc))
			continue
		}
		pkg, err := ImagePackage(u.expanded, u.scope, loc)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", u.line, err)
		}
		if _, err := g.AddPackage(pkg); err != nil {
			return nil, fmt.Errorf("line %d: image %s: %w", u.line, pkg.Resolved, err)
		}
	}
	return res, nil
}

// ImagePackage returns the package of an image reference such as
// "alpine:3.20" or "ghcr.io/owner/app@sha256:...", as a direct dependency.
// Other adapters use it for the images their files name. The reference must
// not contain variables.
func ImagePackage(reference string, scope domain.Scope, loc domain.Location) (*domain.Package, error) {
	ref, err := parseReference(reference)
	if err != nil {
		return nil, err
	}
	pkg := &domain.Package{
		PURL:         ref.PURL(),
		Ecosystem:    domain.EcosystemContainerImage,
		Name:         ref.Name(),
		Version:      ref.Version(),
		Scope:        scope,
		Relationship: domain.RelationshipDirect,
		Locations:    []domain.Location{loc},
		Resolved:     ref.String(),
		Integrity:    ref.Digest,
		Unresolved:   ref.Floating(),
	}
	if err := pkg.Validate(); err != nil {
		return nil, fmt.Errorf("image %s: %w", ref, err)
	}
	return pkg, nil
}

// UnknownPart stands for a part of a reference that a file does not
// determine, see [UnresolvedImage]. Input containing the byte is not a text
// file.
const UnknownPart = "\x00"

// UnresolvedImage describes an image reference that depends on values from
// outside the file. raw is the reference as written, masked the same with
// [UnknownPart] for everything that is not known. Other adapters use it for
// the variables of their formats.
func UnresolvedImage(raw, masked string, scope domain.Scope, loc domain.Location) domain.Requirement {
	return unresolvedRequirement(imageUse{raw: raw, expanded: masked, scope: scope}, loc)
}

// unresolvedRequirement describes a reference that depends on a value the
// file does not give (a build argument without a default, an environment
// variable). When the image name is known and only the tag or digest is
// not, the name is the normalized image name and the specifier the
// reference as written; otherwise the name is the reference as written.
func unresolvedRequirement(u imageUse, loc domain.Location) domain.Requirement {
	name, spec := u.raw, ""
	if n, ok := knownName(u.expanded); ok {
		name, spec = n, u.raw
	}
	return domain.Requirement{
		Ecosystem: domain.EcosystemContainerImage,
		Name:      name,
		Specifier: spec,
		Kind:      domain.RequirementRegistry,
		Scope:     u.scope,
		Location:  loc,
	}
}

// knownName returns the normalized image name of an expanded reference
// whose unknown parts are all in the tag or digest.
func knownName(expanded string) (string, bool) {
	name := expanded
	if i := strings.IndexByte(name, '@'); i >= 0 {
		name = name[:i]
	}
	if i := strings.LastIndexByte(name, ':'); i >= 0 && !strings.Contains(name[i+1:], "/") {
		name = name[:i]
	}
	if name == "" || containsUnknown(name) {
		return "", false
	}
	ref, err := parseReference(name)
	if err != nil {
		return "", false
	}
	return ref.Name(), true
}
