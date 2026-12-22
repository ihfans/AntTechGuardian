// SPDX-License-Identifier: AGPL-3.0-or-later

package golang

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// File names handled by the adapter.
const (
	goModFile = "go.mod"
	goSumFile = "go.sum"
)

// MaxManifestSize is the largest go.mod or go.sum file the adapter reads.
// The scanner applies its own, usually smaller, limit as well.
const MaxManifestSize int64 = 64 << 20

// Adapter parses go.mod and go.sum files. The zero value is ready to use.
type Adapter struct{}

var _ domain.EcosystemAdapter = Adapter{}

func init() {
	scanner.Register(Adapter{})
}

// Name returns the stable adapter name used by the scanner registry.
func (Adapter) Name() string { return "gomod" }

// Ecosystem returns [domain.EcosystemGo].
func (Adapter) Ecosystem() domain.Ecosystem { return domain.EcosystemGo }

// Handles reports whether p names a go.mod or go.sum file.
func (Adapter) Handles(p string) bool {
	base := path.Base(p)
	return base == goModFile || base == goSumFile
}

// Parse parses the go.mod or go.sum file at p.
func (Adapter) Parse(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch path.Base(p) {
	case goModFile:
		return parseGoModFile(ctx, fsys, p)
	case goSumFile:
		return parseGoSumFile(ctx, fsys, p)
	}
	return nil, fmt.Errorf("%s: not a go.mod or go.sum file", p)
}

// readLimited reads the file at p, failing if it is larger than limit.
func readLimited(fsys fs.FS, p string, limit int64) ([]byte, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > limit {
		return nil, fmt.Errorf("%s: file is %d bytes, larger than the limit of %d bytes", p, info.Size(), limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: file is larger than the limit of %d bytes", p, limit)
	}
	return data, nil
}

// siblingPath returns the path of the file called name in the directory
// of p.
func siblingPath(p, name string) string {
	dir := path.Dir(p)
	if dir == "." {
		return name
	}
	return dir + "/" + name
}

// exists reports whether p exists in fsys. Errors other than "not exist"
// are returned, so an unreadable file is never mistaken for a missing one.
func exists(fsys fs.FS, p string) (bool, error) {
	_, err := fs.Stat(fsys, p)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// PURL returns the canonical Package URL of a Go module version. The
// namespace is the module path up to the last slash and the name is the
// last path element.
func PURL(modulePath, version string) (string, error) {
	if modulePath == "" || version == "" {
		return "", errors.New("module path and version are required")
	}
	ns, name := "", modulePath
	if i := strings.LastIndexByte(modulePath, '/'); i >= 0 {
		ns, name = modulePath[:i], modulePath[i+1:]
	}
	p := packageurl.NewPackageURL(packageurl.TypeGolang, ns, name, version, nil, "")
	if err := p.Normalize(); err != nil {
		return "", fmt.Errorf("module %s@%s: %w", modulePath, version, err)
	}
	return p.ToString(), nil
}

// newPackage builds a validated Go package.
func newPackage(modulePath, version string, scope domain.Scope, rel domain.Relationship, loc domain.Location) (*domain.Package, error) {
	purl, err := PURL(modulePath, version)
	if err != nil {
		return nil, err
	}
	return domain.NewPackage(purl, modulePath, scope, rel, loc)
}
