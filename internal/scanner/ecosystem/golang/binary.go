// SPDX-License-Identifier: AGPL-3.0-or-later

package golang

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"runtime/debug"
	"strings"

	"golang.org/x/mod/modfile"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	goversion "github.com/ihfans/AntTechGuardian/internal/version/golang"
)

// MaxBinarySize is the largest executable [ParseBinary] reads.
const MaxBinarySize int64 = 512 << 20

// StdlibName is the package name under which the Go standard library of an
// executable is reported, as in the Go vulnerability database.
const StdlibName = "stdlib"

// ErrNotGoBinary is returned by [ParseBinary] for files that are not Go
// executables: other files, executables without Go build information, and
// executables of a format [debug/buildinfo] does not read.
var ErrNotGoBinary = errors.New("not a Go executable")

// magicLen is the number of leading bytes [IsExecutable] needs.
const magicLen = 4

// IsExecutable reports whether header, the first bytes of a file, starts
// with the magic number of an executable format that can carry Go build
// information: ELF, PE, Mach-O (also universal), XCOFF or Plan 9 a.out.
// It only looks at the bytes; a true result does not mean the file is a
// valid or a Go executable.
func IsExecutable(header []byte) bool {
	if len(header) < 2 {
		return false
	}
	switch {
	case bytes.HasPrefix(header, []byte("\x7fELF")),
		bytes.HasPrefix(header, []byte("MZ")),
		bytes.HasPrefix(header, []byte{0x01, 0xDF}), // XCOFF 32-bit
		bytes.HasPrefix(header, []byte{0x01, 0xF7}): // XCOFF 64-bit
		return true
	}
	if len(header) < magicLen {
		return false
	}
	switch binary.BigEndian.Uint32(header) {
	case 0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE, // Mach-O
		0xCAFEBABE, 0xCAFEBABF, // Mach-O universal (CAFEBABE is also a Java class file)
		0x000001EB, 0x00008A97, 0x00000647: // Plan 9 a.out: 386, amd64, arm
		return true
	}
	return false
}

// readerAtFile is an [fs.File] that supports random access, such as
// *os.File.
type readerAtFile interface {
	fs.File
	io.ReaderAt
}

// ParseBinary reads the Go build information embedded in the executable at
// p without executing it. It returns an error wrapping [ErrNotGoBinary]
// when the file is not a Go executable. Files larger than [MaxBinarySize]
// are rejected.
//
// The graph holds the dependencies with the module version that was built
// (after replacements; modules replaced by a local directory are left out
// because they have no version), the main module as the root when it has a
// version, and the Go standard library as [StdlibName] when the toolchain
// is a release. All packages are production dependencies: they are linked
// into the executable. The build information does not say which modules
// are direct dependencies, so dependencies have an unknown relationship.
func ParseBinary(ctx context.Context, fsys fs.FS, p string) (res *domain.ParseResult, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", p)
	}
	size := info.Size()
	if size > MaxBinarySize {
		return nil, fmt.Errorf("%s: file is %d bytes, larger than the limit of %d bytes", p, size, MaxBinarySize)
	}
	var r io.ReaderAt
	if ra, ok := f.(readerAtFile); ok {
		r = io.NewSectionReader(ra, 0, size)
	} else {
		data, err := io.ReadAll(io.LimitReader(f, MaxBinarySize+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > MaxBinarySize {
			return nil, fmt.Errorf("%s: file is larger than the limit of %d bytes", p, MaxBinarySize)
		}
		r = bytes.NewReader(data)
	}
	header := make([]byte, magicLen)
	if n, _ := r.ReadAt(header, 0); !IsExecutable(header[:n]) {
		return nil, fmt.Errorf("%s: %w: no executable magic number", p, ErrNotGoBinary)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bi, err := readBuildInfo(r)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %w", p, ErrNotGoBinary, err)
	}
	return binaryGraph(p, bi)
}

// readBuildInfo calls [buildinfo.Read] and turns a panic of the format
// parsers on malformed input into an error.
func readBuildInfo(r io.ReaderAt) (bi *debug.BuildInfo, err error) {
	defer func() {
		if v := recover(); v != nil {
			bi, err = nil, fmt.Errorf("malformed executable: %v", v)
		}
	}()
	return buildinfo.Read(r)
}

// binaryGraph converts build information into a dependency graph.
func binaryGraph(p string, bi *debug.BuildInfo) (*domain.ParseResult, error) {
	g := domain.NewDependencyGraph()
	loc := domain.Location{Path: p}
	// The main module of a build from a source tree has the version
	// "(devel)", or since Go 1.24 a version derived from version control
	// that may carry "+dirty"; neither identifies a published version.
	if v := bi.Main.Version; v != "" && bi.Main.Path != "" && validModuleVersion(v) {
		if err := addModule(g, p, bi.Main.Path, v, domain.RelationshipDirect, true); err != nil {
			return nil, fmt.Errorf("main module: %w", err)
		}
	}
	for _, dep := range bi.Deps {
		if dep == nil {
			continue
		}
		mod := dep
		if dep.Replace != nil {
			if dep.Replace.Version == "" || dep.Replace.Version == "(devel)" || modfile.IsDirectoryPath(dep.Replace.Path) {
				continue // replaced by a local directory
			}
			mod = dep.Replace
		}
		if err := addModule(g, p, mod.Path, mod.Version, domain.RelationshipUnknown, false); err != nil {
			return nil, err
		}
	}
	if v, ok, err := stdlibVersion(bi.GoVersion); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	} else if ok {
		purl, err := PURL(StdlibName, v)
		if err != nil {
			return nil, err
		}
		pkg, err := domain.NewPackage(purl, StdlibName, domain.ScopeProd, domain.RelationshipUnknown, loc)
		if err != nil {
			return nil, err
		}
		if _, err := g.AddPackage(pkg); err != nil {
			return nil, err
		}
	}
	return &domain.ParseResult{Graph: g}, nil
}

// validModuleVersion reports whether v is a canonical module version.
func validModuleVersion(v string) bool {
	canon, err := goversion.Canonical(v)
	return err == nil && canon == v
}

func addModule(g *domain.DependencyGraph, p, modPath, version string, rel domain.Relationship, root bool) error {
	if !validModuleVersion(version) {
		return fmt.Errorf("%s: module %s has invalid version %q", p, modPath, version)
	}
	pkg, err := newPackage(modPath, version, domain.ScopeProd, rel, domain.Location{Path: p})
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	key, err := g.AddPackage(pkg)
	if err != nil {
		return err
	}
	if root {
		return g.AddRoot(key)
	}
	return nil
}

// stdlibVersion converts the toolchain version recorded in an executable,
// such as "go1.22.1" or "go1.22.1 X:boringcrypto", to a semantic version.
// Development toolchains ("devel ...") have no release version and are
// reported as not ok, without an error.
func stdlibVersion(goVersion string) (string, bool, error) {
	if goVersion == "" || strings.HasPrefix(goVersion, "devel") {
		return "", false, nil
	}
	tag, _, _ := strings.Cut(goVersion, " ")
	v, err := goversion.ToolchainToSemver(tag)
	if err != nil {
		return "", false, fmt.Errorf("toolchain version: %w", err)
	}
	return v, true, nil
}
