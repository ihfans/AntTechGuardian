// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scannertest provides a configurable fake ecosystem adapter for
// tests of the scanner and of commands built on it. It is not a real
// adapter and must never be registered outside tests.
package scannertest

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Adapter is a fake [domain.EcosystemAdapter].
//
// By default it handles files whose base name equals Base and parses them
// as a list of "name@version" lines: every listed package becomes a direct
// dependency located at the file. A line "panic" makes Parse panic and a
// line "error" makes it fail, which lets tests exercise both paths with
// plain fixture files.
type Adapter struct {
	// AdapterName is returned by Name; it orders adapters of one ecosystem.
	AdapterName string
	// Eco is the ecosystem; empty means npm.
	Eco domain.Ecosystem
	// Base is the base name of the handled files.
	Base string
	// ParseFunc, when set, replaces the default parsing.
	ParseFunc func(ctx context.Context, fsys fs.FS, path string) (*domain.ParseResult, error)
	// HandlesFunc, when set, replaces the default Handles.
	HandlesFunc func(path string) bool
}

// Name implements the scanner's Namer interface.
func (a *Adapter) Name() string { return a.AdapterName }

// Ecosystem implements [domain.EcosystemAdapter].
func (a *Adapter) Ecosystem() domain.Ecosystem {
	if a.Eco == "" {
		return domain.EcosystemNPM
	}
	return a.Eco
}

// Handles implements [domain.EcosystemAdapter].
func (a *Adapter) Handles(p string) bool {
	if a.HandlesFunc != nil {
		return a.HandlesFunc(p)
	}
	return path.Base(p) == a.Base
}

// Parse implements [domain.EcosystemAdapter].
func (a *Adapter) Parse(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	if a.ParseFunc != nil {
		return a.ParseFunc(ctx, fsys, p)
	}
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	g := domain.NewDependencyGraph()
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		switch line {
		case "":
			continue
		case "panic":
			panic("fake adapter panic")
		case "error":
			return nil, fmt.Errorf("%s: fake parse error", p)
		}
		name, version, ok := strings.Cut(line, "@")
		if !ok {
			return nil, fmt.Errorf("%s: invalid line %q", p, line)
		}
		purl, err := domain.ParsePURL("pkg:npm/" + name + "@" + version)
		if err != nil {
			return nil, err
		}
		key, err := g.AddPackage(&domain.Package{
			PURL:         purl,
			Ecosystem:    a.Ecosystem(),
			Name:         name,
			Version:      version,
			Scope:        domain.ScopeProd,
			Relationship: domain.RelationshipDirect,
			Locations:    []domain.Location{{Path: p}},
		})
		if err != nil {
			return nil, err
		}
		if err := g.AddRoot(key); err != nil {
			return nil, err
		}
	}
	return &domain.ParseResult{Graph: g}, nil
}
