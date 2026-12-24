// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/docker"
)

func init() {
	scanner.Register(Adapter{})
}

// maxFileSize bounds the files the adapter reads. GitHub refuses workflows
// long before this size.
const maxFileSize = 8 << 20

// Adapter reads the actions and reusable workflows that workflow files and
// composite actions use. The zero value is ready to use.
type Adapter struct{}

var _ domain.EcosystemAdapter = Adapter{}

// Name implements the scanner's Namer interface.
func (Adapter) Name() string { return "github-actions" }

// Ecosystem implements [domain.EcosystemAdapter].
func (Adapter) Ecosystem() domain.Ecosystem { return domain.EcosystemGitHubActions }

// Handles implements [domain.EcosystemAdapter].
func (Adapter) Handles(p string) bool {
	f, ok := scanner.Classify(p)
	return ok && f.Ecosystem == domain.EcosystemGitHubActions
}

// isWorkflow reports whether p, a path the adapter handles, is a workflow
// and not an action. A workflow can be named action.yml.
func isWorkflow(p string) bool {
	dir := path.Dir(p)
	return dir == workflowDir || strings.HasSuffix(dir, "/"+workflowDir)
}

const workflowDir = ".github/workflows"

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
	parse := parseAction
	if isWorkflow(p) {
		parse = parseWorkflow
	}
	uses, err := parse(ctx, data)
	if err != nil {
		return nil, err
	}
	return buildResult(fsys, p, uses)
}

// buildResult turns the references of the file p into packages. Everything
// a file uses is a direct dependency. The scope is unknown, which counts as
// production: a workflow does not say whether it tests or publishes, and
// both run with the credentials of the repository.
func buildResult(fsys fs.FS, p string, uses []use) (*domain.ParseResult, error) {
	g := domain.NewDependencyGraph()
	res := &domain.ParseResult{Graph: g}
	for _, u := range uses {
		loc := domain.Location{Path: p, Line: u.line}
		var pkg *domain.Package
		var err error
		switch u.ref.Kind {
		case referenceLocal:
			if !localExists(fsys, p, u) {
				res.Requirements = append(res.Requirements, domain.Requirement{
					Ecosystem: domain.EcosystemGitHubActions,
					Kind:      domain.RequirementPath,
					Source:    u.raw,
					Location:  loc,
				})
			}
			continue
		case referenceImage:
			pkg, err = docker.ImagePackage(u.ref.Image, domain.ScopeUnknown, loc)
		default:
			pkg, err = repositoryPackage(u, loc)
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: uses %q: %w", u.line, u.raw, err)
		}
		if _, err := g.AddPackage(pkg); err != nil {
			return nil, fmt.Errorf("line %d: uses %q: %w", u.line, u.raw, err)
		}
	}
	return res, nil
}

func repositoryPackage(u use, loc domain.Location) (*domain.Package, error) {
	purl, err := u.ref.PURL()
	if err != nil {
		return nil, err
	}
	o := domain.Origin{Location: loc, Resolved: u.ref.String(), VCS: true}
	switch domain.ClassifyGitRef(u.ref.Ref) {
	case domain.GitRefCommit, domain.GitRefPossibleShortCommit:
		o.VersionComment = versionComment(u.comment)
	}
	return &domain.Package{
		PURL:         purl,
		Ecosystem:    domain.EcosystemGitHubActions,
		Name:         u.ref.Name(),
		Version:      u.ref.Ref,
		Relationship: domain.RelationshipDirect,
		Locations:    []domain.Location{loc},
		Resolved:     o.Resolved,
		Unresolved:   !u.ref.fixed(),
		Origins:      []domain.Origin{o},
	}, nil
}

// localExists reports whether the target of a local reference is among the
// scanned files, where it is first-party code that is scanned on its own.
// It may be missing because the workflow checks out another repository into
// its workspace, or because only a part of the repository is scanned.
//
// Local paths start at the root of the repository. That is the directory
// above .github/workflows for a workflow; for an action it can be any
// directory above it.
func localExists(fsys fs.FS, file string, u use) bool {
	rel := path.Clean("./" + u.ref.Local)
	if rel == ".." || strings.HasPrefix(rel, "../") {
		return false
	}
	names := []string{path.Join(rel, "action.yml"), path.Join(rel, "action.yaml"), path.Join(rel, "Dockerfile")}
	if u.job {
		names = []string{rel}
	}
	exists := func(root string) bool {
		for _, n := range names {
			if info, err := fs.Stat(fsys, path.Join(root, n)); err == nil && info.Mode().IsRegular() {
				return true
			}
		}
		return false
	}
	dir := path.Dir(file)
	if isWorkflow(file) {
		return exists(path.Dir(path.Dir(dir)))
	}
	for ; ; dir = path.Dir(dir) {
		if exists(dir) {
			return true
		}
		if dir == "." {
			return false
		}
	}
}
