// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"context"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/pipinstall"
)

// Directories of a runner. Their real names do not matter.
const (
	workspace = "/github/workspace"
	actionDir = "/github/action"
)

const (
	// maxEnvValue bounds the values of variables that are read.
	maxEnvValue = 4 << 10
	// maxEnvDepth bounds variables that are made of others.
	maxEnvDepth = 4
)

// checkedOut is a directory of the workspace with the files of a repository.
type checkedOut struct {
	dir string // absolute
	own bool
}

// addInstalls adds the requirements files that the steps of f hand to pip,
// uv and pip-sync.
func addInstalls(ctx context.Context, fsys fs.FS, f *File, res *domain.ParseResult) error {
	found := pipinstall.NewCollector(fsys, res)
	for _, j := range f.Jobs {
		if err := ctx.Err(); err != nil {
			return err
		}
		var repos []checkedOut
		for _, s := range j.Steps {
			if s.Run.Text == "" {
				if c, ok := checkoutOf(s); ok {
					repos = append(repos, c)
				}
				continue
			}
			if !strings.Contains(strings.ToLower(s.Run.Text), "pip") {
				continue
			}
			env := installEnv{s.Env, j.Env, f.Env}
			expr := func(e string) string { return env.expression(e, 0) }
			dir := workspace
			for _, d := range []string{s.WorkingDirectory, j.WorkingDirectory, f.WorkingDirectory} {
				if d != "" {
					dir = pipinstall.Join(workspace, evaluate(d, expr))
					break
				}
			}
			for _, in := range pipinstall.Installs(s.Run.Text, pipinstall.Env{Dir: dir, Var: func(n string) (string, bool) { return env.value(n, 0) }, Expr: expr}) {
				found.Add(in, func(ref pipinstall.Ref) (domain.Location, []string, bool) {
					var paths []string
					known := true
					for _, p := range ref.Paths {
						if strings.Contains(p, pipinstall.Unknown) {
							known = false
							continue
						}
						paths = append(paths, installPaths(f, p, repos)...)
					}
					return domain.Location{Path: f.Path, Line: s.Run.LineAt(ref.Offset)}, paths, known
				})
			}
		}
	}
	return nil
}

// installEnv has the "env" keys that apply to a step, the innermost first.
type installEnv []map[string]Value

// value returns the value of a variable. The value of an inner one can use
// those of the outer ones.
func (env installEnv) value(name string, depth int) (string, bool) {
	for i, m := range env {
		v, ok := m[name]
		if !ok {
			continue
		}
		if len(v.Text) > maxEnvValue || depth > maxEnvDepth {
			return pipinstall.Unknown, true
		}
		return evaluate(v.Text, func(e string) string { return env[i+1:].expression(e, depth+1) }), true
	}
	switch name {
	case "GITHUB_WORKSPACE":
		return workspace, true
	case "GITHUB_ACTION_PATH":
		return actionDir, true
	}
	return "", false
}

var expressionRe = regexp.MustCompile(`\$\{\{(.*?)\}\}`)

func evaluate(s string, expr func(string) string) string {
	return expressionRe.ReplaceAllStringFunc(s, func(m string) string { return expr(strings.TrimSpace(m[3 : len(m)-2])) })
}

// expression returns the value of the few expressions that name a directory
// or a variable of the file.
func (env installEnv) expression(e string, depth int) string {
	switch strings.ToLower(e) {
	case "github.workspace":
		return workspace
	case "github.action_path":
		return actionDir
	}
	if name, ok := strings.CutPrefix(e, "env."); ok {
		if v, ok := env.value(name, depth); ok {
			return v
		}
	}
	return pipinstall.Unknown
}

// checkoutOf returns what a step of actions/checkout puts in the workspace.
func checkoutOf(s *Step) (checkedOut, bool) {
	if !strings.HasPrefix(strings.ToLower(s.Uses.Text), "actions/checkout@") {
		return checkedOut{}, false
	}
	repo := s.With["repository"].Text
	// An expression often stands for the repository itself or a fork of it.
	own := repo == "" || strings.Contains(repo, "${{")
	return checkedOut{dir: pipinstall.Join(workspace, s.With["path"].Text), own: own}, true
}

// installPaths returns where the file p of a runner is in the scanned files.
func installPaths(f *File, p string, repos []checkedOut) []string {
	if rel, ok := strings.CutPrefix(p, actionDir+"/"); ok {
		if f.Workflow {
			return nil
		}
		return []string{path.Join(path.Dir(f.Path), rel)}
	}
	// The files belong to the innermost repository around them.
	at := checkedOut{dir: workspace, own: true}
	for _, r := range repos {
		if len(r.dir) >= len(at.dir) && strings.HasPrefix(p, r.dir+"/") {
			at = r
		}
	}
	rel, ok := strings.CutPrefix(p, at.dir+"/")
	if !ok || !at.own {
		return nil
	}
	var out []string
	for _, root := range repositoryRoots(f) {
		out = append(out, path.Join(root, rel))
	}
	return out
}

// repositoryRoots returns the directories that can be the root of the
// repository with the file f, see [localExists].
func repositoryRoots(f *File) []string {
	if i := strings.LastIndex("/"+f.Path, "/.github/"); i >= 0 {
		return []string{path.Clean("./" + strings.TrimSuffix(f.Path[:i], "/"))}
	}
	var out []string
	for dir := path.Dir(f.Path); ; dir = path.Dir(dir) {
		out = append(out, dir)
		if dir == "." {
			return out
		}
	}
}
