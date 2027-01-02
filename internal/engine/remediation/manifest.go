// SPDX-License-Identifier: AGPL-3.0-or-later

package remediation

import (
	"encoding/json"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/mod/modfile"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
	npmversion "github.com/ihfans/AntTechGuardian/internal/version/npm"
)

// The functions below check that the manifest next to a lockfile declares a
// package in a form that the command of the package manager keeps. The graph
// alone cannot tell: it merges all files, and it does not say which workspace
// declares a direct dependency. They return the reason against a command, or
// "" when there is none.

// packageJSON is the manifest of a JavaScript project.
const packageJSON = "package.json"

// packageJSONPin finds the field of a package.json without a lockfile that
// declares exactly the installed version of p, if changing that one place to
// target is the whole upgrade.
func packageJSONPin(fsys fs.FS, file string, p *domain.Package, target string) (group string, r NoCommand) {
	data, err := fs.ReadFile(fsys, file)
	if err != nil {
		return "", ManifestUnreadable
	}
	pkg, err := npm.ParseManifest(data)
	if err != nil {
		return "", ManifestUnreadable
	}
	for _, g := range []struct {
		name string
		deps map[string]string
	}{
		{"dependencies", pkg.Dependencies}, {"devDependencies", pkg.DevDependencies},
		{"optionalDependencies", pkg.OptionalDependencies}, {"peerDependencies", pkg.PeerDependencies},
	} {
		for name, spec := range g.deps {
			if name != p.Name {
				// The same package under another name needs the upgrade too.
				if real, _, ok, err := npm.ParseAlias(strings.TrimSpace(spec)); err != nil || ok && real == p.Name {
					return "", SpecialDeclaration
				}
				continue
			}
			if g.name == "peerDependencies" {
				// What the project asks of its users is not an upgrade, but it
				// must not exclude the new version.
				if ok, err := npmversion.Satisfies(target, spec, npmversion.Options{}); err != nil || !ok {
					return "", SpecialDeclaration
				}
				continue
			}
			exact := strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(spec), "=")), "v")
			if group != "" || exact != p.Version {
				return "", SpecialDeclaration
			}
			group = g.name
		}
	}
	if group == "" {
		return "", SpecialDeclaration // only asked of its users
	}
	return group, ""
}

// declaredManager returns the package manager that the package.json in dir, or
// the nearest one above it that names any, declares in "packageManager" or
// "devEngines"; "" when there is none or it is not clear. npmRuns is false when
// one of these files makes npm refuse to run, which it does for "devEngines"
// that name another package manager or runtime.
func declaredManager(fsys fs.FS, dir string) (m Manager, npmRuns bool) {
	npmRuns = true
	named := false
	for d := path.Clean(dir); ; d = path.Dir(d) {
		data, err := fs.ReadFile(fsys, path.Join(d, packageJSON))
		if err == nil {
			var f struct {
				PackageManager string `json:"packageManager"`
				DevEngines     struct {
					PackageManager engines `json:"packageManager"`
					Runtime        engines `json:"runtime"`
				} `json:"devEngines"`
			}
			if json.Unmarshal(data, &f) != nil {
				return "", false
			}
			pm := f.DevEngines.PackageManager
			npmRuns = npmRuns && pm.allow("npm") && f.DevEngines.Runtime.allow("node")
			if !named && (f.PackageManager != "" || len(pm) > 0) {
				named = true
				if name, version, _ := strings.Cut(f.PackageManager, "@"); name != "" {
					m = managerNamed(name, version)
				} else if len(pm) == 1 {
					m = managerNamed(pm[0].Name, pm[0].Version)
				}
			}
		} else if !missing(err) {
			return "", false
		}
		if d == "." || d == "/" {
			return m, npmRuns
		}
	}
}

// engines is a field of "devEngines": one object or a list of them.
type engines []struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// UnmarshalJSON implements [json.Unmarshaler].
func (e *engines) UnmarshalJSON(data []byte) error {
	type list engines
	if len(data) > 0 && data[0] == '{' {
		data = slices.Concat([]byte{'['}, data, []byte{']'})
	}
	return json.Unmarshal(data, (*list)(e))
}

// allow reports whether name is accepted: nothing else is asked for.
func (e engines) allow(name string) bool {
	for _, x := range e {
		if x.Name == name {
			return true
		}
	}
	return len(e) == 0
}

// managerNamed returns the package manager with a name and a version or range.
func managerNamed(name, version string) Manager {
	switch name {
	case "npm":
		return NPM
	case "pnpm":
		return PNPM
	case "bun":
		return Bun
	case "yarn":
		major, _, _ := strings.Cut(strings.TrimLeft(version, "^~=v "), ".")
		switch {
		case major == "1":
			return YarnClassic
		case len(major) == 1 && major >= "2" && major <= "9":
			return YarnBerry
		}
	}
	return ""
}

// packageJSONDeclares checks the package.json next to a lockfile, and
// whether the project has workspaces.
func packageJSONDeclares(fsys fs.FS, lock string, p *domain.Package, m Manager) (workspace bool, r NoCommand) {
	dir := path.Dir(lock)
	data, err := fs.ReadFile(fsys, path.Join(dir, packageJSON))
	if err != nil {
		return false, ManifestUnreadable
	}
	pkg, err := npm.ParseManifest(data)
	if err != nil {
		return false, ManifestUnreadable
	}
	workspace = len(pkg.Workspaces) > 0
	if m == PNPM {
		_, err := fs.Stat(fsys, path.Join(dir, "pnpm-workspace.yaml"))
		if err != nil && !missing(err) {
			return false, ManifestUnreadable
		}
		workspace = err == nil
	}
	found := false
	for _, d := range pkg.Declarations() {
		if d.Name != p.Name || d.Scope == domain.ScopePeer {
			continue
		}
		// Aliases, catalogs, workspaces, git and files.
		if strings.ContainsAny(d.Spec, ":/") {
			return workspace, SpecialDeclaration
		}
		// The installed version can belong to another dependent. Setting the
		// version here could then even be a downgrade.
		if ok, err := npmversion.Satisfies(p.Version, d.Spec, npmversion.Options{}); err != nil || !ok {
			return workspace, NotDeclared
		}
		found = true
	}
	if !found {
		return workspace, NotDeclared
	}
	return workspace, ""
}

// goDeclares checks that go.mod requires the module itself.
func goDeclares(fsys fs.FS, file string, p *domain.Package) NoCommand {
	name := path.Join(path.Dir(file), "go.mod")
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return ManifestUnreadable
	}
	f, err := modfile.Parse(name, data, nil)
	if err != nil {
		return ManifestUnreadable
	}
	for _, r := range f.Replace {
		// The scan reports the replacement, not the module it replaces.
		if r.Old.Path == p.Name || r.New.Path == p.Name {
			return Replaced
		}
	}
	for _, r := range f.Require {
		if r.Mod.Path == p.Name && r.Mod.Version == p.Version && !r.Indirect {
			return ""
		}
	}
	return NotDeclared
}

// poetryDeclares finds the dependency group of pyproject.toml that declares
// the package; the main group is "".
func poetryDeclares(fsys fs.FS, lock string, p *domain.Package) (group string, r NoCommand) {
	var f struct {
		Project struct {
			Dependencies         []string            `toml:"dependencies"`
			OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		} `toml:"project"`
		Groups map[string][]any `toml:"dependency-groups"`
		Tool   struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
				Dev          map[string]any `toml:"dev-dependencies"`
				Group        map[string]struct {
					Dependencies map[string]any `toml:"dependencies"`
				} `toml:"group"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if !readTOML(fsys, lock, "pyproject.toml", &f) {
		return "", ManifestUnreadable
	}
	// Standard metadata lists requirements as text, with extras and markers
	// that "poetry add" would drop. Only a plain name with a version is
	// known to survive.
	var groups []string
	plain := true
	text := func(group string, list []string) {
		for _, s := range list {
			name := requirementName(s)
			if domain.PackageNameKey(domain.EcosystemPyPI, name) != domain.PackageNameKey(domain.EcosystemPyPI, p.Name) {
				continue
			}
			groups = append(groups, group)
			plain = plain && !strings.ContainsAny(s, "[;@")
		}
	}
	table := func(group string, deps map[string]any) {
		if v, ok := lookupName(deps, p.Name); ok {
			groups = append(groups, group)
			_, str := v.(string)
			plain = plain && str
		}
	}
	text("", f.Project.Dependencies)
	for _, list := range f.Project.OptionalDependencies {
		n := len(groups)
		text("", list)
		plain = plain && len(groups) == n // an extra, not the main group
	}
	for g, list := range f.Groups {
		var texts []string
		for _, x := range list {
			if s, ok := x.(string); ok {
				texts = append(texts, s)
			}
		}
		text(g, texts)
	}
	table("", f.Tool.Poetry.Dependencies)
	table("dev", f.Tool.Poetry.Dev)
	for g, t := range f.Tool.Poetry.Group {
		if g == "main" {
			g = ""
		}
		table(g, t.Dependencies)
	}
	switch {
	case len(groups) == 0:
		return "", NotDeclared
	case len(groups) > 1 || !plain:
		return "", SpecialDeclaration
	case groups[0] != "" && !pypiName.MatchString(groups[0]):
		return "", UnsafeText
	}
	return groups[0], ""
}

// pipenvDeclares finds the section of the Pipfile that declares the package.
func pipenvDeclares(fsys fs.FS, lock string, p *domain.Package) (dev bool, r NoCommand) {
	var f struct {
		Packages map[string]any `toml:"packages"`
		Dev      map[string]any `toml:"dev-packages"`
	}
	if !readTOML(fsys, lock, "Pipfile", &f) {
		return false, ManifestUnreadable
	}
	v, main := lookupName(f.Packages, p.Name)
	w, dev := lookupName(f.Dev, p.Name)
	switch {
	case !main && !dev:
		return false, NotDeclared
	case main && dev:
		return false, SpecialDeclaration
	case dev:
		v = w
	}
	if _, ok := v.(string); !ok {
		return false, SpecialDeclaration
	}
	return dev, ""
}

// readTOML decodes the file name next to a lockfile into v.
func readTOML(fsys fs.FS, lock, name string, v any) bool {
	data, err := fs.ReadFile(fsys, path.Join(path.Dir(lock), name))
	if err != nil {
		return false
	}
	_, err = toml.Decode(string(data), v)
	return err == nil
}

// lookupName finds a Python package in a table by its normalized name.
func lookupName(m map[string]any, name string) (any, bool) {
	key := domain.PackageNameKey(domain.EcosystemPyPI, name)
	names := make([]string, 0, 1)
	for n := range m {
		if domain.PackageNameKey(domain.EcosystemPyPI, n) == key {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, false
	}
	return m[slices.Min(names)], true
}

// requirementName returns the name at the start of a PEP 508 requirement.
func requirementName(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' && r != '.'
	}); i >= 0 {
		s = s[:i]
	}
	return s
}
