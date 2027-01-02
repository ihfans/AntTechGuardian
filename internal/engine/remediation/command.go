// SPDX-License-Identifier: AGPL-3.0-or-later

package remediation

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

// Manager is a package manager.
type Manager string

// Managers.
const (
	NPM         Manager = "npm"
	PNPM        Manager = "pnpm"
	YarnClassic Manager = "yarn-classic"
	YarnBerry   Manager = "yarn"
	Bun         Manager = "bun"
	Pip         Manager = "pip"
	Poetry      Manager = "poetry"
	UV          Manager = "uv"
	Pipenv      Manager = "pipenv"
	Go          Manager = "go"
	Cargo       Manager = "cargo"
)

// NoCommand says why an advice with a target has no command.
type NoCommand string

// Reasons.
const (
	// Transitive: another dependency brings the package in.
	Transitive NoCommand = "transitive"
	// RelationshipUnknown: the file does not say whether the project itself
	// declares the package.
	RelationshipUnknown NoCommand = "relationship_unknown"
	// NotDeclared: the manifest next to the lockfile does not declare the
	// installed version, for example because a workspace member does.
	NotDeclared NoCommand = "not_declared"
	// SpecialDeclaration: the manifest declares the package in a form that
	// the command would replace: an alias, a catalog entry, a table with
	// extras, several groups.
	SpecialDeclaration NoCommand = "special_declaration"
	// SeveralVersions: the file has several versions of the package, and the
	// command would change all of them.
	SeveralVersions NoCommand = "several_versions"
	// Replaced: go.mod replaces the module.
	Replaced NoCommand = "replaced"
	// Overridden: an override of the project or its workspace sets the version
	// too, so a new version in the manifest alone would not be installed.
	Overridden NoCommand = "overridden"
	// ManifestUnreadable: the manifest is missing or cannot be read.
	ManifestUnreadable NoCommand = "manifest_unreadable"
	// EditManifest: there is no lockfile, only a manifest to edit, and no
	// command is known that would do it.
	EditManifest NoCommand = "edit_manifest"
	// EditReference: the version is a git ref in a workflow.
	EditReference NoCommand = "edit_reference"
	// UpgradeGo: the package is part of the Go release.
	UpgradeGo NoCommand = "upgrade_go"
	// NotARelease: the package comes from git, a URL or a path.
	NotARelease NoCommand = "not_a_registry_release"
	// UnsafeText: the name or a version has characters that are not used in
	// commands, because a shell or the package manager could read them as
	// something else.
	UnsafeText NoCommand = "unsafe_text"
	// UnsupportedManager: no command is known for the file.
	UnsupportedManager NoCommand = "unsupported_manager"
)

// Note is something to know before running the command.
type Note string

// Notes.
const (
	// NoteLockOnly: only the manifest and lockfile change.
	NoteLockOnly Note = "lock_only"
	// NoteConstraint: the command changes nothing when the manifest does
	// not allow the version.
	NoteConstraint Note = "constraint"
	// NoteEditPin: the pin in the requirements file must be changed by hand.
	NoteEditPin Note = "edit_pin"
	// NoteMayBuild: the manager can run the build script of a package
	// without a wheel to read its dependencies, and has no option that
	// prevents it.
	NoteMayBuild Note = "may_build"
	// NoteWorkspaces: the command changes the root of the project only;
	// workspace members can declare the package too.
	NoteWorkspaces Note = "workspaces"
	// NoteManifestOnly: the command changes the version in the manifest and
	// installs nothing.
	NoteManifestOnly Note = "manifest_only"
)

// SetCommand sets the package manager and the command that upgrades the
// package to the target, or the reason why there is none. fsys is the scan
// root and g the graph of the scan.
//
// Names and versions come from files and advisories that anyone may have
// written. They are only used when they consist of characters that have no
// special meaning to a shell or to the package manager (see [safeName] and
// [safeVersion]); they are never escaped. A command is only given for a
// package that the project itself declares, as far as the file of the advice
// shows (another file of the scan may differ), and
// always keeps the install scripts of packages from running where the
// package manager has such an option.
func (a *Advice) SetCommand(fsys fs.FS, g *graph.Graph) {
	a.Command, a.Notes, a.NoCommand, a.IntroducedBy = "", nil, "", nil
	a.Relationship = g.FileRelationship(a.Package.Key(), a.Location.Path)
	file := path.Base(a.Location.Path)
	a.Manager = managerOf(a.Package.Ecosystem, file)
	if a.Manager == YarnBerry {
		if data, err := fs.ReadFile(fsys, a.Location.Path); err == nil && !bytes.Contains(data, []byte("__metadata:")) {
			a.Manager = YarnClassic
		}
	}
	if a.Package.Ecosystem == domain.EcosystemNPM && file == packageJSON {
		a.Manager, _ = declaredManager(fsys, path.Dir(a.Location.Path))
	}
	if a.Target != "" {
		a.Command, a.Notes, a.NoCommand = a.command(fsys, g, file)
	}
	if a.Relationship == domain.RelationshipTransitive || a.NoCommand == NotDeclared {
		a.IntroducedBy = introducers(g, a.Package.Key(), a.Location.Path)
	}
}

func managerOf(eco domain.Ecosystem, file string) Manager {
	switch file {
	case "package-lock.json", "npm-shrinkwrap.json":
		return NPM
	case "pnpm-lock.yaml":
		return PNPM
	case "yarn.lock":
		return YarnBerry
	case "bun.lock":
		return Bun
	case "poetry.lock":
		return Poetry
	case "uv.lock":
		return UV
	case "Pipfile.lock", "Pipfile":
		return Pipenv
	case "go.mod", "go.sum":
		return Go
	case "Cargo.lock", "Cargo.toml":
		return Cargo
	}
	if eco != domain.EcosystemPyPI || domain.IsPylock(file) {
		return "" // several tools write a pylock.toml
	}
	switch file {
	case "pdm.lock", "pyproject.toml", "setup.cfg", "setup.py", "hatch.toml", "pixi.toml", "pixi.lock", "uv.toml", "tox.ini", "tox.toml":
		return ""
	}
	return Pip // requirements files can include files of any name
}

func (a *Advice) command(fsys fs.FS, g *graph.Graph, file string) (string, []Note, NoCommand) {
	p := &a.Package
	// A package.json has packages of its own only without a lockfile.
	manifestOnly := p.Ecosystem == domain.EcosystemNPM && file == packageJSON
	none := func(r NoCommand) (string, []Note, NoCommand) { return "", nil, r }
	switch {
	case p.Ecosystem == domain.EcosystemGitHubActions:
		return none(EditReference)
	case p.Ecosystem == domain.EcosystemGo && goRelease(p.Name):
		return none(UpgradeGo)
	case a.Age.Status == cooldown.NotApplicable || fromElsewhere(p):
		return none(NotARelease)
	case a.Relationship == domain.RelationshipTransitive:
		return none(Transitive)
	case a.Manager == "" && !manifestOnly:
		return none(UnsupportedManager)
	case a.Relationship != domain.RelationshipDirect:
		return none(RelationshipUnknown)
	case !safeName(p.Ecosystem, p.Name) || !safeVersion(p.Ecosystem, p.Version) || !safeVersion(p.Ecosystem, a.Target):
		return none(UnsafeText)
	case file == "Pipfile" || file == "Cargo.toml":
		return none(EditManifest)
	case manifestOnly:
		return packageJSONCommand(fsys, a.Location.Path, p, a.Target)
	}

	at, eq := p.Name+"@"+a.Target, p.Name+"=="+a.Target
	switch a.Manager {
	case NPM, YarnClassic, Bun, PNPM, YarnBerry:
		return a.javaScriptCommand(fsys, g, at)
	case Go:
		if r := goDeclares(fsys, a.Location.Path, p); r != "" {
			return none(r)
		}
		return shell("go", "get", at), nil, ""
	case Cargo:
		// The installed version selects one of several versions.
		return shell("cargo", "update", p.Name+"@"+p.Version, "--precise", a.Target), []Note{NoteLockOnly, NoteConstraint}, ""
	}
	if severalVersions(g, p, a.Location.Path, false) {
		return none(SeveralVersions)
	}
	switch a.Manager {
	case UV:
		return shell("uv", "lock", "--upgrade-package", eq, "--no-build"), []Note{NoteLockOnly, NoteConstraint}, ""
	case Poetry:
		group, r := poetryDeclares(fsys, a.Location.Path, p)
		if r != "" {
			return none(r)
		}
		args := []string{"poetry", "add", eq, "--lock"}
		if group != "" {
			args = append(args, "--group", group)
		}
		return shell(args...), []Note{NoteLockOnly, NoteMayBuild}, ""
	case Pipenv:
		dev, r := pipenvDeclares(fsys, a.Location.Path, p)
		if r != "" {
			return none(r)
		}
		args := []string{"pipenv", "upgrade", eq}
		if dev {
			args = append(args, "--dev")
		}
		return shell(args...), []Note{NoteLockOnly, NoteMayBuild}, ""
	case Pip:
		return shell("pip", "install", "--only-binary", ":all:", eq), []Note{NoteEditPin}, ""
	}
	return none(UnsupportedManager)
}

func (a *Advice) javaScriptCommand(fsys fs.FS, g *graph.Graph, at string) (string, []Note, NoCommand) {
	workspace, r := packageJSONDeclares(fsys, a.Location.Path, &a.Package, a.Manager)
	everywhere := a.Manager == YarnBerry || a.Manager == PNPM && workspace
	if r == NotDeclared && workspace && everywhere {
		// These two upgrade the package in every workspace that declares
		// it, and refuse a package that none declares.
		r = ""
	}
	if r != "" {
		return "", nil, r
	}
	if everywhere && severalVersions(g, &a.Package, a.Location.Path, true) {
		return "", nil, SeveralVersions
	}
	var notes []Note
	if workspace && !everywhere {
		notes = []Note{NoteWorkspaces}
	}
	switch a.Manager {
	case NPM:
		return shell("npm", "install", at, "--ignore-scripts"), notes, ""
	case YarnClassic:
		return shell("yarn", "upgrade", at, "--ignore-scripts"), notes, ""
	case YarnBerry:
		return shell("yarn", "up", at, "--mode=skip-build"), nil, ""
	case Bun:
		return shell("bun", "add", at, "--ignore-scripts"), notes, ""
	}
	if everywhere {
		return shell("pnpm", "update", "--recursive", at, "--ignore-scripts"), nil, ""
	}
	return shell("pnpm", "update", at, "--ignore-scripts"), nil, ""
}

// packageJSONCommand returns the command for a package.json without a lockfile.
// It is the same for every package manager, whether the project names one or
// not. Their own commands for an upgrade would also install everything and
// write a lockfile, which the project does not have, and some need one. What
// has to change is one version in one file.
func packageJSONCommand(fsys fs.FS, file string, p *domain.Package, target string) (string, []Note, NoCommand) {
	group, r := packageJSONPin(fsys, file, p, target)
	if r != "" {
		return "", nil, r
	}
	dir := path.Dir(file)
	if npm.Overridden(fsys, dir, p.Name, target) {
		return "", nil, Overridden
	}
	if _, npmRuns := declaredManager(fsys, dir); !npmRuns {
		return "", nil, EditManifest
	}
	key := group + "." + p.Name
	if strings.Contains(p.Name, ".") {
		key = group + "[" + p.Name + "]" // a dot separates keys
	}
	// Some shells expand the brackets.
	return shell("npm", "pkg", "set") + ` "` + key + "=" + target + `"`, []Note{NoteManifestOnly}, ""
}

// fromElsewhere reports whether a package comes from git, a URL or a path.
func fromElsewhere(p *domain.Package) bool {
	q := p.PURL.Qualifiers.Map()
	return q["vcs_url"] != "" || q["download_url"] != ""
}

// severalVersions reports whether the file at path has another version of p.
// A command that sets the version of every use would change, and possibly
// downgrade, that one too. With directOnly, only versions that the project
// declares count.
func severalVersions(g *graph.Graph, p *domain.Package, path string, directOnly bool) bool {
	key := domain.PackageNameKey(p.Ecosystem, p.Name)
	return slices.ContainsFunc(g.Nodes(), func(n graph.Node) bool {
		return n.Package.Ecosystem == p.Ecosystem && n.Package.Version != p.Version &&
			(!directOnly || g.FileRelationship(n.Key, path) == domain.RelationshipDirect) &&
			domain.PackageNameKey(n.Package.Ecosystem, n.Package.Name) == key &&
			slices.ContainsFunc(n.Package.Locations, func(l domain.Location) bool { return l.Path == path })
	})
}

// The patterns allow what the package managers accept in names, minus every
// character with a meaning in a POSIX shell, PowerShell or cmd.exe, and
// minus a leading character that could make an argument an option, a path or
// a tag.
var (
	npmName   = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$`)
	pypiName  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	cargoName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
	goPath    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*$`)
	safeText  = regexp.MustCompile(`^v?[0-9][A-Za-z0-9.+-]*$`)
	// fileName matches what npm reads as a file instead of a version.
	fileName = regexp.MustCompile(`(?i)\.(tgz|tar|tar\.gz|git)$`)
)

// maxText bounds the length of a name or version in a command.
const maxText = 214

// safeName reports whether a package name can be used in a command.
func safeName(eco domain.Ecosystem, name string) bool {
	if len(name) > maxText {
		return false
	}
	switch eco {
	case domain.EcosystemNPM:
		return npmName.MatchString(name)
	case domain.EcosystemPyPI:
		return pypiName.MatchString(name)
	case domain.EcosystemCratesIO:
		return cargoName.MatchString(name)
	case domain.EcosystemGo:
		return goPath.MatchString(name)
	}
	return false
}

// safeVersion reports whether a version can be used in a command. Versions
// that the ecosystem allows but that are left out here, such as a PEP 440
// epoch ("1!2.0"), only cost the command, not the advice.
func safeVersion(eco domain.Ecosystem, v string) bool {
	return len(v) <= maxText && safeText.MatchString(v) && (eco != domain.EcosystemNPM || !fileName.MatchString(v))
}

// shell joins arguments that were checked with [safeName] and
// [safeVersion]. PowerShell reads a leading "@" as an operator, so such an
// argument is quoted; double quotes work in every shell.
func shell(args ...string) string {
	out := slices.Clone(args)
	for i, s := range out {
		if strings.HasPrefix(s, "@") {
			out[i] = `"` + s + `"`
		}
	}
	return strings.Join(out, " ")
}

// missing reports whether an optional file does not exist.
func missing(err error) bool { return errors.Is(err, fs.ErrNotExist) }
