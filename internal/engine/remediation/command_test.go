// SPDX-License-Identifier: AGPL-3.0-or-later

package remediation

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

func files(kv ...string) fstest.MapFS {
	out := fstest.MapFS{}
	for i := 0; i < len(kv); i += 2 {
		out[kv[i]] = &fstest.MapFile{Data: []byte(kv[i+1])}
	}
	return out
}

// advise returns the advice for the first package of g named name.
func advise(t testing.TB, g *graph.Graph, name, version, file, target string) *Advice {
	t.Helper()
	for _, n := range g.Nodes() {
		if n.Package.Name == name && n.Package.Version == version {
			return &Advice{Package: n.Package, Location: domain.Location{Path: file, Line: 1}, Status: AgeUnknown, Target: target}
		}
	}
	t.Fatalf("no package %s %s", name, version)
	return nil
}

const (
	npmManifest   = `{"dependencies":{"acme":"^1.0.0"}}`
	berryLock     = "__metadata:\n  version: 8\n"
	goModManifest = "module example.com/app\n\ngo 1.26\n\nrequire example.com/acme v1.0.0\n"
)

func TestSetCommand(t *testing.T) {
	const direct, transitive = domain.RelationshipDirect, domain.RelationshipTransitive
	for _, tt := range []struct {
		name, purl, pkg, file, target string
		rel                           domain.Relationship
		fsys                          fstest.MapFS
		more                          []spec
		manager                       Manager
		command                       string
		none                          NoCommand
		notes                         []Note
	}{
		{
			name: "npm", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "package-lock.json", target: "1.0.1", rel: direct,
			fsys: files("package.json", npmManifest), manager: NPM, command: "npm install acme@1.0.1 --ignore-scripts",
		},
		{
			name: "npm scoped", purl: "pkg:npm/%40acme/lib@1.0.0", pkg: "@acme/lib", file: "web/package-lock.json", target: "1.0.1", rel: direct,
			fsys: files("web/package.json", `{"devDependencies":{"@acme/lib":"1.0.0"}}`), manager: NPM, command: `npm install "@acme/lib@1.0.1" --ignore-scripts`,
		},
		{
			name: "npm workspaces", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "package-lock.json", target: "1.0.1", rel: direct,
			fsys:    files("package.json", `{"workspaces":["packages/*"],"dependencies":{"acme":"^1.0.0"}}`),
			manager: NPM, command: "npm install acme@1.0.1 --ignore-scripts", notes: []Note{NoteWorkspaces},
		},
		{
			// A member declares it: at the root the command would add it.
			name: "npm workspace member", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "package-lock.json", target: "1.0.1", rel: direct,
			fsys: files("package.json", `{"workspaces":["packages/*"]}`), manager: NPM, none: NotDeclared,
		},
		{
			name: "npm alias", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "package-lock.json", target: "1.0.1", rel: direct,
			fsys: files("package.json", `{"dependencies":{"acme":"npm:other@^1.0.0"}}`), manager: NPM, none: SpecialDeclaration,
		},
		{
			// The project declares 2.x, so 1.0.0 belongs to a dependency.
			name: "npm other version declared", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "package-lock.json", target: "1.0.1", rel: direct,
			fsys: files("package.json", `{"dependencies":{"acme":"^2.0.0"}}`), manager: NPM, none: NotDeclared,
		},
		{
			name: "npm without manifest", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "package-lock.json", target: "1.0.1", rel: direct,
			fsys: files(), manager: NPM, none: ManifestUnreadable,
		},
		{
			name: "npm broken manifest", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "package-lock.json", target: "1.0.1", rel: direct,
			fsys: files("package.json", "{"), manager: NPM, none: ManifestUnreadable,
		},
		{
			name: "pnpm", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "pnpm-lock.yaml", target: "1.0.1", rel: direct,
			fsys: files("package.json", npmManifest), manager: PNPM, command: "pnpm update acme@1.0.1 --ignore-scripts",
		},
		{
			name: "pnpm workspace", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "pnpm-lock.yaml", target: "1.0.1", rel: direct,
			fsys:    files("package.json", `{}`, "pnpm-workspace.yaml", "packages: [a]\n"),
			manager: PNPM, command: "pnpm update --recursive acme@1.0.1 --ignore-scripts",
		},
		{
			name: "pnpm workspace with two versions", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "pnpm-lock.yaml", target: "1.0.1", rel: direct,
			fsys:    files("package.json", `{}`, "pnpm-workspace.yaml", "packages: [a]\n"),
			more:    []spec{{purl: "pkg:npm/acme@2.0.0", name: "acme", rel: direct, files: []string{"pnpm-lock.yaml"}}},
			manager: PNPM, none: SeveralVersions,
		},
		{
			name: "yarn classic", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "yarn.lock", target: "1.0.1", rel: direct,
			fsys:    files("package.json", npmManifest, "yarn.lock", "# yarn lockfile v1\n"),
			manager: YarnClassic, command: "yarn upgrade acme@1.0.1 --ignore-scripts",
		},
		{
			name: "yarn berry", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "yarn.lock", target: "1.0.1", rel: direct,
			fsys:    files("package.json", npmManifest, "yarn.lock", berryLock),
			manager: YarnBerry, command: "yarn up acme@1.0.1 --mode=skip-build",
		},
		{
			name: "bun", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "bun.lock", target: "1.0.1", rel: direct,
			fsys: files("package.json", npmManifest), manager: Bun, command: "bun add acme@1.0.1 --ignore-scripts",
		},
		{
			name: "pip", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "requirements.txt", target: "1.1", rel: direct,
			fsys: files(), manager: Pip, command: "pip install --only-binary :all: acme==1.1", notes: []Note{NoteEditPin},
		},
		{
			name: "pylock", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "pylock.toml", target: "1.1", rel: direct,
			fsys: files(), none: UnsupportedManager,
		},
		{
			name: "setup.cfg", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "setup.cfg", target: "1.1", rel: direct,
			fsys: files(), none: UnsupportedManager,
		},
		{
			name: "poetry", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "poetry.lock", target: "1.1", rel: direct,
			fsys:    files("pyproject.toml", "[tool.poetry.dependencies]\nAcme = \"^1.0\"\n"),
			manager: Poetry, command: "poetry add acme==1.1 --lock", notes: []Note{NoteLockOnly, NoteMayBuild},
		},
		{
			name: "poetry group", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "poetry.lock", target: "1.1", rel: direct,
			fsys:    files("pyproject.toml", "[tool.poetry.group.docs.dependencies]\nacme = \"^1.0\"\n"),
			manager: Poetry, command: "poetry add acme==1.1 --lock --group docs", notes: []Note{NoteLockOnly, NoteMayBuild},
		},
		{
			name: "poetry hostile group", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "poetry.lock", target: "1.1", rel: direct,
			fsys:    files("pyproject.toml", "[tool.poetry.group.\"a; id\".dependencies]\nacme = \"^1.0\"\n"),
			manager: Poetry, none: UnsafeText,
		},
		{
			name: "poetry extras", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "poetry.lock", target: "1.1", rel: direct,
			fsys:    files("pyproject.toml", "[project]\ndependencies = [\"acme[fast]>=1.0\"]\n"),
			manager: Poetry, none: SpecialDeclaration,
		},
		{
			name: "poetry not declared", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "poetry.lock", target: "1.1", rel: direct,
			fsys: files("pyproject.toml", "[project]\ndependencies = [\"acme-extra>=1.0\"]\n"), manager: Poetry, none: NotDeclared,
		},
		{
			name: "uv", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "uv.lock", target: "1.1", rel: direct, fsys: files(),
			manager: UV, command: "uv lock --upgrade-package acme==1.1 --no-build", notes: []Note{NoteLockOnly, NoteConstraint},
		},
		{
			name: "uv with two versions", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "uv.lock", target: "1.1", rel: direct, fsys: files(),
			more:    []spec{{purl: "pkg:pypi/acme@2.0", name: "acme", rel: transitive, files: []string{"uv.lock"}}},
			manager: UV, none: SeveralVersions,
		},
		{
			name: "pipenv dev", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "Pipfile.lock", target: "1.1", rel: direct,
			fsys:    files("Pipfile", "[dev-packages]\nacme = \"*\"\n"),
			manager: Pipenv, command: "pipenv upgrade acme==1.1 --dev", notes: []Note{NoteLockOnly, NoteMayBuild},
		},
		{
			name: "pdm", purl: "pkg:pypi/acme@1.0", pkg: "acme", file: "pdm.lock", target: "1.1", rel: direct,
			fsys: files(), none: UnsupportedManager,
		},
		{
			name: "go", purl: "pkg:golang/example.com/acme@v1.0.0", pkg: "example.com/acme", file: "go.mod", target: "v1.0.1", rel: direct,
			fsys: files("go.mod", goModManifest), manager: Go, command: "go get example.com/acme@v1.0.1",
		},
		{
			name: "go replaced", purl: "pkg:golang/example.com/acme@v1.0.0", pkg: "example.com/acme", file: "go.mod", target: "v1.0.1", rel: direct,
			fsys: files("go.mod", goModManifest+"\nreplace example.com/acme => ../acme\n"), manager: Go, none: Replaced,
		},
		{
			name: "go standard library", purl: "pkg:golang/stdlib@1.26.0", pkg: "stdlib", file: "go.mod", target: "1.26.1", rel: direct,
			fsys: files("go.mod", goModManifest), manager: Go, none: UpgradeGo,
		},
		{
			// The old version selects one of several.
			name: "cargo", purl: "pkg:cargo/acme@1.0.0", pkg: "acme", file: "Cargo.lock", target: "1.0.1", rel: direct, fsys: files(),
			more:    []spec{{purl: "pkg:cargo/acme@2.0.0", name: "acme", rel: direct, files: []string{"Cargo.lock"}}},
			manager: Cargo, command: "cargo update acme@1.0.0 --precise 1.0.1", notes: []Note{NoteLockOnly, NoteConstraint},
		},
		{
			name: "manifest only", purl: "pkg:cargo/acme@1.0.0", pkg: "acme", file: "Cargo.toml", target: "1.0.1", rel: direct, fsys: files(),
			manager: Cargo, none: EditManifest,
		},
		{
			name: "action", purl: "pkg:github/acme/setup@v2.0.0", pkg: "acme/setup", file: ".github/workflows/ci.yml", target: "3", rel: direct,
			fsys: files(), none: EditReference,
		},
		{
			name: "from git", purl: "pkg:npm/acme@1.0.0?vcs_url=git%2Bhttps://git.example/acme.git", pkg: "acme", file: "package-lock.json", target: "1.0.1", rel: direct,
			fsys: files("package.json", npmManifest), manager: NPM, none: NotARelease,
		},
		{
			name: "relationship unknown", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "yarn.lock", target: "1.0.1", rel: domain.RelationshipUnknown,
			fsys: files("yarn.lock", berryLock), manager: YarnBerry, none: RelationshipUnknown,
		},
		{
			name: "no target", purl: "pkg:npm/acme@1.0.0", pkg: "acme", file: "package-lock.json", rel: direct,
			fsys: files("package.json", npmManifest), manager: NPM,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := build(t, append([]spec{{purl: tt.purl, name: tt.pkg, rel: tt.rel, files: []string{tt.file}}}, tt.more...)...)
			p, err := domain.NewPackage(tt.purl, tt.pkg, domain.ScopeProd, tt.rel)
			if err != nil {
				t.Fatal(err)
			}
			a := advise(t, g, tt.pkg, p.Version, tt.file, tt.target)
			a.Package.Relationship = tt.rel
			a.SetCommand(tt.fsys, g)
			if a.Manager != tt.manager || a.Command != tt.command || a.NoCommand != tt.none || !slices.Equal(a.Notes, tt.notes) {
				t.Errorf("manager %q command %q none %q notes %v", a.Manager, a.Command, a.NoCommand, a.Notes)
			}
		})
	}
}

// TestPackageJSONCommand: without a lockfile only the version in the
// package.json has to change, which the same command does for every package
// manager.
func TestPackageJSONCommand(t *testing.T) {
	const (
		pin    = `"dependencies":{"acme":"1.0.0"}`
		simple = `npm pkg set "dependencies.acme=1.0.1"`
	)
	for _, tt := range []struct {
		name, pkg string // pkg is "acme" when empty
		fsys      fstest.MapFS
		manager   Manager
		command   string
		none      NoCommand
	}{
		{name: "no manager named", fsys: files("web/package.json", `{`+pin+`}`), command: simple},
		{name: "written with a sign", fsys: files("web/package.json", `{"dependencies":{"acme":"=v1.0.0"}}`), command: simple},
		{name: "dev", fsys: files("web/package.json", `{"devDependencies":{"acme":"1.0.0"}}`), command: `npm pkg set "devDependencies.acme=1.0.1"`},
		{name: "optional", fsys: files("web/package.json", `{"optionalDependencies":{"acme":"1.0.0"}}`), command: `npm pkg set "optionalDependencies.acme=1.0.1"`},
		{name: "scope", pkg: "@acme/lib", fsys: files("web/package.json", `{"dependencies":{"@acme/lib":"1.0.0"}}`), command: `npm pkg set "dependencies.@acme/lib=1.0.1"`},
		{name: "dot", pkg: "@acme/lib.js", fsys: files("web/package.json", `{"dependencies":{"@acme/lib.js":"1.0.0"}}`), command: `npm pkg set "dependencies[@acme/lib.js]=1.0.1"`},
		{name: "peer allows it", fsys: files("web/package.json", `{"devDependencies":{"acme":"1.0.0"},"peerDependencies":{"acme":"^1.0.0"}}`), command: `npm pkg set "devDependencies.acme=1.0.1"`},

		{name: "npm", fsys: files("web/package.json", `{"packageManager":"npm@11.0.0",`+pin+`}`), manager: NPM, command: simple},
		{name: "pnpm", fsys: files("web/package.json", `{"packageManager":"pnpm@10.1.0+sha512.00",`+pin+`}`), manager: PNPM, command: simple},
		{name: "Yarn 1", fsys: files("web/package.json", `{"packageManager":"yarn@1.22.22",`+pin+`}`), manager: YarnClassic, command: simple},
		{name: "Yarn 4", fsys: files("web/package.json", `{"packageManager":"yarn@4.1.0",`+pin+`}`), manager: YarnBerry, command: simple},
		{name: "Yarn of no release", fsys: files("web/package.json", `{"packageManager":"yarn",`+pin+`}`), command: simple},
		{name: "Bun of a parent", fsys: files("web/package.json", `{`+pin+`}`, "package.json", `{"packageManager":"bun@1.2.0"}`), manager: Bun, command: simple},
		{name: "nearest wins", fsys: files("web/package.json", `{"packageManager":"yarn@4.1.0",`+pin+`}`, "package.json", `{"packageManager":"bun@1.2.0"}`), manager: YarnBerry, command: simple},
		{name: "unknown manager", fsys: files("web/package.json", `{"packageManager":"vlt@1.0.0",`+pin+`}`), command: simple},
		{name: "engines npm", fsys: files("web/package.json", `{"devEngines":{"packageManager":{"name":"npm"},"runtime":{"name":"node"}},`+pin+`}`), manager: NPM, command: simple},
		{name: "engines list", fsys: files("web/package.json", `{"devEngines":{"packageManager":[{"name":"npm"},{"name":"yarn"}]},`+pin+`}`), command: simple},

		// npm refuses to run in these.
		{name: "engines pnpm", fsys: files("web/package.json", `{"devEngines":{"packageManager":{"name":"pnpm"}},`+pin+`}`), manager: PNPM, none: EditManifest},
		{name: "engines Yarn 1 of a parent", fsys: files("web/package.json", `{`+pin+`}`, "package.json", `{"devEngines":{"packageManager":{"name":"yarn","version":"^1.22.0"}}}`), manager: YarnClassic, none: EditManifest},
		{name: "engines runtime", fsys: files("web/package.json", `{"devEngines":{"runtime":{"name":"bun"}},`+pin+`}`), none: EditManifest},
		{name: "engines unreadable", fsys: files("web/package.json", `{"devEngines":{"packageManager":"npm"},`+pin+`}`), none: EditManifest},

		// Changing the one version would not be the upgrade.
		{name: "two groups", fsys: files("web/package.json", `{`+pin+`,"devDependencies":{"acme":"1.0.0"}}`), none: SpecialDeclaration},
		{name: "optional repeated", fsys: files("web/package.json", `{`+pin+`,"optionalDependencies":{"acme":"1.0.0"}}`), none: SpecialDeclaration},
		{name: "alias", fsys: files("web/package.json", `{"dependencies":{"other":"npm:acme@1.0.0"}}`), none: SpecialDeclaration},
		{name: "alias as well", fsys: files("web/package.json", `{"dependencies":{"other":"npm:acme@1.0.0","acme":"1.0.0"}}`), none: SpecialDeclaration},
		{name: "another package under the name", fsys: files("web/package.json", `{"dependencies":{"acme":"npm:other@1.0.0"}}`), none: SpecialDeclaration},
		{name: "a range next to an alias", fsys: files("web/package.json", `{"dependencies":{"acme":"^1.0.0"}}`), none: SpecialDeclaration},
		{name: "peer only", fsys: files("web/package.json", `{"peerDependencies":{"acme":"1.0.0"}}`), none: SpecialDeclaration},
		{name: "peer excludes it", fsys: files("web/package.json", `{"devDependencies":{"acme":"1.0.0"},"peerDependencies":{"acme":"1.0.0"}}`), none: SpecialDeclaration},
		{name: "override", fsys: files("web/package.json", `{`+pin+`,"overrides":{"acme":"1.0.0"}}`), none: Overridden},
		{name: "resolution of a parent", fsys: files("web/package.json", `{`+pin+`}`, "package.json", `{"resolutions":{"acme":"1.0.0"}}`), none: Overridden},
		{name: "pnpm override of a parent", fsys: files("web/package.json", `{`+pin+`}`, "pnpm-workspace.yaml", "overrides: {acme: 1.0.0}\n"), none: Overridden},
		{name: "override unreadable", fsys: files("web/package.json", `{`+pin+`}`, "pnpm-workspace.yaml", "overrides: [\n"), none: Overridden},
		{name: "override for it", fsys: files("web/package.json", `{`+pin+`,"overrides":{"acme":"1.0.1"}}`), command: simple},
		{name: "override that follows", fsys: files("web/package.json", `{`+pin+`,"overrides":{"acme":"$acme"}}`), command: simple},
		{name: "override that follows a parent", fsys: files("web/package.json", `{`+pin+`}`, "package.json", `{"dependencies":{"acme":"1.0.0"},"overrides":{"acme":"$acme"}}`), none: Overridden},
		{name: "other override", fsys: files("web/package.json", `{`+pin+`,"overrides":{"other":"1.0.0","parent":{"acme":"1.0.0"}}}`), command: simple},
		{name: "broken", fsys: files("web/package.json", `{`), none: ManifestUnreadable},
		{name: "missing", fsys: files(), none: ManifestUnreadable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			name := cmp.Or(tt.pkg, "acme")
			g := build(t, spec{purl: "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@1.0.0", name: name, rel: domain.RelationshipDirect, files: []string{"web/package.json"}})
			a := advise(t, g, name, "1.0.0", "web/package.json", "1.0.1")
			a.SetCommand(tt.fsys, g)
			var notes []Note
			if tt.command != "" {
				notes = []Note{NoteManifestOnly}
			}
			if a.Manager != tt.manager || a.Command != tt.command || a.NoCommand != tt.none || !slices.Equal(a.Notes, notes) {
				t.Errorf("manager %q command %q none %q notes %v", a.Manager, a.Command, a.NoCommand, a.Notes)
			}
		})
	}
}

// TestTransitive: a transitive package gets no command, but the direct
// dependencies of the same file that bring it in.
func TestTransitive(t *testing.T) {
	const lock = "package-lock.json"
	g := build(t,
		spec{purl: "pkg:npm/deep@1.0.0", name: "deep", rel: domain.RelationshipTransitive, files: []string{lock}},
		spec{purl: "pkg:npm/middle@1.0.0", name: "middle", rel: domain.RelationshipTransitive, files: []string{lock}, deps: []int{0}},
		spec{purl: "pkg:npm/top@1.0.0", name: "top", rel: domain.RelationshipDirect, files: []string{lock}, deps: []int{1}},
		spec{purl: "pkg:npm/elsewhere@1.0.0", name: "elsewhere", rel: domain.RelationshipDirect, files: []string{"other/" + lock}, deps: []int{0}},
	)
	a := advise(t, g, "deep", "1.0.0", lock, "1.0.1")
	a.SetCommand(files("package.json", `{"dependencies":{"top":"1.0.0"}}`), g)
	if a.Command != "" || a.NoCommand != Transitive || !slices.Equal(a.IntroducedBy, []string{"top@1.0.0"}) {
		t.Errorf("command %q none %q by %v", a.Command, a.NoCommand, a.IntroducedBy)
	}
}

// TestRelationshipPerFile: the same version is direct in one file, transitive
// in another and not explained by a third. Each gets what fits it.
func TestRelationshipPerFile(t *testing.T) {
	const direct, transitive, unknown = domain.RelationshipDirect, domain.RelationshipTransitive, domain.RelationshipUnknown
	for _, tt := range []struct {
		name, purl, top, lock string
		fsys                  fstest.MapFS
		command               string
	}{
		{"npm", "pkg:npm/acme@1.0.0", "pkg:npm/top@1.0.0", "package-lock.json",
			files("a/package.json", npmManifest, "b/package.json", `{"dependencies":{"top":"1.0.0"}}`, "c/package.json", `{}`),
			"npm install acme@1.0.1 --ignore-scripts"},
		{"uv", "pkg:pypi/acme@1.0.0", "pkg:pypi/top@1.0.0", "uv.lock", files(), "uv lock --upgrade-package acme==1.0.1 --no-build"},
		{"cargo", "pkg:cargo/acme@1.0.0", "pkg:cargo/top@1.0.0", "Cargo.lock", files(), "cargo update acme@1.0.0 --precise 1.0.1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := func(dir string, rel domain.Relationship) spec {
				return spec{purl: tt.purl, name: "acme", rel: rel, files: []string{dir + "/" + tt.lock}}
			}
			g := merge(t,
				[]spec{in("a", direct)},
				[]spec{in("b", unknown), {purl: tt.top, name: "top", rel: direct, files: []string{"b/" + tt.lock}, deps: []int{0}}},
				[]spec{in("c", unknown)},
			)
			for dir, want := range map[string]Advice{
				"a": {Relationship: direct, Command: tt.command},
				"b": {Relationship: transitive, NoCommand: Transitive, IntroducedBy: []string{"top@1.0.0"}},
				"c": {Relationship: unknown, NoCommand: RelationshipUnknown},
			} {
				a := advise(t, g, "acme", "1.0.0", dir+"/"+tt.lock, "1.0.1")
				a.SetCommand(tt.fsys, g)
				if a.Relationship != want.Relationship || a.Command != want.Command || a.NoCommand != want.NoCommand || !slices.Equal(a.IntroducedBy, want.IntroducedBy) {
					t.Errorf("%s: %q command %q none %q by %v", dir, a.Relationship, a.Command, a.NoCommand, a.IntroducedBy)
				}
				if a.Package.Relationship != direct {
					t.Errorf("%s: the package of the project is %q", dir, a.Package.Relationship)
				}
			}
		})
	}
}

// TestIntroducersPerFile: a package that another file declares is not called
// a direct dependency of this one.
func TestIntroducersPerFile(t *testing.T) {
	const lock = "Cargo.lock"
	g := merge(t,
		[]spec{
			{purl: "pkg:cargo/deep@1.0.0", name: "deep", files: []string{lock}},
			{purl: "pkg:cargo/middle@1.0.0", name: "middle", files: []string{lock}, deps: []int{0}},
			{purl: "pkg:cargo/top@1.0.0", name: "top", rel: domain.RelationshipDirect, files: []string{lock}, deps: []int{1}},
		},
		[]spec{{purl: "pkg:cargo/middle@1.0.0", name: "middle", rel: domain.RelationshipDirect, files: []string{"other/" + lock}}},
	)
	a := advise(t, g, "deep", "1.0.0", lock, "1.0.1")
	a.SetCommand(files(), g)
	if !slices.Equal(a.IntroducedBy, []string{"top@1.0.0"}) {
		t.Errorf("by %v", a.IntroducedBy)
	}
}

// hostile are names and versions that a shell, a terminal or a package
// manager could read as something else.
var hostile = []string{
	"a;id", "a&id", "a|id", "a`id`", "$(id)", "${HOME}", "a b", "a\tb", "a\nid", "a\rid", "a>b", "a<b", "a'b", `a"b`, `a\b`, "a%PATH%", "a^b",
	"a!b", "a*", "a?", "a#b", "~", "~/x", "-g", "--global", "--registry=https://evil.example", "../x", "./x", "/etc/x", "a/../b", "a/b/c",
	"https://evil.example/x.tgz", "git+ssh://evil.example/x", "npm:other", "file:x", "a@b", "a@npm:b", "a,b", "a=b", "(a)", "{a,b}", "[a]",
	"", ".", "..", "a\x00b", "\x1b[2Ja", "a\u202eb", "a\u00a0b", "аcme", "a\u200bb", "@", "@/a", "@a/", "@a", "@-a/b", "@a/-b", strings.Repeat("a", 300),
}

func TestUnsafeText(t *testing.T) {
	special := func(r rune) bool {
		return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.+-", r)
	}
	ecos := []domain.Ecosystem{domain.EcosystemNPM, domain.EcosystemPyPI, domain.EcosystemCratesIO, domain.EcosystemGo}
	for _, eco := range ecos {
		for _, s := range hostile {
			if s == "a/b/c" && eco == domain.EcosystemGo {
				continue // a module path
			}
			if safeName(eco, s) {
				t.Errorf("%s: name %q is accepted", eco, s)
			}
			if safeVersion(eco, s) || strings.ContainsFunc(s, special) && safeVersion(eco, "1.0.0"+s) {
				t.Errorf("%s: version %q is accepted", eco, s)
			}
		}
		for _, s := range []string{"latest", "v", "-1.0.0", "1.0.0;id", "1!2.0", ">=1.0"} {
			if safeVersion(eco, s) {
				t.Errorf("%s: version %q is accepted", eco, s)
			}
		}
	}
	for _, s := range []string{"1.0.0-x.tgz", "1.0.0.TAR.GZ", "1.0.0-a.tar", "1.0.0-a.git"} {
		if safeVersion(domain.EcosystemNPM, s) {
			t.Errorf("npm reads %q as a file", s)
		}
	}
	if safeName(domain.EcosystemGitHubActions, "acme/setup") {
		t.Error("an ecosystem without commands has a safe name")
	}
}

// TestHostileVersionHasNoCommand: the target of an advisory never reaches a
// command unchecked, for every package manager.
func TestHostileVersionHasNoCommand(t *testing.T) {
	for _, tt := range []struct{ purl, pkg, file string }{
		{"pkg:npm/acme@1.0.0", "acme", "package-lock.json"},
		{"pkg:npm/acme@1.0.0", "acme", "pnpm-lock.yaml"},
		{"pkg:npm/acme@1.0.0", "acme", "yarn.lock"},
		{"pkg:npm/acme@1.0.0", "acme", "bun.lock"},
		{"pkg:npm/acme@1.0.0", "acme", "package.json"},
		{"pkg:pypi/acme@1.0.0", "acme", "requirements.txt"},
		{"pkg:pypi/acme@1.0.0", "acme", "poetry.lock"},
		{"pkg:pypi/acme@1.0.0", "acme", "uv.lock"},
		{"pkg:pypi/acme@1.0.0", "acme", "Pipfile.lock"},
		{"pkg:golang/example.com/acme@v1.0.0", "example.com/acme", "go.mod"},
		{"pkg:cargo/acme@1.0.0", "acme", "Cargo.lock"},
	} {
		g := build(t, spec{purl: tt.purl, name: tt.pkg, rel: domain.RelationshipDirect, files: []string{tt.file}})
		p := g.Nodes()[0].Package
		for _, target := range []string{"1.0.1; id", "1.0.1$(id)", "--global", "1.0.1\nid", "1.0.1\x1b[2J"} {
			a := advise(t, g, tt.pkg, p.Version, tt.file, target)
			a.SetCommand(files("package.json", npmManifest, "go.mod", goModManifest), g)
			if a.Command != "" || a.NoCommand != UnsafeText {
				t.Errorf("%s %q: command %q, reason %q", tt.file, target, a.Command, a.NoCommand)
			}
		}
	}
}

// FuzzCommand: whatever the names, versions and manifests say, a command
// consists of plain words, and no word that came from the input is an
// option.
func FuzzCommand(f *testing.F) {
	for _, s := range hostile {
		f.Add(s, "1.0.1", "docs", uint8(0))
		f.Add("acme", s, "docs", uint8(5))
		f.Add("acme", "1.0.1", s, uint8(5))
	}
	f.Add("@acme/lib", "1.0.1", "docs", uint8(1))
	f.Add("@acme/lib.js", "1.0.1", "docs", uint8(10))
	kinds := []struct {
		eco  domain.Ecosystem
		file string
	}{
		{domain.EcosystemNPM, "package-lock.json"},
		{domain.EcosystemNPM, "pnpm-lock.yaml"},
		{domain.EcosystemNPM, "yarn.lock"},
		{domain.EcosystemNPM, "bun.lock"},
		{domain.EcosystemPyPI, "requirements.txt"},
		{domain.EcosystemPyPI, "poetry.lock"},
		{domain.EcosystemPyPI, "uv.lock"},
		{domain.EcosystemPyPI, "Pipfile.lock"},
		{domain.EcosystemGo, "go.mod"},
		{domain.EcosystemCratesIO, "Cargo.lock"},
		{domain.EcosystemNPM, "package.json"},
	}
	word := regexp.MustCompile(`^("@[A-Za-z0-9._/@+-]+"|"dependencies[.[][A-Za-z0-9._/@+-]+\]?=[A-Za-z0-9.+-]+"|[A-Za-z0-9:=][A-Za-z0-9._/@+=:-]*)$`)
	options := []string{
		"--ignore-scripts", "--mode=skip-build", "--recursive", "--only-binary", "--lock", "--group", "--upgrade-package", "--no-build", "--dev", "--precise",
	}
	g := build(f)
	f.Fuzz(func(t *testing.T, name, target, group string, kind uint8) {
		if target == "" {
			return // no advice to give a command for
		}
		k := kinds[int(kind)%len(kinds)]
		a := Advice{
			Package:  domain.Package{Ecosystem: k.eco, Name: name, Version: "1.0.0", Relationship: domain.RelationshipDirect},
			Location: domain.Location{Path: k.file}, Target: target,
		}
		if k.eco == domain.EcosystemGo {
			a.Package.Version = "v1.0.0"
		}
		declared := "^1.0.0"
		if k.file == "package.json" {
			declared = "1.0.0"
		}
		a.SetCommand(files(
			"package.json", `{"dependencies":{`+jsonText(name)+`:"`+declared+`"}}`,
			"go.mod", "module example.com/app\n\nrequire "+name+" v1.0.0\n",
			"pyproject.toml", "[tool.poetry.group."+jsonText(group)+".dependencies]\n"+jsonText(name)+" = \"1\"\n",
			"Pipfile", "[packages]\n"+jsonText(name)+" = \"*\"\n",
		), g)
		if (a.Command == "") == (a.NoCommand == "") {
			t.Fatalf("command %q, reason %q", a.Command, a.NoCommand)
		}
		if a.Command == "" {
			return
		}
		for _, w := range strings.Split(a.Command, " ") {
			if !word.MatchString(w) && !slices.Contains(options, w) {
				t.Fatalf("word %q in %q", w, a.Command)
			}
		}
	})
}

// jsonText quotes s for JSON and TOML; both read the same escapes here.
func jsonText(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		if r < ' ' || r == '"' || r == '\\' || r == 0x7f {
			b.WriteString(`\u00`)
			b.WriteByte("0123456789abcdef"[r>>4&15])
			b.WriteByte("0123456789abcdef"[r&15])
			continue
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String()
}
