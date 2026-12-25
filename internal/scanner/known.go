// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"path"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Format describes a well-known manifest or lockfile type.
type Format struct {
	// Ecosystem is the OSV ecosystem of the format, or empty when the
	// format belongs to an ecosystem that has no OSV name in
	// [domain.Ecosystem] yet (for example container base images).
	Ecosystem domain.Ecosystem
	// Label is a short English description such as "npm lockfile",
	// used in diagnostics.
	Label string
	// Uncertain is set when files with such a name are often something
	// else. Only an adapter can tell, from the content: without one the
	// file is not reported, and the adapter may answer with
	// [domain.ErrNotDependencyFile].
	Uncertain bool
	// AnyText is set, together with Uncertain, when the name says nothing
	// at all, such as "*.txt". Such a file is only mentioned when an adapter
	// finds that it is a dependency file: it is not listed as skipped, and
	// one that is not looked at (a symbolic link) is not a gap.
	AnyText bool
}

// knownRule matches a file by its base name, or by its full path when dir
// is set (dir must then be a suffix of the parent directory).
type knownRule struct {
	// base is an exact base name, or a path.Match pattern when glob is set.
	base string
	glob bool
	// fold compares base names case-insensitively.
	fold bool
	// dir, when set, is the required parent directory (the last path
	// elements before the base name, for example ".github/workflows").
	dir string
	// under, when set, is the name of a directory that must be somewhere
	// above the file. It is compared case-insensitively.
	under string
	// except lists base name suffixes (compared like base) that exclude a
	// name the rule would otherwise match.
	except []string
	format Format
}

// notContainerfile lists the suffixes that make "Dockerfile.<suffix>" or
// "Containerfile.<suffix>" something other than a Dockerfile: the ignore
// files BuildKit and Buildah read next to a Dockerfile of the same name,
// and source code or documentation (for example "dockerfile.go", the
// source of a Dockerfile parser).
var notContainerfile = []string{
	".dockerignore", ".containerignore",
	".go", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx",
	".rb", ".rs", ".java", ".kt", ".scala", ".cs", ".c", ".h", ".cc", ".cpp",
	".php", ".swift", ".lua", ".pl", ".sh", ".ps1", ".md", ".rst", ".adoc",
	".html", ".json", ".toml",
}

var maybeRequirements = Format{Ecosystem: domain.EcosystemPyPI, Label: "pip requirements file", Uncertain: true}

// anyText is the format of files that can be requirements files whatever
// they are called: pip takes any name.
var anyText = Format{Ecosystem: domain.EcosystemPyPI, Label: "pip requirements file", Uncertain: true, AnyText: true}

// neverRequirements lists frequent names of other texts. It only saves the
// work of reading them.
var neverRequirements = []string{"cmakelists.txt", "license.txt", "robots.txt", "manifest.in", "makefile.in", ".h.in", ".cmake.in", ".pc.in"}

func exact(base string, eco domain.Ecosystem, label string) knownRule {
	return knownRule{base: base, format: Format{Ecosystem: eco, Label: label}}
}

func glob(pattern string, eco domain.Ecosystem, label string) knownRule {
	return knownRule{base: pattern, glob: true, format: Format{Ecosystem: eco, Label: label}}
}

// knownRules lists the manifests and lockfiles AntTechGuardian recognizes,
// whether or not an adapter supports them yet. A file that matches a rule
// but that no registered adapter handles is reported as unsupported, so it
// is never skipped silently. The table is intentionally explicit.
var knownRules = []knownRule{
	// Go modules.
	exact("go.mod", domain.EcosystemGo, "Go module manifest"),
	exact("go.sum", domain.EcosystemGo, "Go module checksums"),
	exact("go.work", domain.EcosystemGo, "Go workspace"),

	// JavaScript and TypeScript.
	exact("package.json", domain.EcosystemNPM, "npm manifest"),
	exact("package-lock.json", domain.EcosystemNPM, "npm lockfile"),
	exact("npm-shrinkwrap.json", domain.EcosystemNPM, "npm shrinkwrap lockfile"),
	exact("yarn.lock", domain.EcosystemNPM, "Yarn lockfile"),
	exact("pnpm-lock.yaml", domain.EcosystemNPM, "pnpm lockfile"),
	exact("bun.lock", domain.EcosystemNPM, "Bun lockfile"),
	exact("bun.lockb", domain.EcosystemNPM, "Bun binary lockfile"),

	// Python.
	glob("requirements*.txt", domain.EcosystemPyPI, "pip requirements file"),
	// Requirements files with other names. Any text can be called that way.
	{base: "*requirement*.txt", glob: true, fold: true, format: maybeRequirements},
	{base: "*.txt", glob: true, fold: true, under: "requirements", format: maybeRequirements},
	{base: "*requirement*.in", glob: true, fold: true, format: maybeRequirements},
	{base: "*.in", glob: true, fold: true, under: "requirements", format: maybeRequirements},
	// Rye and others write lockfiles in the format of pip. Helm 2 has a
	// requirements.lock as well.
	{base: "*requirement*.lock", glob: true, fold: true, format: maybeRequirements},
	{base: "*.lock", glob: true, fold: true, under: "requirements", except: otherLocks, format: maybeRequirements},
	exact("poetry.lock", domain.EcosystemPyPI, "Poetry lockfile"),
	exact("uv.lock", domain.EcosystemPyPI, "uv lockfile"),
	exact("Pipfile", domain.EcosystemPyPI, "Pipenv manifest"),
	exact("Pipfile.lock", domain.EcosystemPyPI, "Pipenv lockfile"),
	exact("pdm.lock", domain.EcosystemPyPI, "PDM lockfile"),
	exact("pyproject.toml", domain.EcosystemPyPI, "Python project file"),
	exact("pylock.toml", domain.EcosystemPyPI, "Python lockfile"),
	glob("pylock.*.toml", domain.EcosystemPyPI, "Python lockfile"),
	exact("setup.py", domain.EcosystemPyPI, "setuptools build script"),
	exact("setup.cfg", domain.EcosystemPyPI, "setuptools configuration"),
	exact("hatch.toml", domain.EcosystemPyPI, "Hatch configuration"),
	exact("pixi.toml", domain.EcosystemPyPI, "Pixi manifest"),
	exact("pixi.lock", domain.EcosystemPyPI, "Pixi lockfile"),
	exact("uv.toml", domain.EcosystemPyPI, "uv configuration"),
	exact("tox.ini", domain.EcosystemPyPI, "tox configuration"),
	exact("tox.toml", domain.EcosystemPyPI, "tox configuration"),
	exact("noxfile.py", domain.EcosystemPyPI, "Nox configuration"),

	// Rust.
	exact("Cargo.toml", domain.EcosystemCratesIO, "Cargo manifest"),
	exact("Cargo.lock", domain.EcosystemCratesIO, "Cargo lockfile"),

	// PHP.
	exact("composer.json", domain.EcosystemPackagist, "Composer manifest"),
	exact("composer.lock", domain.EcosystemPackagist, "Composer lockfile"),

	// Ruby.
	exact("Gemfile", domain.EcosystemRubyGems, "Bundler manifest"),
	exact("Gemfile.lock", domain.EcosystemRubyGems, "Bundler lockfile"),
	glob("*.gemspec", domain.EcosystemRubyGems, "RubyGems specification"),

	// Java and Kotlin.
	exact("pom.xml", domain.EcosystemMaven, "Maven project file"),
	exact("gradle.lockfile", domain.EcosystemMaven, "Gradle lockfile"),
	exact("build.gradle", domain.EcosystemMaven, "Gradle build script"),
	exact("build.gradle.kts", domain.EcosystemMaven, "Gradle Kotlin build script"),
	exact("libs.versions.toml", domain.EcosystemMaven, "Gradle version catalog"),

	// .NET.
	exact("packages.lock.json", domain.EcosystemNuGet, "NuGet lockfile"),
	exact("packages.config", domain.EcosystemNuGet, "NuGet packages.config"),
	exact("Directory.Packages.props", domain.EcosystemNuGet, "NuGet central package versions"),
	glob("*.csproj", domain.EcosystemNuGet, "C# project file"),
	glob("*.fsproj", domain.EcosystemNuGet, "F# project file"),
	glob("*.vbproj", domain.EcosystemNuGet, "Visual Basic project file"),

	// Dart and Flutter.
	exact("pubspec.yaml", domain.EcosystemPub, "Pub manifest"),
	exact("pubspec.lock", domain.EcosystemPub, "Pub lockfile"),

	// GitHub Actions.
	{base: "*.yml", glob: true, dir: ".github/workflows", format: Format{Ecosystem: domain.EcosystemGitHubActions, Label: "GitHub Actions workflow"}},
	{base: "*.yaml", glob: true, dir: ".github/workflows", format: Format{Ecosystem: domain.EcosystemGitHubActions, Label: "GitHub Actions workflow"}},
	exact("action.yml", domain.EcosystemGitHubActions, "GitHub Actions action metadata"),
	exact("action.yaml", domain.EcosystemGitHubActions, "GitHub Actions action metadata"),

	// Container image references. "Dockerfile.<variant>" names a
	// Dockerfile, but not the per-Dockerfile ignore files of BuildKit
	// ("Dockerfile.dockerignore") and not source or documentation files
	// that happen to be named after Dockerfiles ("dockerfile.go").
	{base: "dockerfile", fold: true, format: Format{Ecosystem: domain.EcosystemContainerImage, Label: "Dockerfile"}},
	{base: "dockerfile.*", glob: true, fold: true, except: notContainerfile, format: Format{Ecosystem: domain.EcosystemContainerImage, Label: "Dockerfile"}},
	{base: "*.dockerfile", glob: true, fold: true, format: Format{Ecosystem: domain.EcosystemContainerImage, Label: "Dockerfile"}},
	{base: "containerfile", fold: true, format: Format{Ecosystem: domain.EcosystemContainerImage, Label: "Containerfile"}},
	{base: "containerfile.*", glob: true, fold: true, except: notContainerfile, format: Format{Ecosystem: domain.EcosystemContainerImage, Label: "Containerfile"}},
	{base: "*.containerfile", glob: true, fold: true, format: Format{Ecosystem: domain.EcosystemContainerImage, Label: "Containerfile"}},
	glob("docker-compose*.yml", domain.EcosystemContainerImage, "Docker Compose file"),
	glob("docker-compose*.yaml", domain.EcosystemContainerImage, "Docker Compose file"),
	exact("compose.yml", domain.EcosystemContainerImage, "Compose file"),
	exact("compose.yaml", domain.EcosystemContainerImage, "Compose file"),
	glob("compose.*.yml", domain.EcosystemContainerImage, "Compose file"),
	glob("compose.*.yaml", domain.EcosystemContainerImage, "Compose file"),

	// Other CI systems and tool configuration that pin third-party code.
	exact(".gitlab-ci.yml", "", "GitLab CI configuration"),
	exact(".pre-commit-config.yaml", "", "pre-commit configuration"),
	exact(".mcp.json", "", "MCP server configuration"),
	{base: "mcp.json", dir: ".vscode", format: Format{Label: "MCP server configuration"}},
	{base: "extensions.json", dir: ".vscode", format: Format{Label: "IDE extension recommendations"}},

	// Further lockfiles of ecosystems that are not supported yet.
	exact("Package.resolved", "", "SwiftPM lockfile"),
	exact("Podfile.lock", "", "CocoaPods lockfile"),
	exact("mix.lock", "", "Mix lockfile"),
	exact("conan.lock", "", "Conan lockfile"),

	// Any other text can be a requirements file. These come last.
	{base: "*.txt", glob: true, fold: true, except: neverRequirements, format: anyText},
	{base: "*.in", glob: true, fold: true, except: neverRequirements, format: anyText},
}

// otherLocks are the names of lockfiles that are never requirements files.
var otherLocks = []string{
	"poetry.lock", "uv.lock", "pdm.lock", "pixi.lock", "pipfile.lock", "cargo.lock", "yarn.lock", "bun.lock",
	"gemfile.lock", "composer.lock", "podfile.lock", "mix.lock", "conan.lock", "pubspec.lock",
}

// Classify reports whether path, a slash-separated path relative to the
// scan root, is a well-known manifest or lockfile, and which format it is.
// It does no IO. Rules are tried in table order and the first match wins.
func Classify(p string) (Format, bool) {
	if p == "" {
		return Format{}, false
	}
	dir, base := path.Split(p)
	dir = strings.TrimSuffix(dir, "/")
	if base == "" {
		return Format{}, false
	}
	lower := strings.ToLower(base)
	for _, r := range knownRules {
		if r.dir != "" && dir != r.dir && !strings.HasSuffix(dir, "/"+r.dir) {
			continue
		}
		if r.under != "" && !hasElement(dir, r.under) {
			continue
		}
		name := base
		if r.fold {
			name = lower
		}
		if excluded(name, r.except) {
			continue
		}
		if r.glob {
			if ok, err := path.Match(r.base, name); err == nil && ok {
				return r.format, true
			}
			continue
		}
		if name == r.base {
			return r.format, true
		}
	}
	return Format{}, false
}

// hasElement reports whether an element of the directory path dir is name,
// in any letter case.
func hasElement(dir, name string) bool {
	for e := range strings.SplitSeq(dir, "/") {
		if strings.EqualFold(e, name) {
			return true
		}
	}
	return false
}

// excluded reports whether name ends with one of the suffixes.
func excluded(name string, suffixes []string) bool {
	for _, s := range suffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}
