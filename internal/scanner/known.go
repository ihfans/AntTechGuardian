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
	dir    string
	format Format
}

func exact(base string, eco domain.Ecosystem, label string) knownRule {
	return knownRule{base: base, format: Format{Ecosystem: eco, Label: label}}
}

func glob(pattern string, eco domain.Ecosystem, label string) knownRule {
	return knownRule{base: pattern, glob: true, format: Format{Ecosystem: eco, Label: label}}
}

// knownRules lists the manifests and lockfiles AntTechGuardian recognizes,
// whether or not an adapter supports them yet. A file that matches a rule
// but that no registered adapter handles is reported as unsupported, so it
// is never skipped silently. The table is intentionally explicit; general
// purpose configuration files that only sometimes declare dependencies
// (for example pyproject.toml) are not listed.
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
	exact("poetry.lock", domain.EcosystemPyPI, "Poetry lockfile"),
	exact("uv.lock", domain.EcosystemPyPI, "uv lockfile"),
	exact("Pipfile", domain.EcosystemPyPI, "Pipenv manifest"),
	exact("Pipfile.lock", domain.EcosystemPyPI, "Pipenv lockfile"),
	exact("pdm.lock", domain.EcosystemPyPI, "PDM lockfile"),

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

	// Container base image references.
	{base: "dockerfile", fold: true, format: Format{Label: "Dockerfile"}},
	{base: "dockerfile.*", glob: true, fold: true, format: Format{Label: "Dockerfile"}},
	{base: "*.dockerfile", glob: true, fold: true, format: Format{Label: "Dockerfile"}},
	{base: "containerfile", fold: true, format: Format{Label: "Containerfile"}},
	glob("docker-compose*.yml", "", "Docker Compose file"),
	glob("docker-compose*.yaml", "", "Docker Compose file"),
	exact("compose.yml", "", "Compose file"),
	exact("compose.yaml", "", "Compose file"),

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
		name := base
		if r.fold {
			name = lower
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
