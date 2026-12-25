// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"path"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		path  string
		known bool
		eco   domain.Ecosystem
	}{
		{"package-lock.json", true, domain.EcosystemNPM},
		{"web/package.json", true, domain.EcosystemNPM},
		{"a/b/yarn.lock", true, domain.EcosystemNPM},
		{"pnpm-lock.yaml", true, domain.EcosystemNPM},
		{"bun.lock", true, domain.EcosystemNPM},
		{"go.mod", true, domain.EcosystemGo},
		{"go.sum", true, domain.EcosystemGo},
		{"requirements.txt", true, domain.EcosystemPyPI},
		{"requirements-dev.txt", true, domain.EcosystemPyPI},
		{"poetry.lock", true, domain.EcosystemPyPI},
		{"uv.lock", true, domain.EcosystemPyPI},
		{"Pipfile.lock", true, domain.EcosystemPyPI},
		{"pdm.lock", true, domain.EcosystemPyPI},
		{"pyproject.toml", true, domain.EcosystemPyPI},
		{"pylock.toml", true, domain.EcosystemPyPI},
		{"pylock.dev.toml", true, domain.EcosystemPyPI},
		{"setup.py", true, domain.EcosystemPyPI},
		{"lib/setup.cfg", true, domain.EcosystemPyPI},
		{"Cargo.toml", true, domain.EcosystemCratesIO},
		{"Cargo.lock", true, domain.EcosystemCratesIO},
		{"Gemfile.lock", true, domain.EcosystemRubyGems},
		{"composer.lock", true, domain.EcosystemPackagist},
		{"pom.xml", true, domain.EcosystemMaven},
		{"gradle.lockfile", true, domain.EcosystemMaven},
		{"src/App.csproj", true, domain.EcosystemNuGet},
		{"packages.lock.json", true, domain.EcosystemNuGet},
		{"pubspec.lock", true, domain.EcosystemPub},
		{".github/workflows/ci.yml", true, domain.EcosystemGitHubActions},
		{".github/workflows/release.yaml", true, domain.EcosystemGitHubActions},
		{"svc/.github/workflows/ci.yml", true, domain.EcosystemGitHubActions},
		{"action.yml", true, domain.EcosystemGitHubActions},
		{"Dockerfile", true, domain.EcosystemContainerImage},
		{"build/Dockerfile.prod", true, domain.EcosystemContainerImage},
		{"api.dockerfile", true, domain.EcosystemContainerImage},
		{"Containerfile", true, domain.EcosystemContainerImage},
		{"Containerfile.dev", true, domain.EcosystemContainerImage},
		{"api.Containerfile", true, domain.EcosystemContainerImage},
		{"docker-compose.override.yml", true, domain.EcosystemContainerImage},
		{"compose.yaml", true, domain.EcosystemContainerImage},
		{"compose.prod.yml", true, domain.EcosystemContainerImage},
		{"Dockerfile.dockerignore", false, ""},
		{"api.Dockerfile.dockerignore", false, ""},
		{"Containerfile.containerignore", false, ""},
		{"internal/docker/dockerfile.go", false, ""},
		{"Dockerfile.md", false, ""},
		{"Dockerfile.alpine", true, domain.EcosystemContainerImage},
		{"composer.yaml", false, ""},
		{".vscode/mcp.json", true, ""},

		{"", false, ""},
		{"README.md", false, ""},
		{"main.go", false, ""},
		{"ci.yml", false, ""},
		{".github/ci.yml", false, ""},
		{"x.github/workflows/ci.yml", false, ""},
		{".github/workflows/nested/ci.yml", false, ""},
		{"mcp.json", false, ""},
		{"requirements.in", true, domain.EcosystemPyPI},
		{"dev_requirements.txt", true, domain.EcosystemPyPI},
		{"Test-Requirements.TXT", true, domain.EcosystemPyPI},
		{"a/requirements/web/base.txt", true, domain.EcosystemPyPI},
		{"requirements/base.in", true, domain.EcosystemPyPI},
		{"requirements2/base.txt", true, domain.EcosystemPyPI},
		{"base.txt", true, domain.EcosystemPyPI},
		{"src/CMakeLists.txt", false, ""},
		{"config.h.in", false, ""},
		{"base.lock", false, ""},
		{"package-lock.json.bak", false, ""},
		{"dir/", false, ""},
	}
	for _, tt := range tests {
		f, ok := Classify(tt.path)
		if ok != tt.known {
			t.Errorf("Classify(%q) known = %v, want %v", tt.path, ok, tt.known)
			continue
		}
		if ok && f.Ecosystem != tt.eco {
			t.Errorf("Classify(%q) ecosystem = %q, want %q", tt.path, f.Ecosystem, tt.eco)
		}
		if ok && f.Label == "" {
			t.Errorf("Classify(%q) has no label", tt.path)
		}
	}
}

// TestKnownRulesValid checks that every glob pattern of the table is valid.
func TestKnownRulesValid(t *testing.T) {
	for _, r := range knownRules {
		if r.format.Label == "" {
			t.Errorf("rule %q has no label", r.base)
		}
		if r.format.Ecosystem != "" && !r.format.Ecosystem.Known() {
			t.Errorf("rule %q uses unknown ecosystem %q", r.base, r.format.Ecosystem)
		}
		if r.glob {
			if _, err := path.Match(r.base, "x"); err != nil {
				t.Errorf("rule %q: invalid pattern: %v", r.base, err)
			}
		}
		if r.fold && r.base != strings.ToLower(r.base) {
			t.Errorf("rule %q is case-insensitive but not lower case", r.base)
		}
	}
}

// FuzzClassify checks that classification of arbitrary paths never panics,
// is deterministic and depends only on the base name and parent
// directories, never on content.
func FuzzClassify(f *testing.F) {
	for _, s := range []string{
		"package-lock.json", "a/b/go.mod", ".github/workflows/x.yml", "Dockerfile.dev",
		"requirements[.txt", "../go.mod", "/abs/Cargo.lock", "a//b", "\x00", "dockerfile.\xff",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		f1, ok1 := Classify(p)
		f2, ok2 := Classify(p)
		if ok1 != ok2 || f1 != f2 {
			t.Fatalf("Classify(%q) is not deterministic", p)
		}
		if !ok1 {
			return
		}
		if strings.HasSuffix(p, "/") {
			t.Fatalf("Classify(%q) matched a directory path", p)
		}
		// Moving the file below another directory keeps the result,
		// except for rules bound to a parent directory.
		f3, ok3 := Classify("prefix/" + p)
		if !ok3 || f3 != f1 {
			t.Fatalf("Classify(%q) = %v, but Classify(prefix/...) = %v, %v", p, f1, f3, ok3)
		}
	})
}
