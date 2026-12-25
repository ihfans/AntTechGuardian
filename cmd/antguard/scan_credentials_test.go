// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/testutil/temprepo"
)

// A password in a lockfile must not reach the report or an error message,
// also when the URL around it is malformed.
func TestScanHidesCredentials(t *testing.T) {
	const password = "S3CRETVALUE" // #nosec G101 -- made up
	urls := map[string]string{
		"user information": "https://user:" + password + "@host.example/r",
		"pasted twice":     "https://https://user:" + password + "@host.example/r",
		"token twice":      "https://https://" + password + "@host.example/r",
		"in the path":      "https://h//user:" + password + "@host.example/r",
		"encoded":          "https://h/user%3A" + password + "%40host.example/r",
		"with a slash":     "https://user:" + password + "/x@host.example/r",
		"with a hash":      "https://user:" + password + "#x@host.example/r",
		"query":            "https://host.example/r?token=" + password,
	}
	commit := strings.Repeat("a", 40)
	files := map[string][2]string{
		"npm":        {"package-lock.json", `{"name":"x","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"x","version":"1.0.0","dependencies":{"a":"1.0.0"}},"node_modules/a":{"version":"1.0.0","resolved":"URL/a.tgz"}}}`},
		"npm v1":     {"package-lock.json", `{"name":"x","version":"1.0.0","lockfileVersion":1,"dependencies":{"a":{"version":"URL/a.tgz"}}}`},
		"npm error":  {"package-lock.json", `{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/a":{"link":true,"resolved":"URL"}}}`},
		"manifest":   {"package.json", `{"name":"x","version":"1.0.0","dependencies":{"a":"URL/a.tgz","b":"git+URL/b.git#main"}}`},
		"yarn":       {"yarn.lock", "# yarn lockfile v1\n\n\n\"a@URL/a.tgz\":\n  version \"1.0.0\"\n  resolved \"URL/a.tgz\"\n"},
		"yarn error": {"yarn.lock", "# yarn lockfile v1\n\n\n\"a@URL/a.tgz\":\n  resolved \"URL/a.tgz\"\n"},
		"bun":        {"bun.lock", `{"lockfileVersion":1,"workspaces":{"":{"name":"x","dependencies":{"a":"URL/a.tgz"}}},"packages":{"a":["a@URL/a.tgz",{}]}}`},
		"pip":        {"requirements.txt", "--index-url URL/simple\n-e git+URL/x.git@main#egg=x\na @ URL/a.tar.gz\nb==URL ;;; bad\n"},
		"pip error":  {"requirements.txt", "-r URL/x.txt\n"},
		"pyproject": {"pyproject.toml", "[project]\ndependencies = [\"a @ URL/a.tar.gz\", \"b\", \"c\"]\n[tool.uv.sources]\nb = { git = \"URL/b.git\", rev = \"v1\" }\nc = { url = \"URL/c.whl\" }\n" +
			"[tool.poetry.dependencies]\nd = { git = \"URL/d.git\" }\ne = { path = \"URL/e\" }\n[tool.pdm.dev-dependencies]\nx = [\"-e git+URL/f.git#egg=f\"]\n"},
		"pyproject error":  {"pyproject.toml", "[project]\ndependencies = [\"a @ URL/a.tar.gz ; \"]\n"},
		"poetry error":     {"pyproject.toml", "[tool.poetry.dependencies]\na = \"URL/a.tar.gz\"\n"},
		"setuptools error": {"pyproject.toml", "[project]\ndynamic = [\"dependencies\"]\n[tool.setuptools.dynamic]\ndependencies = { file = \"URL/a.txt\" }\n"},
		"uv": {"uv.lock", "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = { git = \"URL/a.git?rev=x#" + commit + "\" }\n\n" +
			"[[package]]\nname = \"b\"\nversion = \"1.0.0\"\nsource = { registry = \"URL\" }\n"},
		"cargo":         {"Cargo.lock", "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+URL\"\n"},
		"cargo error":   {"Cargo.lock", "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"odd+URL\"\n"},
		"workflow":      {".github/workflows/ci.yml", "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: URL\n"},
		"container":     {".github/workflows/ci.yml", "jobs:\n  a:\n    container: \"URL\"\n"},
		"container job": {".github/workflows/ci.yml", "jobs:\n  a:\n    container:\n      image: \"URL/${{ matrix.tag }}\"\n      credentials: { username: u, password: \"URL\" }\n"},
		"service":       {".github/workflows/ci.yml", "jobs:\n  a:\n    services:\n      db:\n        image: alpine:3.20\n        credentials: { username: u, password: \"URL\" }\n      x: \"${{ env.X || 'URL' }}\"\n"},
		"action image":  {"action.yml", "runs:\n  using: docker\n  image: \"docker://URL\"\n"},
		"action file":   {"action.yml", "runs:\n  using: docker\n  image: \"URL/Dockerfile\"\n"},
	}
	for format, f := range files {
		for kind, u := range urls {
			dir := temprepo.New(t, map[string]string{f[0]: strings.ReplaceAll(f[1], "URL", u)}, temprepo.Options{})
			for _, output := range []string{"text", "json"} {
				r := scanIn(t, dir, "scan", "--output", output)
				if r.stdout == "" {
					t.Errorf("%s, %s: no report; stderr: %s", format, kind, r.stderr)
				}
				for line := range strings.Lines(r.stdout + r.stderr) {
					if strings.Contains(line, password) {
						t.Errorf("%s, %s, %s: password in %q", format, kind, output, line)
						break
					}
				}
			}
		}
	}
}
