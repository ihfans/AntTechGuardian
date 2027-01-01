// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"context"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

const (
	archiveHash = "integrity: sha256-7y03F482gtceMo/hva/NWWNMuqaGdd7Ltcm2Eo4CT/M="
	targets     = "targets: [{os: linux, cpu: x64}]"
)

// runtimeLock is a lockfile with one package and a runtime that has the given
// resolution.
func runtimeLock(key, res string) string {
	return `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      a: {specifier: ^1, version: 1.0.0}
packages:
  a@1.0.0: {resolution: {integrity: sha512-a}}
  ` + key + `: {resolution: ` + res + `, version: 24.1.0, hasBin: true}
`
}

func archive(url, more string) string {
	return "{resolution: {type: binary, archive: tarball, bin: bin/node, url: '" + url + "', " + archiveHash + more + "}, " + targets + "}"
}

func TestRuntime(t *testing.T) {
	lock := `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      node: {specifier: 'runtime:^24', version: 'runtime:24.1.0'}
  app:
    dependencies:
      a: {specifier: ^1, version: 1.0.0}
      node: {specifier: 'runtime:^24', version: 'runtime:24.1.0'}
packages:
  a@1.0.0: {resolution: {integrity: sha512-a}}
  bun@runtime:1.3.0:
    resolution:
      type: variations
      variants: [` + archive("http://token:secret@mirror.example:8080/bun.tgz?sig=secret", "") + `]
  node@runtime:24.1.0:
    resolution:
      type: variations
      variants:
        - ` + archive("https://unofficial-builds.nodejs.org/x.tar.gz", "") + `
        - resolution: {type: binary, archive: zip, bin: {node: node.exe}, prefix: node, url: 'https://nodejs.org/x.zip', ` + archiveHash + `}
          targets: [{os: linux, cpu: x64, libc: musl}]
    version: 24.1.0
    hasBin: true
snapshots:
  a@1.0.0:
    dependencies: {node: 'runtime:24.1.0'}
  bun@runtime:1.3.0: {}
  node@runtime:24.1.0: {}
`
	res, err := Adapter{}.Parse(context.Background(), files(lockfileName, lock), lockfileName)
	if err != nil {
		t.Fatal(err)
	}
	if d := cmp.Diff([]string{"pkg:npm/a@1.0.0"}, res.Graph.Keys()); d != "" {
		t.Errorf("packages (-want +got):\n%s", d)
	}
	want := []domain.Requirement{{
		Ecosystem: domain.EcosystemNPM, Kind: domain.RequirementPath,
		Source:   "bun@runtime:1.3.0 (runtime from http://mirror.example:8080, not an npm package: not checked)",
		Location: domain.Location{Path: lockfileName, Line: 12},
	}, {
		Ecosystem: domain.EcosystemNPM, Kind: domain.RequirementPath, Scope: domain.ScopeProd,
		Source:   "node@runtime:24.1.0 (runtime from nodejs.org, unofficial-builds.nodejs.org, not an npm package: not checked)",
		Location: domain.Location{Path: lockfileName, Line: 16},
	}}
	if d := cmp.Diff(want, res.Requirements); d != "" {
		t.Errorf("requirements (-want +got):\n%s", d)
	}
	for i := range res.Requirements {
		if err := res.Requirements[i].Validate(); err != nil {
			t.Error(err)
		}
	}
}

// TestRuntimeMalformed checks that a shape which is not known fails the
// whole file.
func TestRuntimeMalformed(t *testing.T) {
	ok := archive("https://nodejs.org/x.tar.gz", "")
	swap := func(old, with string) string {
		if !strings.Contains(ok, old) {
			t.Fatalf("%q not in %q", old, ok)
		}
		return "{type: variations, variants: [" + strings.Replace(ok, old, with, 1) + "]}"
	}
	const node = "node@runtime:24.1.0"
	if _, err := parse(t, runtimeLock(node, swap("x64", "arm64"))); err != nil {
		t.Fatalf("valid runtime: %v", err)
	}
	for name, tc := range map[string]struct{ key, res, want string }{
		"no variants":         {node, "{type: variations}", "needs variants"},
		"empty variants":      {node, "{type: variations, variants: []}", "list with entries"},
		"variants map":        {node, "{type: variations, variants: {a: b}}", "list with entries"},
		"other field":         {node, "{type: variations, tarball: x, variants: [" + ok + "]}", "nothing else"},
		"other type":          {node, "{type: git, repo: x, commit: y, variants: [" + ok + "]}", "has variants but the type"},
		"no type":             {node, "{variants: [" + ok + "]}", "has variants but the type"},
		"plain resolution":    {node, "{integrity: sha512-a}", "without archives"},
		"bare binary":         {node, "{type: binary, url: x}", "unknown field"},
		"not a runtime":       {"left-pad@24.1.0", "{type: variations, variants: [" + ok + "]}", "only known for a runtime"},
		"unknown runtime":     {"rust@runtime:24.1.0", "{type: variations, variants: [" + ok + "]}", "only known for a runtime"},
		"runtime range":       {"node@runtime:^24", "{type: variations, variants: [" + ok + "]}", "only known for a runtime"},
		"conflicting version": {"node@runtime:24.2.0", "{type: variations, variants: [" + ok + "]}", "conflicting"},
		"nested variations":   {node, swap("type: binary", "type: variations"), "unsupported type"},
		"unknown archive":     {node, swap("archive: tarball", "archive: file"), "unsupported archive"},
		"no hash":             {node, swap(archiveHash, "prefix: a"), "no valid integrity"},
		"bad hash":            {node, swap("sha256-", "md5-"), "no valid integrity"},
		"no bin":              {node, swap("bin: bin/node, ", ""), "no bin"},
		"no url":              {node, swap("https://nodejs.org/x.tar.gz", ""), ".url"},
		"file url":            {node, swap("https://nodejs.org/x.tar.gz", "file:///x.tar.gz"), ".url"},
		"archive field":       {node, swap("bin: bin/node", "bin: bin/node, script: x"), "unknown field"},
		"variant field":       {node, swap(targets, targets+", script: x"), "unknown field"},
		"no targets":          {node, swap(", "+targets, ""), "needs a resolution and targets"},
		"empty targets":       {node, swap(targets, "targets: []"), "list with entries"},
		"target without cpu":  {node, swap(", cpu: x64", ""), "needs an os and a cpu"},
		"target field":        {node, swap("cpu: x64", "cpu: x64, abi: y"), "unknown field"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(t, runtimeLock(tc.key, tc.res))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
	withDeps := runtimeLock(node, swap("x64", "arm64")) + "snapshots:\n  a@1.0.0: {}\n  " + node + ":\n    dependencies: {a: 1.0.0}\n"
	if _, err := parse(t, withDeps); err == nil || !strings.Contains(err.Error(), "has dependencies") {
		t.Errorf("error = %v", err)
	}
	old := "lockfileVersion: '6.0'\npackages:\n  " + node + ": {resolution: " + swap("x64", "arm64") + "}\n"
	if _, err := parse(t, old); err == nil || !strings.Contains(err.Error(), "only known for a runtime") {
		t.Errorf("error = %v", err)
	}
}
