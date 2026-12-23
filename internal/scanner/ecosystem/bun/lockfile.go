// SPDX-License-Identifier: AGPL-3.0-or-later

package bun

import (
	"context"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// maxVersion is the newest lockfileVersion the adapter reads. Versions 0
// to 3 share one layout: 1 stopped repeating the dependencies of
// workspace members in "packages", 2 made parsing stricter (integrity
// hashes, git tags) and 3 allows scoped rules in "overrides".
const maxVersion = 3

// checkEvery is how many entries are processed between context checks.
const checkEvery = 1024

// dependency groups of workspaces and packages and the scope they give.
var depGroups = map[string]domain.Scope{
	"dependencies":         domain.ScopeProd,
	"devDependencies":      domain.ScopeDev,
	"optionalDependencies": domain.ScopeOptional,
	"peerDependencies":     domain.ScopePeer,
}

// resKind is the kind of a package resolution.
type resKind int

const (
	resNPM resKind = iota + 1
	resGit
	resGitHub
	resRemoteTarball
	resLocalTarball
	resFolder    // "file:" directory
	resLink      // "link:" directory
	resWorkspace // workspace member
	resRoot      // the root project
)

// firstParty reports whether a resolution is code of the project itself.
func (k resKind) firstParty() bool {
	return k == resFolder || k == resLink || k == resWorkspace || k == resRoot
}

// dep is one dependency declaration of a workspace or a package.
type dep struct {
	name, spec string
	scope      domain.Scope
	line       int
}

// mayStayUnresolved reports whether Bun may leave the dependency without
// a package: optional and peer dependencies.
func (d dep) mayStayUnresolved() bool {
	return d.scope == domain.ScopeOptional || d.scope == domain.ScopePeer
}

// info is the dependency information of a workspace or a package.
type info struct {
	deps []dep
	// unresolved lists the optional dependencies the install that wrote
	// the lockfile left unresolved.
	unresolved map[string]bool
	bundled    bool
}

// workspace is one project of the lockfile: the root (path "") or a
// workspace member.
type workspace struct {
	path, name string
	line       int
	info
}

// entry is one entry of "packages".
type entry struct {
	key  string
	segs []string // the key split into package names
	line int
	name string // the real package name
	kind resKind
	res  string // the resolution as recorded, after "name@"
	// registry is the tarball URL of an npm package that does not come
	// from the default registry.
	registry  string
	integrity string
	tag       string // the commit a git or GitHub resolution checked out
	info
}

// document is a parsed bun.lock.
type document struct {
	version    int
	workspaces []*workspace // file order; the root is the one with path ""
	entries    []*entry     // file order
}

// topLevel lists the top-level fields and their parsers. Fields that hold
// no dependency information are checked for their shape only.
var topLevel = map[string]func(d *document, v *value) error{
	"lockfileVersion": nil, // read first
	"configVersion": func(_ *document, v *value) error {
		_, err := integer(v, "configVersion")
		return err
	},
	"workspaces": (*document).parseWorkspaces,
	"packages":   nil, // read after the workspaces
	"trustedDependencies": func(_ *document, v *value) error {
		_, err := stringList(v, "trustedDependencies")
		return err
	},
	"patchedDependencies": func(_ *document, v *value) error {
		return stringMap(v, "patchedDependencies")
	},
	"overrides": func(_ *document, v *value) error {
		return eachField(v, "overrides", func(f field) error {
			if f.val.kind == kindObject {
				return stringMap(f.val, fmt.Sprintf("overrides[%q]", f.key))
			}
			return wantKind(f.val, kindString, fmt.Sprintf("overrides[%q]", f.key))
		})
	},
	"catalog": func(_ *document, v *value) error { return stringMap(v, "catalog") },
	"catalogs": func(_ *document, v *value) error {
		return eachField(v, "catalogs", func(f field) error {
			return stringMap(f.val, fmt.Sprintf("catalogs[%q]", f.key))
		})
	},
	"packageExtensions": func(_ *document, v *value) error {
		return wantKind(v, kindObject, "packageExtensions")
	},
}

// parseDocument checks and reads a decoded bun.lock.
func parseDocument(ctx context.Context, root *value) (*document, error) {
	if root.kind != kindObject {
		return nil, fmt.Errorf("lockfile: want an object, got %s", root.kind)
	}
	fields := make(map[string]*value, len(root.fields))
	for _, f := range root.fields {
		if _, ok := topLevel[f.key]; !ok {
			return nil, fmt.Errorf("line %d: unknown top-level field %q", f.line, f.key)
		}
		fields[f.key] = f.val
	}
	v, ok := fields["lockfileVersion"]
	if !ok {
		return nil, fmt.Errorf("lockfile has no lockfileVersion")
	}
	version, err := integer(v, "lockfileVersion")
	if err != nil {
		return nil, err
	}
	if version > maxVersion {
		return nil, fmt.Errorf("unsupported lockfileVersion %d (supported: 0 to %d)", version, maxVersion)
	}
	d := &document{version: version}
	if _, ok := fields["workspaces"]; !ok {
		return nil, fmt.Errorf("lockfile has no workspaces object")
	}
	for _, f := range root.fields {
		if parse := topLevel[f.key]; parse != nil {
			if err := parse(d, f.val); err != nil {
				return nil, err
			}
		}
	}
	if v, ok := fields["packages"]; ok {
		if err := d.parsePackages(ctx, v); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (d *document) parseWorkspaces(v *value) error {
	names := make(map[string]string)
	err := eachField(v, "workspaces", func(f field) error {
		w := &workspace{path: f.key, line: f.line}
		what := fmt.Sprintf("line %d: workspace %q", f.line, f.key)
		if f.key != "" {
			if err := checkText(f.key); err != nil {
				return fmt.Errorf("%s: invalid path: %w", what, err)
			}
		}
		err := eachField(f.val, what, func(g field) error {
			switch g.key {
			case "name":
				if err := wantKind(g.val, kindString, what+" name"); err != nil {
					return err
				}
				w.name = g.val.str
				return npm.CheckName(w.name)
			case "version":
				return wantKind(g.val, kindString, what+" version")
			}
			return w.parseField(g, what)
		})
		if err != nil {
			return err
		}
		if w.path != "" {
			if w.name == "" {
				return fmt.Errorf("%s has no name", what)
			}
			if other, dup := names[w.name]; dup {
				return fmt.Errorf("%s: the name %q is also used by workspace %q", what, w.name, other)
			}
			names[w.name] = w.path
		}
		d.workspaces = append(d.workspaces, w)
		return nil
	})
	if err != nil {
		return err
	}
	if d.root() == nil {
		return fmt.Errorf("workspaces: no root project (key \"\")")
	}
	return nil
}

// root returns the root project.
func (d *document) root() *workspace {
	for _, w := range d.workspaces {
		if w.path == "" {
			return w
		}
	}
	return nil
}

// member returns the workspace member at path p.
func (d *document) member(p string) *workspace {
	for _, w := range d.workspaces {
		if w.path == p && p != "" {
			return w
		}
	}
	return nil
}

func (d *document) parsePackages(ctx context.Context, v *value) error {
	n := 0
	return eachField(v, "packages", func(f field) error {
		if n++; n%checkEvery == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		e, err := d.parseEntry(f)
		if err != nil {
			return fmt.Errorf("line %d: package %q: %w", f.line, f.key, err)
		}
		d.entries = append(d.entries, e)
		return nil
	})
}

// parseEntry reads one "packages" entry. Its value is an array whose
// first item is "name@resolution"; the other items depend on the kind of
// resolution:
//
//	npm        ["name@1.0.0", "registry tarball URL or empty", {info}, "integrity"]
//	git        ["name@git+repo#ref", {info}, "commit", "integrity"?]
//	github     ["name@github:owner/repo#ref", {info}, "owner-repo-commit", "integrity"?]
//	tarball    ["name@https://... or path.tgz", {info}, "integrity"?]
//	file, link ["name@file:path", {info}]
//	workspace  ["name@workspace:path"] (lockfileVersion 0: with {info})
//	root       ["name@root:", {bin}]
func (d *document) parseEntry(f field) (*entry, error) {
	segs, err := splitKey(f.key)
	if err != nil {
		return nil, err
	}
	e := &entry{key: f.key, segs: segs, line: f.line}
	if f.val.kind != kindArray || len(f.val.items) == 0 {
		return nil, fmt.Errorf("want a non-empty array")
	}
	items := f.val.items
	if err := wantKind(items[0], kindString, "resolution"); err != nil {
		return nil, err
	}
	ident := items[0].str
	if err := e.parseIdent(ident); err != nil {
		return nil, err
	}
	rest := items[1:]
	switch e.kind {
	case resNPM:
		if len(rest) != 3 {
			return nil, fmt.Errorf("npm package entry has %d items, want 4", len(items))
		}
		if err := wantKind(rest[0], kindString, "registry"); err != nil {
			return nil, err
		}
		e.registry = rest[0].str
		if e.registry != "" && checkText(e.registry) != nil {
			return nil, fmt.Errorf("invalid registry URL %q", e.registry)
		}
		if err := e.parse(rest[1], "info"); err != nil {
			return nil, err
		}
		if err := e.parseIntegrity(rest[2], d.version); err != nil {
			return nil, err
		}
	case resGit, resGitHub:
		if len(rest) != 2 && len(rest) != 3 {
			return nil, fmt.Errorf("git package entry has %d items, want 3 or 4", len(items))
		}
		if err := e.parse(rest[0], "info"); err != nil {
			return nil, err
		}
		if err := wantKind(rest[1], kindString, "git tag"); err != nil {
			return nil, err
		}
		e.tag = rest[1].str
		if !safeTag(e.tag) {
			return nil, fmt.Errorf("invalid git tag %q", e.tag)
		}
		if len(rest) == 3 {
			if err := e.parseIntegrity(rest[2], d.version); err != nil {
				return nil, err
			}
		}
	case resRemoteTarball, resLocalTarball:
		if len(rest) != 1 && len(rest) != 2 {
			return nil, fmt.Errorf("tarball package entry has %d items, want 2 or 3", len(items))
		}
		if err := e.parse(rest[0], "info"); err != nil {
			return nil, err
		}
		if len(rest) == 2 {
			if err := e.parseIntegrity(rest[1], d.version); err != nil {
				return nil, err
			}
		}
	case resFolder, resLink, resRoot:
		if len(rest) != 1 {
			return nil, fmt.Errorf("local package entry has %d items, want 2", len(items))
		}
		if err := e.parse(rest[0], "info"); err != nil {
			return nil, err
		}
	case resWorkspace:
		if d.member(e.res) == nil {
			return nil, fmt.Errorf("unknown workspace %q", e.res)
		}
		want := 1
		if d.version == 0 {
			want = 2 // version 0 repeats the dependencies of the member
		}
		if len(items) != want {
			return nil, fmt.Errorf("workspace package entry has %d items, want %d", len(items), want)
		}
		if want == 2 {
			// The dependencies are read from "workspaces"; the copy is
			// only checked.
			var ignored info
			if err := ignored.parse(rest[0], "info"); err != nil {
				return nil, err
			}
		}
	}
	return e, nil
}

// parseIdent reads the "name@resolution" item of an entry.
func (e *entry) parseIdent(ident string) error {
	if err := checkText(ident); err != nil {
		return fmt.Errorf("invalid resolution %q", ident)
	}
	if res, ok := strings.CutPrefix(ident, "@root:"); ok {
		// The root project without a name.
		e.kind, e.res = resRoot, res
		return nil
	}
	start := 0
	if strings.HasPrefix(ident, "@") {
		start = 1
	}
	at := strings.IndexByte(ident[start:], '@')
	if at < 0 {
		return fmt.Errorf("invalid resolution %q", ident)
	}
	e.name, e.res = ident[:start+at], ident[start+at+1:]
	if err := npm.CheckName(e.name); err != nil {
		return fmt.Errorf("resolution %q: %w", ident, err)
	}
	res := e.res
	switch {
	case strings.HasPrefix(res, "root:"):
		e.kind = resRoot
	case strings.HasPrefix(res, "link:"):
		e.kind, e.res = resLink, strings.TrimPrefix(res, "link:")
	case strings.HasPrefix(res, "workspace:"):
		e.kind, e.res = resWorkspace, strings.TrimPrefix(res, "workspace:")
	case strings.HasPrefix(res, "file:"):
		e.kind, e.res = resFolder, strings.TrimPrefix(res, "file:")
	case strings.HasPrefix(res, "git+"):
		e.kind = resGit
	case strings.HasPrefix(res, "github:"):
		e.kind = resGitHub
	case strings.HasPrefix(res, "https://"), strings.HasPrefix(res, "http://"):
		e.kind = resRemoteTarball
	case tarballPath(res):
		e.kind = resLocalTarball
	case npm.ExactVersion(res):
		e.kind = resNPM
	default:
		return fmt.Errorf("unexpected resolution %q", ident)
	}
	if (e.kind == resGit || e.kind == resGitHub) && !strings.Contains(res, "#") {
		return fmt.Errorf("git resolution %q has no reference", ident)
	}
	return nil
}

// tarballPath reports whether a local path names a package tarball.
func tarballPath(p string) bool {
	p = strings.ToLower(p)
	return strings.HasSuffix(p, ".tgz") || strings.HasSuffix(p, ".tar.gz") || strings.HasSuffix(p, ".tar")
}

// maxTagLength is Bun's limit on the git tag of an entry.
const maxTagLength = 256

// safeTag reports whether a git tag is a single safe path component, as
// Bun requires: a commit hash, or "owner-repo-commit" for GitHub.
func safeTag(s string) bool {
	if s == "" || len(s) > maxTagLength || s[0] == '-' || s == "." || s == ".." {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}

// integrityDigestSizes are the digest sizes of the integrity algorithms
// Bun checks.
var integrityDigestSizes = map[string]int{"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}

// parseIntegrity reads the integrity item of an entry. Bun writes a hash
// it can check, or nothing. From lockfileVersion 2 Bun rejects anything
// else; older versions ignore it, and so does the adapter.
func (e *entry) parseIntegrity(v *value, version int) error {
	if err := wantKind(v, kindString, "integrity"); err != nil {
		return err
	}
	if v.str == "" || validIntegrity(v.str) {
		e.integrity = v.str
		return nil
	}
	if version >= 2 {
		return fmt.Errorf("unsupported or malformed integrity %q", v.str)
	}
	return nil
}

func validIntegrity(s string) bool {
	algo, digest, ok := strings.Cut(s, "-")
	size, known := integrityDigestSizes[algo]
	if !ok || !known {
		return false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(digest)
	return err == nil && len(raw) == size
}

// parse reads an info object: the dependencies of a workspace or package
// and its install metadata.
func (in *info) parse(v *value, what string) error {
	return eachField(v, what, func(f field) error { return in.parseField(f, what) })
}

// parseField reads one field of an info object or workspace.
func (in *info) parseField(f field, what string) error {
	what = fmt.Sprintf("%s %s", what, f.key)
	if scope, ok := depGroups[f.key]; ok {
		return eachField(f.val, what, func(g field) error {
			if err := npm.CheckName(g.key); err != nil {
				return fmt.Errorf("line %d: %s: %w", g.line, what, err)
			}
			if err := wantKind(g.val, kindString, fmt.Sprintf("line %d: %s[%q]", g.line, what, g.key)); err != nil {
				return err
			}
			in.deps = append(in.deps, dep{name: g.key, spec: g.val.str, scope: scope, line: g.line})
			return nil
		})
	}
	switch f.key {
	case "optionalPeers":
		_, err := stringList(f.val, what)
		return err
	case "unresolved":
		names, err := stringList(f.val, what)
		if err != nil {
			return err
		}
		in.unresolved = make(map[string]bool, len(names))
		for _, n := range names {
			in.unresolved[n] = true
		}
		return nil
	case "bundled":
		if err := wantKind(f.val, kindBool, what); err != nil {
			return err
		}
		in.bundled = f.val.b
		return nil
	case "hasInstallScript":
		return wantKind(f.val, kindBool, what)
	case "os", "cpu", "libc":
		if f.val.kind == kindString {
			return nil
		}
		_, err := stringList(f.val, what)
		return err
	case "bin":
		if f.val.kind == kindString {
			return nil
		}
		return stringMap(f.val, what)
	case "binDir":
		return wantKind(f.val, kindString, what)
	}
	return fmt.Errorf("line %d: %s: unknown field", f.line, what)
}

// splitKey splits a "packages" key into the package names of its install
// path: "a/@s/b/c" is a, @s/b and c. A key may start with "./" for the
// dependencies of a workspace member whose name a root dependency uses.
func splitKey(key string) ([]string, error) {
	if key == "" {
		return nil, fmt.Errorf("empty package key")
	}
	parts := strings.Split(key, "/")
	segs := make([]string, 0, len(parts))
	for i := 0; i < len(parts); i++ {
		p := parts[i]
		if p == "." && i == 0 && len(parts) > 1 {
			segs = append(segs, p)
			continue
		}
		if strings.HasPrefix(p, "@") && i+1 < len(parts) {
			p += "/" + parts[i+1]
			i++
		}
		if err := npm.CheckName(p); err != nil {
			return nil, fmt.Errorf("invalid package key: %w", err)
		}
		segs = append(segs, p)
	}
	return segs, nil
}

// eachField calls fn for every member of an object.
func eachField(v *value, what string, fn func(field) error) error {
	if err := wantKind(v, kindObject, what); err != nil {
		return err
	}
	for _, f := range v.fields {
		if err := fn(f); err != nil {
			return err
		}
	}
	return nil
}

func wantKind(v *value, k kind, what string) error {
	if v.kind != k {
		return fmt.Errorf("%s: want %s, got %s", what, k, v.kind)
	}
	return nil
}

// stringMap checks that v is an object of strings.
func stringMap(v *value, what string) error {
	return eachField(v, what, func(f field) error {
		return wantKind(f.val, kindString, fmt.Sprintf("line %d: %s[%q]", f.line, what, f.key))
	})
}

// stringList reads an array of strings.
func stringList(v *value, what string) ([]string, error) {
	if err := wantKind(v, kindArray, what); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(v.items))
	for _, item := range v.items {
		if err := wantKind(item, kindString, what+" item"); err != nil {
			return nil, err
		}
		out = append(out, item.str)
	}
	return out, nil
}

// integer reads a non-negative integer.
func integer(v *value, what string) (int, error) {
	if err := wantKind(v, kindNumber, what); err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(v.str)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s: want a non-negative integer, got %s", what, v.str)
	}
	return n, nil
}

// checkText rejects empty strings and strings with control characters.
func checkText(s string) error {
	if s == "" {
		return fmt.Errorf("empty value")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("control character in %q", s)
		}
	}
	return nil
}
