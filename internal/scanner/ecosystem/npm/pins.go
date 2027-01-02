// SPDX-License-Identifier: AGPL-3.0-or-later

package npm

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	npmversion "github.com/ihfans/AntTechGuardian/internal/version/npm"
)

// An exact version in a package.json without a lockfile ("3.0.5") says which
// release every package manager installs, unless something else in the project
// replaces it: an override, or a workspace member with the same name. Then the
// declaration stays unresolved.

// requested is one declaration of a package.json.
type requested struct {
	declared string // the name on the left
	raw      string // the specifier as written
	name     string // the package, which an alias names
	spec     string // what is asked of it, without the alias
	version  string // set when spec is an exact version
	scope    domain.Scope
	line     int
}

// request reads the specifier of a declaration.
func request(d decl) (requested, error) {
	r := requested{declared: d.name, raw: strings.TrimSpace(d.spec), name: d.name, scope: d.scope, line: d.line}
	r.spec = r.raw
	if rest, ok := strings.CutPrefix(r.raw, "npm:"); ok && versionRange(rest) {
		r.spec = rest // Yarn 2 writes "npm:^1.0.0" for a range of the name itself.
	} else if real, aliased, ok, err := parseAlias(r.raw); err != nil {
		return r, err
	} else if ok {
		r.name, r.spec = real, strings.TrimSpace(aliased)
	}
	if r.spec == "" {
		r.spec = "*" // npm reads an empty requirement as any version
	}
	r.version = pinnedVersion(r.spec)
	return r, nil
}

// versionRange reports whether s is a version or a range that cannot be the
// name of a package.
func versionRange(s string) bool {
	if s == "" || !strings.ContainsRune("0123456789^~<>=*", rune(s[0])) {
		return false
	}
	_, err := npmversion.ParseRange(s, npmversion.Options{})
	return err == nil
}

// pinnedVersion returns the version that spec stands for, or nothing when it
// is a range, a tag or a source. Like npm, it reads "=1.2.3" and "v1.2.3" as
// that version.
func pinnedVersion(spec string) string {
	v := strings.TrimSpace(strings.TrimPrefix(spec, "="))
	v = strings.TrimPrefix(v, "v")
	if !exactVersion(v) {
		return ""
	}
	return v
}

// pinScope is what can replace the exact versions that a package.json
// declares.
type pinScope struct {
	// unknown is set when something that can replace a version cannot be read.
	unknown bool
	// rules are the overrides that apply to direct dependencies.
	rules []replacement
	// members holds the names of the members of each workspace.
	members []map[string]bool
	// registries are those that the configuration of the project names.
	registries []domain.RegistryRef
}

// decides reports whether the declaration determines the version.
func (s *pinScope) decides(r requested) bool {
	if s.unknown || r.name == r.declared && slices.ContainsFunc(s.members, func(m map[string]bool) bool { return m[r.name] }) {
		return false
	}
	for _, o := range s.rules {
		if o.name != r.declared && o.name != r.name {
			continue
		}
		if o.spec != r.raw && (o.name != r.name || pinnedVersion(o.spec) != r.version) {
			return false
		}
	}
	return true
}

// Overridden reports whether an override in dir, or in a directory above it,
// asks for something else than version when the package.json in dir declares
// name as that exact version, or whether that cannot be told. Unlike for an
// installed version, a parent directory counts without listing dir as a
// workspace member: the members are not looked up.
func Overridden(fsys fs.FS, dir, name, version string) bool {
	var s pinScope
	for root := path.Clean(dir); ; root = path.Dir(root) {
		ws := readWorkspaceFiles(fsys, root)
		for i, o := range ws.rules {
			if root == path.Clean(dir) && o.spec == "$"+name {
				ws.rules[i].spec = version // it follows the declaration
			}
		}
		ws.expand()
		s.unknown = s.unknown || ws.unknown
		s.rules = append(s.rules, ws.rules...)
		if root == "." || root == "/" {
			return !s.decides(requested{declared: name, raw: version, name: name, spec: version, version: version})
		}
	}
}

// readPinScope reads the package.json in dir and the workspaces that it
// belongs to.
func readPinScope(ctx context.Context, fsys fs.FS, dir string) (pinScope, error) {
	var s pinScope
	// A file in a parent directory can count for several of them.
	seen := map[domain.RegistryRef]bool{}
	for root := dir; ; root = path.Dir(root) {
		// Many members ask for the same root.
		ws, err := scanner.Once(ctx, "npm workspace "+root, func() (*workspace, error) { return readWorkspace(ctx, fsys, root) })
		if err != nil {
			return s, err
		}
		if root == dir || ws.badPatterns || ws.dirs[strings.TrimPrefix(dir, root+"/")] {
			s.unknown = s.unknown || ws.unknown || ws.badPatterns
			s.rules = append(s.rules, ws.rules...)
			for _, r := range ws.registries {
				if !seen[r] {
					seen[r] = true
					s.registries = append(s.registries, r)
				}
			}
			s.members = append(s.members, ws.members)
		}
		if root == "." {
			return s, nil
		}
	}
}

// workspace is what the files of one directory say about the dependencies of
// its workspace.
type workspace struct {
	manifest *Manifest // nil when there is none
	patterns []string
	rules    []replacement
	unknown  bool
	// badPatterns is set when the patterns cannot be expanded, so that the
	// members are not known.
	badPatterns bool
	dirs        map[string]bool // the members, relative to the directory
	members     map[string]bool // their names
	// registries are those of the settings files that apply to the directory.
	registries []domain.RegistryRef
}

// pnpmWorkspaceName is the file with the members and the overrides of a pnpm
// workspace, and maxPNPMWorkspaceSize its largest size.
const (
	pnpmWorkspaceName    = "pnpm-workspace.yaml"
	maxPNPMWorkspaceSize = 1 << 20
)

// readWorkspace reads the files of dir and the names of the members.
func readWorkspace(ctx context.Context, fsys fs.FS, dir string) (*workspace, error) {
	ws := readWorkspaceFiles(fsys, dir)
	ws.expand()
	ws.registries = allConfigRegistries(fsys, dir)
	dirs, err := ExpandWorkspaces(ctx, fsys, dir, ws.patterns)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ws.badPatterns = err != nil
	ws.dirs, ws.members = map[string]bool{}, map[string]bool{}
	for _, d := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ws.dirs[d] = true
		data, err := fs.ReadFile(fsys, path.Join(dir, d, manifestName))
		if err != nil {
			continue // reported by the scan on its own
		}
		var m struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(data, &m) == nil && m.Name != "" {
			ws.members[m.Name] = true
		}
	}
	return &ws, nil
}

func readWorkspaceFiles(fsys fs.FS, dir string) workspace {
	var ws workspace
	if data, err := fs.ReadFile(fsys, path.Join(dir, manifestName)); err == nil {
		ws.addManifest(data)
	} else if !errors.Is(err, fs.ErrNotExist) {
		ws.unknown = true
	}
	data, err := fs.ReadFile(fsys, path.Join(dir, pnpmWorkspaceName))
	if errors.Is(err, fs.ErrNotExist) {
		return ws
	}
	var f struct {
		Packages  []string          `yaml:"packages"`
		Overrides map[string]string `yaml:"overrides"`
	}
	if err != nil || len(data) > maxPNPMWorkspaceSize || yaml.Unmarshal(data, &f) != nil {
		ws.unknown = true
		return ws
	}
	ws.patterns = append(ws.patterns, f.Packages...)
	for selector, spec := range f.Overrides {
		ws.addRule(selector, spec)
	}
	return ws
}

func (ws *workspace) addManifest(data []byte) {
	m, err := ParseManifest(data)
	var f struct {
		Overrides map[string]json.RawMessage `json:"overrides"`
		PNPM      struct {
			Overrides map[string]json.RawMessage `json:"overrides"`
		} `json:"pnpm"`
	}
	if err != nil || json.Unmarshal(data, &f) != nil {
		ws.unknown = true
		return
	}
	ws.manifest, ws.patterns = m, m.Workspaces
	for _, r := range m.Resolutions {
		ws.addRule(r.Pattern, r.Spec)
	}
	for _, rules := range []map[string]json.RawMessage{f.Overrides, f.PNPM.Overrides} {
		for selector, raw := range rules {
			// An object has rules for the dependencies of the package, and
			// "." for the package itself.
			var nested map[string]json.RawMessage
			if json.Unmarshal(raw, &nested) == nil {
				var ok bool
				if raw, ok = nested["."]; !ok {
					continue
				}
			}
			var spec string
			if json.Unmarshal(raw, &spec) != nil {
				ws.unknown = true
				continue
			}
			ws.addRule(selector, spec)
		}
	}
}

// expand replaces "$name" in the overrides by what the package.json declares
// for that name.
func (ws *workspace) expand() {
	for i, o := range ws.rules {
		if ref, ok := strings.CutPrefix(o.spec, "$"); ok {
			if specs, _ := ws.manifest.Specs(ref); len(specs) > 0 {
				ws.rules[i].spec = strings.TrimSpace(specs[0])
			}
		}
	}
}

// addRule adds an override if it applies to direct dependencies: "name",
// "name@range" or "**/name", but not "parent/name" or "parent>name". The
// range is not compared.
func (ws *workspace) addRule(selector, spec string) {
	name := strings.TrimPrefix(strings.TrimSpace(selector), "**/")
	if name == "" {
		return
	}
	rest := ""
	if at := strings.IndexByte(name[1:], '@'); at >= 0 {
		name, rest = name[:at+1], name[at+2:]
	}
	if strings.Contains(name, ">") || checkName(name) != nil {
		return
	}
	// In "parent@1>name" a name follows the ">", and a version in "name@>1".
	if i := strings.LastIndexByte(rest, '>'); i > 0 && !strings.ContainsRune(" |", rune(rest[i-1])) {
		return
	}
	ws.rules = append(ws.rules, replacement{name, strings.TrimSpace(spec)})
}
