// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// newToolParser returns a parser for the configuration file p of a tool that
// installs into environments of its own.
func newToolParser(ctx context.Context, fsys fs.FS, p string) *manifestParser {
	m := &manifestParser{
		reqParser: reqParser{ctx: ctx, fsys: fsys, visited: map[string]bool{}},
		path:      p, sources: map[string][]*depSource{}, lock: &lockRecord{},
	}
	if data, err := readFile(fsys, sibling(p, pyproject)); err == nil {
		var x struct {
			Project struct {
				Name string `toml:"name"`
			} `toml:"project"`
		}
		// One that cannot be read is reported by the scan on its own.
		if _, err := toml.Decode(string(data), &x); err == nil {
			m.self = normalizeName(x.Project.Name)
		}
	}
	return m
}

// parseToolFile parses a hatch.toml, pixi.toml, uv.toml or tox.toml. Each
// holds what the pyproject.toml has in the table of the tool:
// https://hatch.pypa.io/latest/intro/#configuration,
// https://pixi.prefix.dev/latest/reference/pixi_manifest/,
// https://docs.astral.sh/uv/concepts/configuration-files/ and
// https://tox.wiki/en/latest/reference/config.html.
func parseToolFile(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	var t map[string]any
	if _, err = toml.Decode(string(data), &t); err == nil {
		m := newToolParser(ctx, fsys, p)
		r := &indexRefs{path: p, data: data}
		switch path.Base(p) {
		case hatchTOML:
			m.tools.hatch = hatchIndexes(t, r)
			err = m.hatch("", t)
		case pixiTOML:
			m.asks = pixiIndexes(t, r)
			m.pixiLock = readPixiRecord(fsys, sibling(p, pixiLock))
			err = m.pixi("", t)
		case uvTOML:
			// The other settings with dependencies, such as constraints, are
			// ignored by uv in this file or install nothing.
			m.asks = uvIndexes(t, r)
			err = m.extraBuildRequires(t, "")
		case toxTOML:
			err = m.toxTable(t)
		}
		if err == nil {
			m.regs = append(m.regs, r.refs...)
			return m.build()
		}
	}
	return nil, fmt.Errorf("%s: %w", p, err)
}

// withHatchTOML returns the [tool] table with the settings of the hatch.toml
// next to the file. Its top-level keys replace those of [tool.hatch].
func (m *manifestParser) withHatchTOML(tool map[string]any) map[string]any {
	data, err := readFile(m.fsys, sibling(m.path, hatchTOML))
	if err != nil {
		return tool
	}
	var t map[string]any
	if _, err := toml.Decode(string(data), &t); err != nil {
		return tool // reported by the scan on its own
	}
	hatch := map[string]any{}
	if old, ok := tool["hatch"].(map[string]any); ok {
		maps.Copy(hatch, old)
	}
	maps.Copy(hatch, t)
	out := maps.Clone(tool)
	if out == nil {
		out = map[string]any{}
	}
	out["hatch"] = hatch
	return out
}

var (
	// toxFactorRe matches the condition in front of a line, such as
	// "py312,!lint: ". A URL has no space after its colon.
	toxFactorRe = regexp.MustCompile(`^[A-Za-z0-9_{}.!, \t-]+:(?:[ \t]+|$)`)
	// toxRefRe matches a reference to the dependencies of another section,
	// which are read there.
	toxRefRe  = regexp.MustCompile(`^\{\[[^\]]+\][ \t]*deps[ \t]*\}$`)
	toxRootRe = regexp.MustCompile(`\{(?:toxinidir|tox_root)\}[/\\]?`)
	// toxSectionRe matches the sections that only a file of tox has.
	toxSectionRe = regexp.MustCompile(`(?m)^[ \t]*\[(?:tox|testenv)[\]:]`)
)

// parseToxINI parses a tox.ini. Many projects only keep the settings of
// other tools there, which may follow other rules.
func parseToxINI(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	m := newToolParser(ctx, fsys, p)
	if toxSectionRe.Match(data) {
		sections, err := readINI(data)
		if err == nil {
			err = m.toxINI(sections, sections["tox"])
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	return m.build()
}

// toxINI adds the dependencies of the environments of tox and those of tox
// itself, which are in the section core. Any section can hold "deps" that an
// environment refers to.
func (m *manifestParser) toxINI(sections map[string][]iniValue, core []iniValue) error {
	add := func(v iniValue) error {
		text, line := "", 0
		for _, l := range v.lines {
			if line == 0 {
				line = l.n
			}
			if rest, ok := strings.CutSuffix(l.text, `\`); ok {
				text += rest
				continue
			}
			if err := m.toxLine(text+l.text, line); err != nil {
				return err
			}
			text, line = "", 0
		}
		return m.toxLine(text, line)
	}
	for _, v := range core {
		if v.key == "requires" {
			if err := add(v); err != nil {
				return err
			}
		}
	}
	for _, name := range sortedKeys(sections) {
		for _, v := range sections[name] {
			if v.key == "deps" {
				if err := add(v); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// toxLine adds one line of a list of tox: a requirement or an option of pip.
// Constraints install nothing, and which environments they are for is not
// followed, so a dependency they pin stays without a version. A line that
// cannot be read is an unresolved entry with its text: it is about the tests
// of the project, not about what it ships.
func (m *manifestParser) toxLine(text string, line int) error {
	text = strings.TrimSpace(commentRe.ReplaceAllString(text, ""))
	text = strings.TrimSpace(text[len(toxFactorRe.FindString(text)):])
	if text == "" || toxRefRe.MatchString(text) {
		return nil
	}
	loc := domain.Location{Path: m.path, Line: line}
	text = strings.ReplaceAll(text, `\#`, "#") // not a comment for tox
	text = toxRootRe.ReplaceAllString(text, "./")
	args, tokens := breakArgsOptions(text)
	opts, err := parseOptions(tokens)
	if err == nil && args == "" {
		for _, o := range opts {
			switch o.name {
			case "--requirement":
				if err := m.toxRequirements(o.value, loc); err != nil {
					return err
				}
			case "--editable":
				m.toxEntry(o.value, loc, true)
			}
		}
		return nil
	}
	m.toxEntry(text, loc, false)
	return nil
}

func (m *manifestParser) toxEntry(text string, loc domain.Location, editable bool) {
	var e *reqEntry
	var err error
	switch args, _ := breakArgsOptions(text); {
	case editable:
		e, err = directEntry(text, loc, true)
	case strings.Contains(text, "{"):
		e, err = templateEntry(text)
	default:
		e, err = requirementEntry(args, loc)
	}
	if err != nil {
		e = unreadEntry(text)
	}
	if e.req.Kind == domain.RequirementPath && e.req.Name == "" && path.Clean(e.req.Source) == "." {
		return // the project itself
	}
	e.req.Location = loc
	m.separate(e, domain.ScopeDev)
}

// unreadEntry is an entry for a text whose meaning is not known.
func unreadEntry(text string) *reqEntry {
	return &reqEntry{req: domain.Requirement{Kind: domain.RequirementPath, Source: hideCredentials(text)}}
}

// toxRequirements reads a requirements file that an environment installs,
// unless the scan reads it on its own.
func (m *manifestParser) toxRequirements(name string, loc domain.Location) error {
	p, err := includePath(m.path, name)
	if err == nil && !strings.Contains(name, "{") {
		if m.scanned(p) {
			return nil
		}
		if exists(m.fsys, p) {
			n := len(m.entries)
			if err := m.file(p, false, 0); err != nil {
				return err
			}
			for _, e := range m.entries[n:] {
				e.req.Scope = domain.ScopeDev
			}
			return nil
		}
	}
	e := unreadEntry("-r " + name)
	e.req.Location = loc
	m.separate(e, domain.ScopeDev)
	return nil
}

// toxTable adds the dependencies in the TOML configuration of tox: a
// tox.toml or [tool.tox], which can also hold the text of a tox.ini.
func (m *manifestParser) toxTable(t map[string]any) error {
	if ini, ok := t["legacy_tox_ini"].(string); ok {
		sections, err := readINI([]byte(ini))
		if err != nil {
			return fmt.Errorf("legacy_tox_ini: %w", err)
		}
		n := len(m.entries)
		if err := m.toxINI(sections, sections["tox"]); err != nil {
			return err
		}
		for _, e := range m.entries[n:] {
			if e.req.Location.Path == m.path {
				e.req.Location.Line = 0 // counted from the start of the text
			}
		}
	}
	if err := m.toxValue(t["requires"]); err != nil {
		return err
	}
	return m.toxDeps(t)
}

// toxDeps adds every "deps" below t: those of an environment are in
// env_run_base, env_pkg_base, env.NAME or env_base.NAME.
func (m *manifestParser) toxDeps(t map[string]any) error {
	for _, key := range sortedKeys(t) {
		if key == "deps" {
			if err := m.toxValue(t[key]); err != nil {
				return err
			}
		} else if sub, ok := t[key].(map[string]any); ok {
			if err := m.toxDeps(sub); err != nil {
				return err
			}
		}
	}
	return nil
}

// toxValue adds a list of dependencies. An entry can also be a table that
// chooses other entries, all of which are added, or that refers to a value
// that is read where it is.
func (m *manifestParser) toxValue(v any) error {
	switch v := v.(type) {
	case nil:
	case string:
		for line := range strings.SplitSeq(v, "\n") {
			if err := m.toxLine(line, 0); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range v {
			if err := m.toxValue(e); err != nil {
				return err
			}
		}
	case []map[string]any:
		for _, e := range v {
			if err := m.toxValue(e); err != nil {
				return err
			}
		}
	case map[string]any:
		if of, _ := v["of"].([]any); v["replace"] == "ref" && len(of) > 0 && of[len(of)-1] == "deps" {
			return nil
		}
		known := false
		for _, key := range []string{"then", "else", "default"} {
			if e, ok := v[key]; ok {
				known = true
				if err := m.toxValue(e); err != nil {
					return err
				}
			}
		}
		if !known {
			m.separate(unreadEntry(fmt.Sprintf("deps (replace = %q)", fmt.Sprint(v["replace"]))), domain.ScopeDev)
		}
	default:
		return fmt.Errorf("a list of dependencies has an entry of type %T", v)
	}
	return nil
}

// noxInstallRe matches the calls by which a noxfile installs packages:
// session.install and similar, also by the helpers projects write, and the
// commands of pip and uv.
var noxInstallRe = regexp.MustCompile(`\.[ \t]*(?:\w+_)?install[ \t]*\(|["']install["']`)

// parseNoxfile looks at a noxfile.py, which is code and never run. An
// unresolved entry says that its sessions install packages.
func parseNoxfile(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	b := newBuilder(ctx)
	code := setupCommentRe.ReplaceAllFunc(data, func([]byte) []byte { return nil })
	if at := noxInstallRe.FindIndex(code); at != nil {
		b.requirement(domain.Requirement{
			Kind: domain.RequirementPath, Source: "session.install (set by code)", Scope: domain.ScopeDev,
			Location: domain.Location{Path: p, Line: 1 + strings.Count(string(code[:at[0]]), "\n")},
		})
	}
	return b.result()
}
