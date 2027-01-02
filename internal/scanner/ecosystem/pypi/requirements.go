// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/version/pep440"
)

// Limits of the requirements file parser.
const (
	maxIncludeDepth = 16
	maxIncludeFiles = 256
	maxLineLength   = 64 << 10
)

// reqEntry is one requirement line of a requirements or constraints file.
type reqEntry struct {
	req        domain.Requirement
	set        pep440.SpecifierSet
	version    string // pinned version, empty when unresolved
	constraint bool
	// pin is the constraint of a command that the version comes from.
	pin *reqEntry
	// separate is set for a dependency of another environment than that of
	// the project, such as the build. Constraints do not apply to it.
	separate bool
	// python is the "python" constraint of a Poetry dependency.
	python string
	// via lists the "# via" annotations written by pip-compile and
	// uv pip compile; hasVia is set when the line has any.
	via    []string
	hasVia bool
}

// reqParser parses a requirements file and the files it includes.
type reqParser struct {
	ctx     context.Context
	fsys    fs.FS
	visited map[string]bool // files, for the coverage of the index options
	// done has the files read as requirements (false) and as constraints
	// (true). One file can be both.
	done    map[string]map[bool]bool
	entries []*reqEntry
	regs    []domain.RegistryRef
}

// registryOptions are the options that say where pip finds packages.
var registryOptions = map[string]domain.RegistryKind{
	"--index-url":       domain.RegistryIndex,
	"--extra-index-url": domain.RegistryExtraIndex,
	"--find-links":      domain.RegistryFindLinks,
	"--trusted-host":    domain.RegistryTrustedHost,
}

var (
	// commentRe is pip's COMMENT_RE: a "#" at the start of the line or
	// after whitespace starts a comment.
	commentRe = regexp.MustCompile(`(^|\s+)#.*$`)
	// envVarRe is pip's ENV_VAR_RE. Variables are never expanded: the
	// environment of the scanning machine says nothing about the project.
	envVarRe = regexp.MustCompile(`\$\{[A-Z0-9_]+\}`)
	hashRe   = regexp.MustCompile(`^[a-z0-9]+:[0-9a-fA-F]+$`)
	viaRe    = regexp.MustCompile(`^via(\s+|$)`)
)

// parseRequirements parses a pip requirements file
// (https://pip.pypa.io/en/stable/reference/requirements-file-format/).
func parseRequirements(ctx context.Context, fsys fs.FS, p string) (*domain.ParseResult, error) {
	rp, err := readRequirements(ctx, fsys, p)
	if err != nil {
		return nil, err
	}
	return rp.build()
}

// readRequirements reads a file that its name and content make a requirements
// file.
func readRequirements(ctx context.Context, fsys fs.FS, p string) (*reqParser, error) {
	kind := requirementsKindOf(p)
	switch kind {
	case notRequirements:
		return nil, fmt.Errorf("%s: %w", p, domain.ErrNotDependencyFile)
	case maybeRequirements, maybeConstraints:
		data, err := readFile(fsys, p)
		if err != nil {
			return nil, err
		}
		if !looksLikeRequirements(data) {
			return nil, fmt.Errorf("%s: %w", p, domain.ErrNotDependencyFile)
		}
	case anyText:
		data, err := readText(fsys, p)
		if err != nil {
			return nil, err
		}
		if data == nil {
			return nil, fmt.Errorf("%s: %w", p, domain.ErrNotDependencyFile)
		}
	}
	rp := newReqParser(ctx, fsys)
	err := rp.file(p, kind == maybeConstraints, 0)
	if isInput(p) && kind != maybeConstraints {
		err = rp.leaveCompiled(p, err)
	}
	if err != nil {
		return nil, err
	}
	return rp, nil
}

func newReqParser(ctx context.Context, fsys fs.FS) *reqParser {
	return &reqParser{ctx: ctx, fsys: fsys, visited: map[string]bool{}}
}

// ParseNamed implements [scanner.NamedParser]: it reads a requirements file
// that a command names. Neither its name nor its content is asked whether it
// is one. The constraints of the command apply to it, but not to a file with
// another format, such as the pyproject.toml that uv takes as well.
func (Adapter) ParseNamed(ctx context.Context, fsys fs.FS, p string, use scanner.NamedUse) (*domain.ParseResult, error) {
	if parse := parserOf(p); parse != nil {
		return parse(ctx, fsys, p)
	}
	// A file that is found without the command as well is read in the same way.
	rp, err := readRequirements(ctx, fsys, p)
	if use.Constraint || errors.Is(err, domain.ErrNotDependencyFile) {
		rp = newReqParser(ctx, fsys)
		err = rp.file(p, use.Constraint, 0)
	}
	if err != nil {
		return nil, err
	}
	if err := rp.constrain(use.Constraints); err != nil {
		return nil, err
	}
	return rp.build()
}

// constrain applies constraints files to the requirements without a version.
// Each of sets has those of one way to install the file, and what one of them
// pins is a version that gets installed. A requirement that one leaves open
// stays open as well.
func (rp *reqParser) constrain(sets [][]string) error {
	files := map[string][]*reqEntry{}
	pins := make([]map[string][]*reqEntry, len(sets))
	for i, set := range sets {
		pins[i] = map[string][]*reqEntry{}
		for _, p := range set {
			if _, ok := files[p]; !ok {
				c := newReqParser(rp.ctx, rp.fsys)
				if err := c.file(p, true, 0); err != nil {
					if rp.ctx.Err() != nil {
						return rp.ctx.Err()
					}
					c = newReqParser(rp.ctx, rp.fsys) // reported on its own
				}
				files[p] = c.entries
				// Its indexes are asked for all files of the command.
				for _, r := range c.regs {
					if !rp.visited[r.Location.Path] {
						rp.regs = append(rp.regs, r)
					}
				}
				maps.Copy(rp.visited, c.visited)
			}
			addPins(pins[i], files[p])
		}
		addPins(pins[i], rp.entries)
	}
	if len(files) == 0 {
		return nil
	}
	var out []*reqEntry
	for _, e := range rp.entries {
		if err := rp.ctx.Err(); err != nil {
			return err
		}
		if e.constraint || e.separate || e.version != "" || e.req.Kind != domain.RequirementRegistry {
			out = append(out, e)
			continue
		}
		open := false
		var pinned []*reqEntry
		for _, byName := range pins {
			c := constraintPin(byName[normalizeName(e.req.Name)], e.set)
			switch {
			case c == nil:
				open = true
			case !slices.ContainsFunc(pinned, func(o *reqEntry) bool { return o.version == c.version }):
				with := *e
				with.version, with.pin = c.version, c
				pinned = append(pinned, &with)
			}
		}
		if open {
			out = append(out, e) // first: equal entries are reported like this one
		}
		out = append(out, pinned...)
	}
	rp.entries = out
	return nil
}

// addPins adds the constraints among entries that pin a version to pins.
func addPins(pins map[string][]*reqEntry, entries []*reqEntry) {
	for _, e := range entries {
		if e.constraint && e.version != "" {
			n := normalizeName(e.req.Name)
			pins[n] = append(pins[n], e)
		}
	}
}

// file parses one file. constraint is set for files included with -c.
func (rp *reqParser) file(p string, constraint bool, depth int) error {
	if err := rp.ctx.Err(); err != nil {
		return err
	}
	if rp.done[p][constraint] {
		// Already parsed: a diamond or a cycle of includes.
		return nil
	}
	if depth > maxIncludeDepth {
		return fmt.Errorf("%s: includes are nested deeper than %d levels", p, maxIncludeDepth)
	}
	if !rp.visited[p] && len(rp.visited) >= maxIncludeFiles {
		return fmt.Errorf("%s: more than %d requirements files are included", p, maxIncludeFiles)
	}
	rp.visited[p] = true
	if rp.done == nil {
		rp.done = map[string]map[bool]bool{}
	}
	if rp.done[p] == nil {
		rp.done[p] = map[bool]bool{}
	}
	rp.done[p][constraint] = true
	data, err := readFile(rp.fsys, p)
	if err != nil {
		return err
	}
	var (
		current *reqEntry // last requirement, for "# via" blocks
		inVia   bool
	)
	for _, ll := range joinLines(string(data)) {
		if len(ll.text) > maxLineLength {
			return fmt.Errorf("%s:%d: line is longer than %d bytes", p, ll.line, maxLineLength)
		}
		comment := ""
		if loc := commentRe.FindStringIndex(ll.text); loc != nil {
			comment = strings.TrimSpace(ll.text[loc[0]:])
			comment = strings.TrimSpace(strings.TrimPrefix(comment, "#"))
		}
		text := strings.TrimSpace(commentRe.ReplaceAllString(ll.text, ""))
		if text == "" {
			switch {
			case current != nil && viaRe.MatchString(comment):
				current.hasVia = true
				current.via = append(current.via, splitVia(strings.TrimSpace(comment[3:]))...)
				inVia = true
			case current != nil && inVia && comment != "" && startsWithSpace(ll.text):
				current.via = append(current.via, splitVia(comment)...)
			default:
				inVia = false
			}
			continue
		}
		inVia = false
		current = nil
		e, err := rp.line(p, ll.line, text, constraint, depth)
		if err != nil {
			return fmt.Errorf("%s:%d: %w", p, ll.line, err)
		}
		if e == nil {
			continue
		}
		if viaRe.MatchString(comment) {
			e.hasVia = true
			e.via = append(e.via, splitVia(strings.TrimSpace(comment[3:]))...)
			inVia = true
		}
		rp.entries = append(rp.entries, e)
		current = e
	}
	return nil
}

func startsWithSpace(s string) bool {
	return s != "" && (s[0] == ' ' || s[0] == '\t')
}

// splitVia splits the names of a via annotation ("flask, jinja2" or one
// name per line).
func splitVia(s string) []string {
	var out []string
	for item := range strings.SplitSeq(s, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

type logicalLine struct {
	line int // 1-based number of the first physical line
	text string
}

// joinLines splits data into logical lines like pip's join_lines: a line
// ending in a backslash continues on the next line, and a comment line
// ends a continuation.
func joinLines(data string) []logicalLine {
	data = strings.ReplaceAll(data, "\r\n", "\n")
	data = strings.ReplaceAll(data, "\r", "\n")
	data = strings.TrimSuffix(data, "\n")
	var (
		out   []logicalLine
		buf   []string
		start int
	)
	if data == "" {
		return nil
	}
	for i, line := range strings.Split(data, "\n") {
		n := i + 1
		isComment := commentRe.MatchString(line) && commentRe.FindStringIndex(line)[0] == 0
		if !strings.HasSuffix(line, `\`) || isComment {
			if isComment {
				line = " " + line
			}
			if buf != nil {
				buf = append(buf, line)
				out = append(out, logicalLine{start, strings.Join(buf, "")})
				buf = nil
			} else {
				out = append(out, logicalLine{n, line})
			}
			continue
		}
		if buf == nil {
			start = n
		}
		buf = append(buf, strings.Trim(line, `\`))
	}
	if buf != nil {
		out = append(out, logicalLine{start, strings.Join(buf, "")})
	}
	return out
}

// lineOption is one option of a requirements file line.
type lineOption struct {
	name, value string
}

// Options pip accepts in requirements files. The value says whether the
// option takes an argument.
var lineOptions = map[string]bool{
	"-i": true, "--index-url": true, "--extra-index-url": true, "--no-index": false,
	"-c": true, "--constraint": true, "-r": true, "--requirement": true,
	"-e": true, "--editable": true, "-f": true, "--find-links": true,
	"--no-binary": true, "--only-binary": true, "--prefer-binary": false,
	"--require-hashes": false, "--pre": false, "--trusted-host": true,
	"--use-feature": true,
	// Per-requirement options.
	"--hash": true, "--global-option": true, "--config-settings": true,
}

var shortAlias = map[string]string{
	"-i": "--index-url", "-c": "--constraint", "-r": "--requirement",
	"-e": "--editable", "-f": "--find-links",
}

// parseOptions parses option tokens such as "-r", "file", "--hash=x".
func parseOptions(tokens []string) ([]lineOption, error) {
	var out []lineOption
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		name, value, hasValue := tok, "", false
		if strings.HasPrefix(tok, "--") {
			if j := strings.IndexByte(tok, '='); j >= 0 {
				name, value, hasValue = tok[:j], tok[j+1:], true
			}
		} else if strings.HasPrefix(tok, "-") && len(tok) > 2 {
			name, value, hasValue = tok[:2], strings.TrimPrefix(tok[2:], "="), true
		}
		takes, ok := lineOptions[name]
		if !ok {
			return nil, fmt.Errorf("unsupported option %q", name)
		}
		if long, ok := shortAlias[name]; ok {
			name = long
		}
		if !takes {
			if hasValue {
				return nil, fmt.Errorf("option %s takes no value", name)
			}
			out = append(out, lineOption{name: name})
			continue
		}
		if !hasValue {
			if i+1 >= len(tokens) {
				return nil, fmt.Errorf("option %s needs a value", name)
			}
			i++
			value = tokens[i]
		}
		if value == "" {
			return nil, fmt.Errorf("option %s needs a value", name)
		}
		out = append(out, lineOption{name: name, value: value})
	}
	return out, nil
}

// breakArgsOptions splits a line into the requirement and its options like
// pip: the options start at the first token that begins with "-".
func breakArgsOptions(line string) (string, []string) {
	tokens := strings.Fields(line)
	for i, t := range tokens {
		if strings.HasPrefix(t, "-") {
			return strings.Join(tokens[:i], " "), tokens[i:]
		}
	}
	return strings.Join(tokens, " "), nil
}

// line handles one logical line without comments. It returns the entry
// for a requirement line and nil for option lines.
func (rp *reqParser) line(p string, n int, text string, constraint bool, depth int) (*reqEntry, error) {
	args, optTokens := breakArgsOptions(text)
	opts, err := parseOptions(optTokens)
	if err != nil {
		return nil, err
	}
	loc := domain.Location{Path: p, Line: n}
	if args == "" {
		for _, o := range opts {
			if kind, ok := registryOptions[o.name]; ok {
				rp.regs = append(rp.regs, domain.RegistryRef{Ecosystem: domain.EcosystemPyPI, Kind: kind, URL: o.value, Location: loc})
			}
			switch o.name {
			case "--requirement", "--constraint":
				target, err := includePath(p, o.value)
				if err != nil {
					return nil, err
				}
				// Like pip, -r inside a constraints file includes
				// requirements and -c always includes constraints.
				if err := rp.file(target, o.name == "--constraint", depth+1); err != nil {
					return nil, err
				}
			case "--editable":
				e, err := directEntry(o.value, loc, true)
				if err != nil {
					return nil, err
				}
				e.constraint = constraint
				return e, nil
			case "--hash", "--global-option", "--config-settings":
				return nil, fmt.Errorf("option %s must follow a requirement", o.name)
			}
		}
		return nil, nil
	}
	var hashes []string
	for _, o := range opts {
		switch o.name {
		case "--hash":
			if !hashRe.MatchString(o.value) {
				return nil, fmt.Errorf("invalid hash %q", o.value)
			}
			hashes = append(hashes, o.value)
		case "--requirement", "--constraint", "--editable":
			return nil, fmt.Errorf("option %s cannot follow a requirement", o.name)
		}
	}
	e, err := requirementEntry(args, loc)
	if err != nil {
		return nil, err
	}
	e.req.Hashes = hashes
	e.constraint = constraint
	return e, nil
}

// includePath resolves the target of -r or -c relative to the including
// file. Only files inside the scan root can be followed.
func includePath(from, target string) (string, error) {
	switch {
	case strings.Contains(target, "://"):
		return "", fmt.Errorf("include %q is a URL; remote requirements files are never fetched", target)
	case envVarRe.MatchString(target):
		return "", fmt.Errorf("include %q uses an environment variable, which is never expanded", target)
	case strings.HasPrefix(target, "/"), strings.Contains(target, `\`), len(target) > 1 && target[1] == ':':
		return "", fmt.Errorf("include %q is not a relative path inside the scan root", target)
	}
	p := path.Join(path.Dir(from), target)
	if p == ".." || strings.HasPrefix(p, "../") || !fs.ValidPath(p) {
		return "", fmt.Errorf("include %q leaves the scan root", target)
	}
	return p, nil
}

// archiveSuffixes are the file name endings pip treats as archives.
var archiveSuffixes = []string{".whl", ".zip", ".tar.gz", ".tgz", ".tar", ".tar.bz2", ".tbz", ".tar.xz", ".txz", ".tlz", ".tar.lz", ".tar.lzma"}

// looksLikePath reports whether a requirement is a local path for pip.
func looksLikePath(s string) bool {
	if strings.ContainsAny(s, `/\`) || strings.HasPrefix(s, ".") {
		return true
	}
	lower := strings.ToLower(s)
	for _, suf := range archiveSuffixes {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return false
}

// looksLikeURL reports whether s is a URL or VCS reference.
func looksLikeURL(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "://") || strings.HasPrefix(lower, "file:") ||
		strings.HasPrefix(lower, "git+") || strings.HasPrefix(lower, "hg+") ||
		strings.HasPrefix(lower, "svn+") || strings.HasPrefix(lower, "bzr+")
}

// requirementEntry parses a requirement: a PEP 508 specification, a bare
// URL or a local path.
func requirementEntry(args string, loc domain.Location) (*reqEntry, error) {
	if looksLikeURL(args) || (looksLikePath(args) && !strings.Contains(args, "@")) {
		return directEntry(args, loc, false)
	}
	if envVarRe.MatchString(args) {
		// The text cannot be interpreted without the environment.
		i := 0
		for i < len(args) && isNameByte(args[i]) {
			i++
		}
		name := args[:i]
		if !validName(name) {
			return nil, fmt.Errorf("requirement %q uses an environment variable in its name", args)
		}
		return &reqEntry{req: domain.Requirement{
			Name: name, Specifier: strings.TrimSpace(args[len(name):]),
			Kind: domain.RequirementRegistry, Location: loc,
		}}, nil
	}
	r, err := parsePEP508(args)
	if err != nil {
		return nil, err
	}
	e := &reqEntry{set: r.Set, req: domain.Requirement{
		Name: r.Name, Specifier: r.Specifier, Extras: r.Extras, Marker: r.Marker,
		Kind: domain.RequirementRegistry, Location: loc,
	}}
	if r.URL != "" {
		e.req.Kind = sourceKind(r.URL)
		e.req.Source = stripCredentials(r.URL)
		return e, nil
	}
	if v, err := pinnedVersion(r.Set); err == nil {
		e.version = v
	}
	return e, nil
}

// directEntry handles an editable requirement, a bare URL or a local path.
// Such requirements are never resolved to a registry version: the code
// that gets installed is whatever the URL or path holds.
func directEntry(target string, loc domain.Location, editable bool) (*reqEntry, error) {
	sep := ";"
	if looksLikeURL(target) {
		sep = "; "
	}
	marker := ""
	if i := strings.Index(target, sep); i >= 0 {
		target, marker = strings.TrimSpace(target[:i]), strings.TrimSpace(target[i+len(sep):])
	}
	// "name[extras] @ url" with -e, or an extras suffix on a path.
	name := ""
	var extras []string
	if i := strings.Index(target, "@"); i > 0 && !looksLikeURL(target[:i]) && validName(strings.TrimSpace(target[:i])) && !strings.Contains(target[:i], "/") {
		name, target = strings.TrimSpace(target[:i]), strings.TrimSpace(target[i+1:])
	}
	if frag := fragment(target, "egg"); frag != "" {
		egg := frag
		if j := strings.IndexByte(egg, '['); j >= 0 {
			for e := range strings.SplitSeq(strings.TrimSuffix(egg[j+1:], "]"), ",") {
				if e = strings.TrimSpace(e); e != "" {
					extras = append(extras, e)
				}
			}
			egg = egg[:j]
		}
		if name == "" && validName(egg) {
			name = egg
		}
	}
	if !looksLikeURL(target) && strings.HasSuffix(target, "]") {
		if j := strings.LastIndexByte(target, '['); j > 0 {
			for e := range strings.SplitSeq(target[j+1:len(target)-1], ",") {
				if e = strings.TrimSpace(e); e != "" {
					extras = append(extras, e)
				}
			}
			target = target[:j]
		}
	}
	if target == "" {
		return nil, errors.New("empty requirement target")
	}
	kind := domain.RequirementPath
	if looksLikeURL(target) {
		kind = sourceKind(target)
	}
	return &reqEntry{req: domain.Requirement{
		Name: name, Extras: extras, Marker: marker, Kind: kind,
		Source: stripCredentials(target), Editable: editable, Location: loc,
	}}, nil
}

// fragment returns the value of key in the "#a=b&c=d" fragment of a URL.
func fragment(u, key string) string {
	i := strings.IndexByte(u, '#')
	if i < 0 {
		return ""
	}
	for kv := range strings.SplitSeq(u[i+1:], "&") {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v
		}
	}
	return ""
}

// maxCoverage bounds the index declarations times the included files.
const maxCoverage = 100_000

// registries returns the declared registries. pip applies the index options
// of every file to the whole run, so each index is also recorded for the
// other files of the include tree.
func (rp *reqParser) registries() ([]domain.RegistryRef, error) {
	out := rp.regs
	if len(rp.visited) < 2 {
		return out, nil
	}
	files := sortedKeys(rp.visited)
	seen := map[domain.RegistryRef]bool{}
	for _, r := range rp.regs {
		if r.Kind != domain.RegistryIndex && r.Kind != domain.RegistryExtraIndex {
			continue
		}
		id := domain.RegistryRef{Kind: r.Kind, URL: r.URL, Location: domain.Location{Path: r.Location.Path}}
		if seen[id] {
			continue
		}
		seen[id] = true
		if len(seen)*len(files) > maxCoverage {
			return nil, fmt.Errorf("%s: too many index options in the included files", r.Location.Path)
		}
		for _, f := range files {
			if f != r.Location.Path {
				r.Covers = f
				out = append(out, r)
			}
		}
	}
	return out, nil
}

// build resolves the parsed entries into a parse result.
func (rp *reqParser) build() (*domain.ParseResult, error) {
	b := newBuilder(rp.ctx)
	regs, err := rp.registries()
	if err != nil {
		return nil, err
	}
	b.regs = regs
	// Constraints pin the version of a requirement that does not pin one
	// itself, exactly like pip uses them.
	pins := map[string][]*reqEntry{}
	addPins(pins, rp.entries)
	keys := make([]string, len(rp.entries))
	byName := map[string][]string{}
	for i, e := range rp.entries {
		if e.constraint || e.req.Kind != domain.RequirementRegistry {
			continue
		}
		version := e.version
		locs := []domain.Location{e.req.Location}
		if e.pin != nil {
			locs = append(locs, e.pin.req.Location)
		}
		if version == "" && !e.separate {
			if c := constraintPin(pins[normalizeName(e.req.Name)], e.set); c != nil {
				version = c.version
				locs = append(locs, c.req.Location)
			}
		}
		if version == "" {
			continue
		}
		key, err := b.addFrom(e.req.Name, version, nil, e.req.Scope, domain.RelationshipUnknown, locs[0],
			domain.Origin{Integrity: strings.Join(e.req.Hashes, " ")})
		if err != nil {
			return nil, err
		}
		for _, l := range locs[1:] {
			if _, err := b.add(e.req.Name, version, nil, e.req.Scope, domain.RelationshipUnknown, l); err != nil {
				return nil, err
			}
		}
		keys[i] = key
		n := normalizeName(e.req.Name)
		byName[n] = append(byName[n], key)
	}
	for i, e := range rp.entries {
		if e.constraint {
			continue
		}
		r := e.req
		r.Package = keys[i]
		b.requirement(r)
		if keys[i] == "" {
			continue
		}
		direct := !e.hasVia
		for _, v := range e.via {
			if viaIsSource(v) {
				direct = true
				continue
			}
			parents := byName[normalizeName(viaName(v))]
			if len(parents) == 0 && path.Ext(e.req.Location.Path) == ".lock" {
				// Rye names the project, which the file has as "-e file:.".
				direct = true
				continue
			}
			for _, parent := range parents {
				if err := b.edge(parent, keys[i], domain.ScopeUnknown); err != nil {
					return nil, err
				}
			}
		}
		if direct {
			if err := b.root(keys[i]); err != nil {
				return nil, err
			}
		} else if p, ok := b.g.Package(keys[i]); ok && p.Relationship == domain.RelationshipUnknown {
			p.Relationship = domain.RelationshipTransitive
		}
	}
	return b.result()
}

// constraintPin returns the single constraint that pins a version allowed
// by set, or nil when there is none or the constraints disagree.
func constraintPin(cands []*reqEntry, set pep440.SpecifierSet) *reqEntry {
	var found *reqEntry
	for _, c := range cands {
		if !satisfies(set, c.version) {
			continue
		}
		if found != nil && found.version != c.version {
			return nil
		}
		if found == nil {
			found = c
		}
	}
	return found
}

// viaIsSource reports whether a via annotation names an input file (the
// project's own declaration) rather than a package, for example
// "-r requirements.in" or "my-project (pyproject.toml)".
func viaIsSource(v string) bool {
	if i := strings.IndexByte(v, '('); i >= 0 {
		v = strings.TrimSuffix(strings.TrimSpace(v[i+1:]), ")")
	}
	return strings.HasPrefix(v, "-") || strings.ContainsAny(v, "/\\") ||
		strings.HasSuffix(v, ".toml") || strings.HasSuffix(v, ".cfg") ||
		strings.HasSuffix(v, ".py") || strings.HasSuffix(v, ".in") || strings.HasSuffix(v, ".txt")
}

// viaName extracts the package name of a via annotation such as
// "coverage[toml]" or "pytest (pyproject.toml)".
func viaName(v string) string {
	if i := strings.IndexAny(v, " [("); i >= 0 {
		v = v[:i]
	}
	return v
}
