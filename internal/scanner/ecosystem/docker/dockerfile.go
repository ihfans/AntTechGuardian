// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

const (
	// maxPhysicalLine is the longest line BuildKit reads (its line
	// scanner's token limit).
	maxPhysicalLine = 64 << 10
	// maxLogicalLine bounds an instruction joined from continuation
	// lines.
	maxLogicalLine = 1 << 20
	// maxStages bounds the build stages of one Dockerfile.
	maxStages = 1024
	// maxImageUses bounds the image references of one file.
	maxImageUses = 4096
)

// instructionNames lists the Dockerfile instructions. Any other
// instruction makes the file fail to parse, as it fails the build.
var instructionNames = map[string]bool{
	"add": true, "arg": true, "cmd": true, "copy": true, "entrypoint": true,
	"env": true, "expose": true, "from": true, "healthcheck": true,
	"label": true, "maintainer": true, "onbuild": true, "run": true,
	"shell": true, "stopsignal": true, "user": true, "volume": true,
	"workdir": true,
}

// knownFlags lists the flags of the instructions whose flags are read.
// An unknown flag on these instructions fails the parse: a future flag
// could name another image.
var knownFlags = map[string]map[string]bool{
	"from": {"platform": true},
	"copy": {"chown": true, "chmod": true, "from": true, "link": true, "exclude": true, "parents": true},
	"add":  {"chown": true, "chmod": true, "link": true, "keep-git-dir": true, "checksum": true, "unpack": true, "exclude": true},
	"run":  {"mount": true, "network": true, "security": true, "device": true},
}

// platformArgs are the build arguments BuildKit sets automatically from
// the build and target platforms. Their value depends on the build.
var platformArgs = map[string]bool{
	"TARGETPLATFORM": true, "TARGETOS": true, "TARGETARCH": true, "TARGETVARIANT": true,
	"BUILDPLATFORM": true, "BUILDOS": true, "BUILDARCH": true, "BUILDVARIANT": true,
}

var (
	directiveRe = regexp.MustCompile(`^#\s*([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(.+?)\s*$`)
	heredocRe   = regexp.MustCompile(`^(\d*)<<(-?)\s*([^<]*)$`)
	stageNameRe = regexp.MustCompile(`^[a-z][a-z0-9-_.]*$`)
)

// instruction is one logical line of a Dockerfile.
type instruction struct {
	line  int    // line number of the first physical line
	cmd   string // instruction name in lower case
	flags []string
	args  string // the rest after the flags, trimmed
	// heredocs are the here-documents of a RUN instruction, also as an
	// ONBUILD trigger.
	heredocs []string
}

// dockerfile is the result of reading the lines of a Dockerfile.
type dockerfile struct {
	escape       byte
	syntax       string
	syntaxLine   int
	instructions []instruction
}

// lexDockerfile splits a Dockerfile into instructions the way the
// BuildKit parser does: parser directives at the top, comment lines
// (also inside continuations) removed, continuation lines joined, and the
// bodies of here-documents skipped.
func lexDockerfile(ctx context.Context, data []byte) (*dockerfile, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New("file contains NUL bytes; it is not a text file")
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	lines := splitLines(data)
	df := &dockerfile{escape: '\\'}
	directives := true
	seen := map[string]bool{}
	cont := continuationRe(df.escape)
	for i := 0; i < len(lines); {
		if i%256 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		lineNo := i + 1
		raw := lines[i]
		i++
		if len(raw) > maxPhysicalLine {
			return nil, fmt.Errorf("line %d is longer than %d bytes", lineNo, maxPhysicalLine)
		}
		l := strings.TrimLeft(trimNewline(raw), " \t\v\f\r")
		if directives {
			m := directiveRe.FindStringSubmatch(l)
			key := ""
			if m != nil {
				key = strings.ToLower(m[1])
			}
			switch key {
			case "escape", "syntax", "check":
				if seen[key] {
					return nil, fmt.Errorf("line %d: only one %s parser directive can be used", lineNo, key)
				}
				seen[key] = true
				switch key {
				case "escape":
					if m[2] != "\\" && m[2] != "`" {
						return nil, fmt.Errorf("line %d: invalid escape token %q does not match ` or \\", lineNo, m[2])
					}
					df.escape = m[2][0]
					cont = continuationRe(df.escape)
				case "syntax":
					df.syntax, df.syntaxLine = m[2], lineNo
				}
				continue
			default:
				directives = false
			}
		}
		if isComment(l) {
			continue
		}
		l, eol := trimContinuation(l, cont)
		if eol && strings.TrimSpace(l) == "" {
			continue
		}
		var buf strings.Builder
		buf.WriteString(l)
		for !eol && i < len(lines) {
			r := lines[i]
			i++
			if len(r) > maxPhysicalLine {
				return nil, fmt.Errorf("line %d is longer than %d bytes", i, maxPhysicalLine)
			}
			r = trimNewline(r)
			if isComment(r) || strings.TrimSpace(r) == "" {
				continue
			}
			r, eol = trimContinuation(r, cont)
			buf.WriteString(r)
			if buf.Len() > maxLogicalLine {
				return nil, fmt.Errorf("line %d: instruction is longer than %d bytes", lineNo, maxLogicalLine)
			}
		}
		ins, err := splitInstruction(buf.String(), df.escape)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		ins.line = lineNo
		if !instructionNames[ins.cmd] {
			return nil, fmt.Errorf("line %d: unknown instruction %q", lineNo, ins.cmd)
		}
		if canContainHeredoc(ins, df.escape) {
			keep := ins.cmd == "run" || ins.cmd == "onbuild"
			for _, h := range heredocs(buf.String(), df.escape) {
				terminated := false
				var body strings.Builder
				for i < len(lines) {
					r := trimNewline(lines[i])
					i++
					if h.chomp {
						r = strings.TrimLeft(r, "\t")
					}
					if r == h.name {
						terminated = true
						break
					}
					if keep {
						body.WriteString(r + "\n")
					}
				}
				if !terminated {
					return nil, fmt.Errorf("line %d: unterminated here-document %q", lineNo, h.name)
				}
				if keep {
					ins.heredocs = append(ins.heredocs, body.String())
				}
			}
		}
		df.instructions = append(df.instructions, ins)
	}
	if len(df.instructions) == 0 {
		return nil, errors.New("file with no instructions")
	}
	return df, nil
}

// splitLines splits data after each "\n", keeping the line endings.
func splitLines(data []byte) []string {
	var lines []string
	s := string(data)
	for s != "" {
		i := strings.IndexByte(s, '\n')
		if i < 0 {
			lines = append(lines, s)
			break
		}
		lines = append(lines, s[:i+1])
		s = s[i+1:]
	}
	return lines
}

func trimNewline(s string) string { return strings.TrimRight(s, "\r\n") }

func isComment(s string) bool {
	s = strings.TrimLeft(s, " \t\v\f\r")
	return strings.HasPrefix(s, "#")
}

func continuationRe(escape byte) *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(string(escape)) + `[ \t]*$`)
}

// trimContinuation removes a trailing continuation character and reports
// whether the logical line ends here.
func trimContinuation(s string, re *regexp.Regexp) (string, bool) {
	if loc := re.FindStringIndex(s); loc != nil {
		return s[:loc[0]], false
	}
	return s, true
}

// splitInstruction splits a logical line into the instruction name, its
// leading "--flag" words and the remaining arguments.
func splitInstruction(line string, escape byte) (instruction, error) {
	line = strings.TrimSpace(line)
	cmd, rest := line, ""
	if i := strings.IndexAny(line, " \t\v\f\r"); i >= 0 {
		cmd, rest = line[:i], line[i+1:]
	}
	ins := instruction{cmd: strings.ToLower(cmd)}
	rest = strings.TrimLeft(rest, " \t\v\f\r")
	for strings.HasPrefix(rest, "--") {
		word, n, err := nextWord(rest, escape)
		if err != nil {
			return instruction{}, err
		}
		ins.flags = append(ins.flags, word)
		rest = strings.TrimLeft(rest[n:], " \t")
	}
	ins.args = strings.TrimSpace(rest)
	return ins, nil
}

// nextWord returns the first whitespace-separated word of s, with quotes
// and escapes kept as written, and the number of bytes it spans.
func nextWord(s string, escape byte) (string, int, error) {
	var quote byte
	i := 0
	for ; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == 0 && (c == ' ' || c == '\t'):
			return s[:i], i, nil
		case c == escape && quote != '\'' && i+1 < len(s):
			i++
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case c == quote:
			quote = 0
		}
	}
	if quote != 0 {
		return "", 0, fmt.Errorf("unterminated quote in %q", truncate(s))
	}
	return s, len(s), nil
}

// words splits s into whitespace-separated words, quotes kept.
func words(s string, escape byte) ([]string, error) {
	var out []string
	for {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			return out, nil
		}
		w, n, err := nextWord(s, escape)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
		s = s[n:]
	}
}

// heredoc is a here-document opened by an instruction.
type heredoc struct {
	name  string
	chomp bool
}

// canContainHeredoc reports whether here-documents are read for ins:
// RUN, COPY and ADD (also as ONBUILD triggers) in shell form.
func canContainHeredoc(ins instruction, escape byte) bool {
	if ins.cmd == "onbuild" {
		sub, err := splitInstruction(ins.args, escape)
		if err != nil {
			return false
		}
		ins = sub
	}
	switch ins.cmd {
	case "run", "copy", "add":
	default:
		return false
	}
	if strings.HasPrefix(ins.args, "[") {
		var v []string
		if json.Unmarshal([]byte(ins.args), &v) == nil {
			return false
		}
	}
	return strings.Contains(ins.args, "<<")
}

// heredocs returns the here-documents opened on a logical line, in order.
func heredocs(line string, escape byte) []heredoc {
	ws, err := words(line, escape)
	if err != nil {
		return nil
	}
	var out []heredoc
	for _, w := range ws {
		m := heredocRe.FindStringSubmatch(w)
		if m == nil || m[3] == "" {
			continue
		}
		name := strings.NewReplacer(`"`, "", `'`, "").Replace(m[3])
		if name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		out = append(out, heredoc{name: name, chomp: m[2] == "-"})
	}
	return out
}

func truncate(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// flagValue splits "--name=value" or "--name".
func flagValue(f string) (name, value string, hasValue bool) {
	name, value, hasValue = strings.Cut(strings.TrimPrefix(f, "--"), "=")
	return strings.ToLower(name), value, hasValue
}

// stage is one build stage of a Dockerfile.
type stage struct {
	name string // lower case, empty when unnamed
	line int
	// parents are the earlier stages FROM names: one, or several when
	// the name depends on a value the file does not give (FROM
	// binaries-$TARGETOS) and several stages fit it.
	parents []int
	// deps are the stages files are copied or mounted from.
	deps []int
}

// role says how an image is used in a Dockerfile.
type role int

const (
	roleBase     role = iota // FROM
	roleCopy                 // COPY --from
	roleMount                // RUN --mount=from=
	roleFrontend             // # syntax= parser directive
)

// imageUse is one image reference found in a file.
type imageUse struct {
	raw      string // as written
	expanded string // after substitution; may contain unknownMark
	line     int
	stage    int // index of the stage it belongs to, -1 for none
	role     role
	scope    domain.Scope
}

// parseDockerfile reads the image references of a Dockerfile.
func parseDockerfile(ctx context.Context, data []byte) ([]imageUse, error) {
	df, err := lexDockerfile(ctx, data)
	if err != nil {
		return nil, err
	}
	var uses []imageUse
	if df.syntax != "" {
		u, err := frontendUse(df.syntax, df.syntaxLine)
		if err != nil {
			return nil, err
		}
		uses = append(uses, u)
	}

	// Stage names, to tell a reference to a later stage from an image.
	stageAt := map[string]int{}
	n := 0
	for _, ins := range df.instructions {
		if ins.cmd != "from" {
			continue
		}
		f := strings.Fields(ins.args)
		if len(f) == 3 && strings.EqualFold(f[1], "as") {
			name := strings.ToLower(f[2])
			if !stageNameRe.MatchString(name) {
				return nil, fmt.Errorf("line %d: invalid name for build stage %q", ins.line, f[2])
			}
			if prev, ok := stageAt[name]; ok {
				return nil, fmt.Errorf("line %d: duplicate build stage name %q (first used for stage %d)", ins.line, name, prev)
			}
			stageAt[name] = n
		}
		n++
		if n > maxStages {
			return nil, fmt.Errorf("more than %d build stages", maxStages)
		}
	}

	global := map[string]variable{}
	for k := range platformArgs {
		global[k] = variable{state: varUnknown}
	}
	lookup := func(name string) variable { return global[name] }
	exp := &expander{lookup: lookup, dockerfile: true, escape: df.escape}

	var stages []stage
	for _, ins := range df.instructions {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		cur := len(stages) - 1
		if cur < 0 && ins.cmd != "arg" && ins.cmd != "from" {
			return nil, fmt.Errorf("line %d: %s before the first FROM: only ARG may precede FROM", ins.line, strings.ToUpper(ins.cmd))
		}
		if err := checkFlags(ins); err != nil {
			return nil, err
		}
		switch ins.cmd {
		case "arg":
			if cur >= 0 {
				// Stage-level arguments do not affect FROM, and COPY
				// --from and RUN --mount do not expand variables.
				continue
			}
			if err := declareArgs(ins, exp, global); err != nil {
				return nil, err
			}
		case "from":
			st, use, err := fromInstruction(ins, len(stages), stageAt, exp)
			if err != nil {
				return nil, err
			}
			stages = append(stages, st)
			if use != nil {
				uses = append(uses, *use)
			}
		case "copy":
			for _, f := range ins.flags {
				name, v, has := flagValue(f)
				if name != "from" {
					continue
				}
				if !has || v == "" {
					return nil, fmt.Errorf("line %d: --from needs a value", ins.line)
				}
				use, dep, err := sourceRef(ins.line, "--from", v, cur, true, stageAt, df.escape)
				if err != nil {
					return nil, err
				}
				if dep >= 0 {
					stages[cur].deps = append(stages[cur].deps, dep)
				}
				if use != nil {
					use.role = roleCopy
					uses = append(uses, *use)
				}
			}
		case "run":
			for _, f := range ins.flags {
				name, v, _ := flagValue(f)
				if name != "mount" {
					continue
				}
				from, err := mountFrom(ins.line, v)
				if err != nil {
					return nil, err
				}
				if from == "" {
					continue
				}
				use, dep, err := sourceRef(ins.line, "mount from", from, cur, false, stageAt, df.escape)
				if err != nil {
					return nil, err
				}
				if dep >= 0 {
					stages[cur].deps = append(stages[cur].deps, dep)
				}
				if use != nil {
					use.role = roleMount
					uses = append(uses, *use)
				}
			}
		}
		if len(uses) > maxImageUses {
			return nil, fmt.Errorf("more than %d image references", maxImageUses)
		}
	}
	if len(stages) == 0 {
		return nil, errors.New("the Dockerfile has no FROM instruction, so it has no build stage")
	}
	assignScopes(stages, uses)
	return uses, nil
}

// checkFlags rejects flags the instruction does not have.
func checkFlags(ins instruction) error {
	allowed, checked := knownFlags[ins.cmd]
	if !checked {
		return nil
	}
	seen := map[string]bool{}
	for _, f := range ins.flags {
		name, _, _ := flagValue(f)
		if !allowed[name] {
			return fmt.Errorf("line %d: unknown flag --%s for %s", ins.line, name, strings.ToUpper(ins.cmd))
		}
		if seen[name] && name != "mount" && name != "exclude" {
			return fmt.Errorf("line %d: flag --%s given twice", ins.line, name)
		}
		seen[name] = true
	}
	return nil
}

// declareArgs records the global build arguments of an ARG instruction.
// A default is expanded with the arguments declared before it; an
// argument without a default keeps the value of an earlier declaration.
func declareArgs(ins instruction, exp *expander, global map[string]variable) error {
	ws, err := words(ins.args, exp.escape)
	if err != nil {
		return fmt.Errorf("line %d: %w", ins.line, err)
	}
	if len(ws) == 0 {
		return fmt.Errorf("line %d: ARG requires at least one argument", ins.line)
	}
	for _, w := range ws {
		key, value, hasValue := strings.Cut(w, "=")
		if key == "" {
			return fmt.Errorf("line %d: ARG names can not be blank", ins.line)
		}
		if platformArgs[key] {
			continue // always set by the builder
		}
		if !hasValue {
			if _, ok := global[key]; !ok {
				global[key] = variable{state: varUnset}
			}
			continue
		}
		v, err := exp.expand(value)
		if err != nil {
			return fmt.Errorf("line %d: ARG %s: %w", ins.line, key, err)
		}
		global[key] = variable{state: varSet, value: v}
	}
	return nil
}

// fromInstruction reads a FROM instruction.
func fromInstruction(ins instruction, index int, stageAt map[string]int, exp *expander) (stage, *imageUse, error) {
	st := stage{line: ins.line}
	f := strings.Fields(ins.args)
	switch {
	case len(f) == 3 && strings.EqualFold(f[1], "as"):
		st.name = strings.ToLower(f[2])
	case len(f) != 1:
		return st, nil, fmt.Errorf("line %d: FROM requires either one or three arguments", ins.line)
	}
	raw := f[0]
	v, err := exp.expand(raw)
	if err != nil {
		return st, nil, fmt.Errorf("line %d: FROM %s: %w", ins.line, raw, err)
	}
	if v == "" {
		return st, nil, fmt.Errorf("line %d: base name (%s) should not be blank", ins.line, raw)
	}
	use := &imageUse{raw: raw, expanded: v, line: ins.line, stage: index, role: roleBase}
	if strings.Contains(v, unknownMark) {
		if st.parents = matchingStages(v, index, stageAt); len(st.parents) > 0 {
			return st, nil, nil
		}
		return st, use, nil
	}
	if at, ok := stageAt[v]; ok && at != index {
		// A stage may be named like its base image (FROM alpine AS
		// alpine): that is the image. A later stage cannot be a base;
		// BuildKit would pull an image of that name, which is almost
		// certainly not what the author meant.
		if at < index {
			st.parents = []int{at}
			return st, nil, nil
		}
		return st, nil, fmt.Errorf("line %d: FROM %s refers to a build stage that is only defined later", ins.line, v)
	}
	if v == "scratch" {
		return st, nil, nil
	}
	if _, err := parseReference(v); err != nil {
		return st, nil, fmt.Errorf("line %d: FROM %s: %w", ins.line, raw, err)
	}
	return st, use, nil
}

// matchingStages returns the stages before index whose name fits an
// expanded FROM value with unknown parts, each unknown part standing for
// any text. A value without any known text matches nothing: it may as well
// be an image.
func matchingStages(v string, index int, stageAt map[string]int) []int {
	parts := strings.Split(v, unknownMark)
	if strings.Join(parts, "") == "" {
		return nil
	}
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	re, err := regexp.Compile("^" + strings.Join(parts, ".*") + "$")
	if err != nil {
		return nil
	}
	var out []int
	for name, at := range stageAt {
		if at < index && re.MatchString(name) {
			out = append(out, at)
		}
	}
	slices.Sort(out)
	return out
}

// sourceRef resolves the value of COPY --from or of a mount's from=
// option: an earlier stage (by name, or for COPY by index), "scratch",
// or an image. Neither expands variables; BuildKit rejects them.
func sourceRef(line int, what, v string, cur int, byIndex bool, stageAt map[string]int, escape byte) (*imageUse, int, error) {
	if strings.ContainsAny(v, `$"'`) || strings.IndexByte(v, escape) >= 0 {
		return nil, -1, fmt.Errorf("line %d: %s %q: variables, quotes and escapes are not supported here", line, what, v)
	}
	if byIndex {
		if i, err := strconv.Atoi(v); err == nil {
			if i < 0 || i >= cur {
				return nil, -1, fmt.Errorf("line %d: %s %s: no build stage with index %d before the current one", line, what, v, i)
			}
			return nil, i, nil
		}
	}
	if at, ok := stageAt[strings.ToLower(v)]; ok {
		if at < cur {
			return nil, at, nil
		}
		return nil, -1, fmt.Errorf("line %d: %s %s refers to a build stage that is not defined before the current one", line, what, v)
	}
	if v == "scratch" {
		return nil, -1, nil
	}
	if _, err := parseReference(v); err != nil {
		return nil, -1, fmt.Errorf("line %d: %s %s: %w", line, what, v, err)
	}
	return &imageUse{raw: v, expanded: v, line: line, stage: cur}, -1, nil
}

// mountFrom returns the from= option of a RUN --mount value, or "".
func mountFrom(line int, v string) (string, error) {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	r := csv.NewReader(strings.NewReader(v))
	r.LazyQuotes = true
	fields, err := r.Read()
	if err != nil {
		return "", fmt.Errorf("line %d: invalid --mount value: %w", line, err)
	}
	typ, from := "bind", ""
	for _, field := range fields {
		k, val, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(k) {
		case "type":
			typ = strings.ToLower(val)
		case "from":
			from = val
		}
	}
	if from != "" && typ != "bind" && typ != "cache" {
		return "", fmt.Errorf("line %d: a %s mount cannot have from=", line, typ)
	}
	return from, nil
}

// frontendUse reads the image of a "# syntax=" parser directive. Only the
// official Dockerfile frontends are accepted: another frontend may
// implement a different language, which this parser cannot read.
func frontendUse(v string, line int) (imageUse, error) {
	if strings.Contains(v, "$") {
		return imageUse{}, fmt.Errorf("line %d: syntax directive %q uses a variable", line, v)
	}
	ref, err := parseReference(v)
	if err != nil {
		return imageUse{}, fmt.Errorf("line %d: syntax directive %q: %w", line, v, err)
	}
	switch ref.Name() {
	case "docker.io/docker/dockerfile", "docker.io/docker/dockerfile-upstream":
	default:
		return imageUse{}, fmt.Errorf("line %d: syntax directive selects the frontend %s; only the official Dockerfile frontends (docker/dockerfile) can be read", line, ref.Name())
	}
	return imageUse{raw: v, expanded: v, line: line, stage: -1, role: roleFrontend, scope: domain.ScopeDev}, nil
}

// assignScopes sets the scope of each use from the role of its stage. The
// last stage is the image the Dockerfile builds by default:
//   - the stages it is built on (its FROM chain) ship; their base image
//     and images they copy files from are production;
//   - other stages it copies or mounts from, directly or not, are build
//     stages; their images are dev;
//   - stages it does not use may be built with --target; their scope is
//     unknown, which counts as production;
//   - images mounted during a RUN and the frontend image never ship and
//     are dev.
func assignScopes(stages []stage, uses []imageUse) {
	final := len(stages) - 1
	walk := func(next func(stage) []int) map[int]bool {
		seen := map[int]bool{final: true}
		queue := []int{final}
		for len(queue) > 0 {
			s := queue[0]
			queue = queue[1:]
			for _, d := range next(stages[s]) {
				if !seen[d] {
					seen[d] = true
					queue = append(queue, d)
				}
			}
		}
		return seen
	}
	chain := walk(func(s stage) []int { return s.parents })
	reach := walk(func(s stage) []int { return append(slices.Clone(s.parents), s.deps...) })
	for i := range uses {
		u := &uses[i]
		switch {
		case u.role == roleFrontend || u.role == roleMount:
			u.scope = domain.ScopeDev
		case chain[u.stage]:
			u.scope = domain.ScopeProd
		case reach[u.stage]:
			u.scope = domain.ScopeDev
		default:
			u.scope = domain.ScopeUnknown
		}
	}
}
