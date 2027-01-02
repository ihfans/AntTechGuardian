// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"strconv"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/pipinstall"
)

const (
	// maxOrigins bounds the places in the build context looked at for one
	// file of the image.
	maxOrigins = 32
	// maxOriginSteps bounds the copies followed for all files of a
	// Dockerfile together.
	maxOriginSteps = 200_000
	// maxVars bounds the variables of one stage: every stage and command has
	// its own copy.
	maxVars = 1000
	// maxTriggers bounds the ONBUILD instructions that run in all stages
	// together.
	maxTriggers = 10_000
)

// buildCopy puts files of the build context or of another stage in a stage.
type buildCopy struct {
	from int // stage, or fromContext or fromImage
	srcs []string
	dest string // absolute
}

const (
	fromContext = -1
	fromImage   = -2
)

// buildStage is a stage as far as it says where its files come from.
type buildStage struct {
	parent  int // or fromImage
	workdir string
	vars    map[string]string
	copies  []buildCopy
	// triggers are the ONBUILD instructions. They run at the start of every
	// stage that is based on this one, and not in those based on that.
	triggers []instruction
	ran      bool // the triggers ran in a stage of this file
}

type installReader struct {
	path   string
	escape byte
	found  *pipinstall.Collector
	exp    *expander
	stages []*buildStage
	byName map[string]int
	global map[string]string
	steps  int
	// triggered counts the ONBUILD instructions that ran.
	triggered int
	// elsewhere is set for the stage of another Dockerfile.
	elsewhere bool
}

// addInstalls adds the requirements files that the RUN instructions of a
// valid Dockerfile hand to pip, uv and pip-sync. The names are those inside of
// the image, so COPY, ADD and WORKDIR are followed back to the build context.
// The context is not known: the directory of the Dockerfile and those above it
// are tried.
//
// ONBUILD instructions run in the stages of the file that are based on theirs.
// When there are none, the image is for other Dockerfiles, which are taken to
// have the same build context.
func addInstalls(ctx context.Context, fsys fs.FS, p string, data []byte, res *domain.ParseResult) error {
	if !bytes.Contains(bytes.ToLower(data), []byte("pip")) {
		return nil
	}
	df, err := lexDockerfile(ctx, data)
	if err != nil {
		return err
	}
	r := &installReader{
		path: p, escape: df.escape, found: pipinstall.NewCollector(fsys, res),
		byName: map[string]int{}, global: map[string]string{},
	}
	for _, ins := range df.instructions {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ins.cmd == "from" {
			r.expander(r.global)
			if err := r.from(ctx, ins); err != nil {
				return err
			}
			continue
		}
		r.instruction(ins)
	}
	for i, st := range r.stages { // without those that are added here
		if len(st.triggers) > 0 && !st.ran {
			r.elsewhere = true
			if err := r.based(ctx, i); err != nil {
				return err
			}
		}
	}
	return nil
}

// expander sets the variables for the words of an instruction.
func (r *installReader) expander(vars map[string]string) {
	r.exp = &expander{dockerfile: true, escape: r.escape, lookup: func(name string) variable {
		if v, ok := vars[name]; ok {
			return variable{state: varSet, value: v}
		}
		return variable{}
	}}
}

// instruction handles an instruction other than FROM in the current stage.
func (r *installReader) instruction(ins instruction) {
	if len(r.stages) == 0 {
		if r.expander(r.global); ins.cmd == "arg" {
			r.arg(ins, r.global, false)
		}
		return
	}
	st := r.stages[len(r.stages)-1]
	r.expander(st.vars)
	switch ins.cmd {
	case "arg":
		r.arg(ins, st.vars, true)
	case "env":
		r.env(ins, st.vars)
	case "workdir":
		st.workdir = pipinstall.Join(st.workdir, r.expand(ins.args))
	case "copy", "add":
		r.copy(st, ins)
	case "run":
		r.run(st, ins)
	case "onbuild":
		// BuildKit refuses those with FROM or another ONBUILD.
		if sub, err := splitInstruction(ins.args, r.escape); err == nil && sub.cmd != "onbuild" {
			sub.line, sub.heredocs = ins.line, ins.heredocs
			st.triggers = append(st.triggers, sub)
		}
	}
}

// based starts a stage that is based on the stage parent.
func (r *installReader) based(ctx context.Context, parent int) error {
	from := r.stages[parent]
	from.ran = true
	r.stages = append(r.stages, &buildStage{parent: parent, workdir: from.workdir, vars: maps.Clone(from.vars)})
	for _, ins := range from.triggers {
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.triggered++; r.triggered > maxTriggers {
			return fmt.Errorf("line %d: more than %d ONBUILD instructions run", ins.line, maxTriggers)
		}
		r.instruction(ins)
	}
	return nil
}

// expand returns the value of a word; what is not known is [UnknownPart].
func (r *installReader) expand(s string) string {
	v, err := r.exp.expand(s)
	if err != nil {
		return UnknownPart
	}
	return v
}

func (r *installReader) from(ctx context.Context, ins instruction) error {
	f := strings.Fields(ins.args)
	parent, ok := r.byName[strings.ToLower(r.expand(f[0]))]
	if len(f) == 3 {
		r.byName[strings.ToLower(f[2])] = len(r.stages)
	}
	if ok {
		return r.based(ctx, parent)
	}
	r.stages = append(r.stages, &buildStage{parent: fromImage, workdir: "/", vars: map[string]string{}})
	return nil
}

// arg declares build arguments. Their defaults count, as for images.
func (r *installReader) arg(ins instruction, vars map[string]string, inStage bool) {
	ws, _ := words(ins.args, r.exp.escape)
	for _, w := range ws {
		key, value, ok := strings.Cut(w, "=")
		switch v, known := r.global[key]; {
		case ok:
			setVar(vars, key, r.expand(value))
		case inStage && known:
			setVar(vars, key, v)
		}
	}
}

func (r *installReader) env(ins instruction, vars map[string]string) {
	ws, _ := words(ins.args, r.exp.escape)
	if len(ws) == 0 {
		return
	}
	if !strings.Contains(ws[0], "=") {
		setVar(vars, ws[0], r.expand(strings.TrimSpace(strings.TrimPrefix(ins.args, ws[0]))))
		return
	}
	values := make([]string, len(ws)) // of before the instruction
	for i, w := range ws {
		_, v, _ := strings.Cut(w, "=")
		values[i] = r.expand(v)
	}
	for i, w := range ws {
		key, _, _ := strings.Cut(w, "=")
		setVar(vars, key, values[i])
	}
}

func setVar(vars map[string]string, key, value string) {
	if _, ok := vars[key]; !ok && len(vars) >= maxVars {
		return
	}
	if len(value) > maxPhysicalLine/16 {
		value = UnknownPart
	}
	vars[key] = value
}

func (r *installReader) copy(st *buildStage, ins instruction) {
	c := buildCopy{from: fromContext}
	for _, f := range ins.flags {
		if name, v, _ := flagValue(f); name == "from" {
			c.from = r.stage(v)
		}
	}
	var args []string
	if !strings.HasPrefix(ins.args, "[") || json.Unmarshal([]byte(ins.args), &args) != nil {
		args, _ = words(ins.args, r.exp.escape)
	}
	for i := range args {
		args[i] = r.expand(args[i])
	}
	if len(args) < 2 {
		return
	}
	c.srcs, c.dest = args[:len(args)-1], pipinstall.Join(st.workdir, args[len(args)-1])
	st.copies = append(st.copies, c)
}

// stage returns the stage that a "from" names.
func (r *installReader) stage(name string) int {
	if r.elsewhere {
		return fromImage // a stage of a file that is not known
	}
	if i, ok := r.byName[strings.ToLower(name)]; ok {
		return i
	}
	if i, err := strconv.Atoi(name); err == nil && i >= 0 && i < len(r.stages) {
		return i
	}
	return fromImage
}

func (r *installReader) run(st *buildStage, ins instruction) {
	var mounts []buildCopy
	for _, f := range ins.flags {
		if name, v, _ := flagValue(f); name == "mount" {
			if m, ok := r.mount(st, v); ok {
				mounts = append(mounts, m)
			}
		}
	}
	env := pipinstall.Env{Dir: st.workdir, Var: func(name string) (string, bool) {
		v, ok := st.vars[name]
		return v, ok
	}}
	var installs []pipinstall.Install
	var args []string
	switch {
	case strings.HasPrefix(ins.args, "[") && json.Unmarshal([]byte(ins.args), &args) == nil:
		installs = pipinstall.ArgsInstalls(args, env)
	default:
		installs = pipinstall.Installs(ins.args, env)
		if readsScript(ins.args) {
			for _, body := range ins.heredocs {
				installs = append(installs, pipinstall.Installs(body, env)...)
			}
		}
	}
	for _, in := range installs {
		r.found.Add(in, func(ref pipinstall.Ref) (domain.Location, []string, bool) {
			o := origins{r: r, known: true}
			for _, file := range ref.Paths {
				if strings.Contains(file, UnknownPart) {
					o.known = false
					continue
				}
				for _, m := range mounts {
					o.copied(m, file)
				}
				o.find(len(r.stages)-1, file)
			}
			var paths []string
			for dir := path.Dir(r.path); ; dir = path.Dir(dir) {
				for _, f := range o.paths {
					paths = append(paths, path.Join(dir, f))
				}
				if dir == "." {
					break
				}
			}
			return domain.Location{Path: r.path, Line: ins.line}, paths, o.known
		})
	}
}

// readsScript reports whether the here-documents of a RUN instruction are
// commands and not the input of another program.
func readsScript(args string) bool {
	first, _, _ := strings.Cut(strings.TrimSpace(args), "<<")
	switch path.Base(strings.TrimSpace(first)) {
	case ".", "sh", "bash", "ash", "dash", "zsh": // "." is no program at all
		return true
	}
	return false
}

// mount returns the files that a bind mount shows to one RUN instruction.
func (r *installReader) mount(st *buildStage, v string) (buildCopy, bool) {
	rd := csv.NewReader(strings.NewReader(strings.Trim(v, `"'`)))
	rd.LazyQuotes = true
	fields, err := rd.Read()
	if err != nil {
		return buildCopy{}, false
	}
	c := buildCopy{from: fromContext, srcs: []string{"."}}
	target := ""
	for _, f := range fields {
		k, val, _ := strings.Cut(f, "=")
		val = r.expand(val)
		switch strings.ToLower(k) {
		case "type":
			if val != "bind" {
				return buildCopy{}, false
			}
		case "source", "src":
			c.srcs = []string{val}
		case "target", "dst", "destination":
			target = val
		case "from":
			c.from = r.stage(val)
		}
	}
	c.dest = pipinstall.Join(st.workdir, target)
	return c, target != ""
}

// origins finds the files of the build context that a file of an image can be
// a copy of. Whether a source is a file or a directory is not known here, so
// both are possible; which of the paths exists decides.
type origins struct {
	r     *installReader
	paths []string
	known bool
}

// find follows the copies of a stage, the last one first, and then those of
// the stage it is based on.
func (o *origins) find(stage int, file string) {
	for stage >= 0 {
		st := o.r.stages[stage]
		for i := len(st.copies) - 1; i >= 0; i-- {
			if o.r.steps++; o.r.steps > maxOriginSteps {
				o.known = false
				return
			}
			if len(o.paths) >= maxOrigins {
				return
			}
			o.copied(st.copies[i], file)
		}
		stage = st.parent
	}
}

func (o *origins) copied(c buildCopy, file string) {
	if c.from == fromImage {
		return
	}
	dir, name := path.Split(file)
	below, inside := strings.CutPrefix(file, strings.TrimSuffix(c.dest, "/")+"/")
	for _, src := range c.srcs {
		if strings.Contains(c.dest, UnknownPart) {
			// Only a source of that name can be meant.
			if path.Base(src) == name {
				o.add(c.from, src)
			}
			continue
		}
		if !inside && file != c.dest {
			continue
		}
		if strings.Contains(src, UnknownPart) {
			o.known = false
			continue
		}
		if file == c.dest {
			o.add(c.from, src)
			continue
		}
		if ok, err := path.Match(path.Base(src), name); err == nil && ok && path.Clean(dir) == c.dest {
			o.add(c.from, path.Join(path.Dir(src), name))
		}
		o.add(c.from, path.Join(src, below))
	}
}

func (o *origins) add(from int, src string) {
	src = path.Join("/", src)
	if from >= 0 {
		o.find(from, src)
		return
	}
	if len(o.paths) < maxOrigins && src != "/" {
		o.paths = append(o.paths, src[1:])
	}
}
