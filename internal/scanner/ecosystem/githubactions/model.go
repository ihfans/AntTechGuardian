// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"context"
	"fmt"
	"io/fs"
	"strings"

	"go.yaml.in/yaml/v3"
)

// maxText bounds the text of all visited jobs and steps together. Aliases
// can repeat a long text any number of times.
const maxText = 64 << 20

// File is what a workflow or a composite action runs, as far as rules about
// it need to know. Values are kept as written: expressions are not
// evaluated.
type File struct {
	// Path is the path of the file in the scanned directory.
	Path string
	// Workflow is false for an action file. The steps of a composite action
	// are then in a single job without an ID.
	Workflow bool
	// Name is the "name" of a workflow, or empty.
	Name string
	// Triggers are the events of "on", in file order.
	Triggers []Trigger
	// Permissions is nil when the workflow does not set them.
	Permissions *Permissions
	Env         map[string]Value
	// WorkingDirectory is defaults.run.working-directory.
	WorkingDirectory string
	Jobs             []*Job

	uses   []use
	images []image
}

// Trigger is one event that starts a workflow.
type Trigger struct {
	Event string
	// Types and Workflows are the filters of the same name.
	Types, Workflows []string
}

// Permissions is a "permissions" key.
type Permissions struct {
	Line int
	// All is "read-all" or "write-all"; empty when Scopes lists the scopes
	// one by one.
	All    string
	Scopes map[string]string
}

// Value is a text of the file.
type Value struct {
	Text string
	// Line is where the value starts.
	Line int
	// literal is true for a "|" block, whose lines are those of the text.
	literal bool
}

// LineAt returns the line of the byte offset i of the text. For styles that
// join lines it is the line the value starts at.
func (v Value) LineAt(i int) int {
	if !v.literal {
		return v.Line
	}
	return v.Line + 1 + strings.Count(v.Text[:i], "\n")
}

// Job is a job of a workflow.
type Job struct {
	ID   string
	Line int
	If   Value
	// Needs are the IDs of the jobs that must finish first.
	Needs []string
	// Environment is true when the job names a deployment environment,
	// which can require an approval.
	Environment bool
	// Permissions is nil when the job does not set them.
	Permissions *Permissions
	// ContinueOnError says whether jobs that need this one go on after it
	// failed. It can be an expression.
	ContinueOnError Value
	Env             map[string]Value
	// Outputs are the values that jobs which need this one can read.
	Outputs map[string]Value
	// WorkingDirectory is defaults.run.working-directory.
	WorkingDirectory string
	// Uses and With are set for a job that calls a reusable workflow.
	Uses Value
	With map[string]Value
	// Steps are the steps in file order, parallel ones included.
	Steps []*Step
	// Strings are all values of the job outside its steps.
	Strings []string
}

// Step is a step of a job or a composite action. Steps reached through an
// alias share one Step.
type Step struct {
	ID, Name string
	Line     int
	If       Value
	Uses     Value
	With     map[string]Value
	Run      Value
	Env      map[string]Value
	// WorkingDirectory is the directory of the step itself.
	WorkingDirectory string
	// ContinueOnError says whether the job goes on after the step failed. It
	// can be an expression.
	ContinueOnError Value
	// Strings are all values of the step.
	Strings []string

	size int
}

// readLimited returns the content of a file of at most maxFileSize bytes.
func readLimited(ctx context.Context, fsys fs.FS, p string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tooLarge := fmt.Errorf("file is larger than %d MiB", maxFileSize>>20)
	info, err := fs.Stat(fsys, p)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxFileSize {
		return nil, tooLarge
	}
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, tooLarge
	}
	return data, nil
}

// Read parses the workflow or action file p of fsys. It fails for every
// file that the adapter reports as a parse error.
func Read(ctx context.Context, fsys fs.FS, p string) (*File, error) {
	data, err := readLimited(ctx, fsys, p)
	if err != nil {
		return nil, err
	}
	parse := parseAction
	if isWorkflow(p) {
		parse = parseWorkflow
	}
	f, err := parse(ctx, data)
	if err != nil {
		return nil, err
	}
	f.Path, f.Workflow = p, isWorkflow(p)
	// Some references, such as image names, are only checked here.
	if _, err := buildResult(fsys, p, f); err != nil {
		return nil, err
	}
	return f, nil
}

// value returns the scalar n stands for; the zero Value for null and for
// other kinds of nodes.
func value(n *yaml.Node) Value {
	if n == nil || isNull(n) {
		return Value{}
	}
	v := deref(n)
	if v.Kind != yaml.ScalarNode {
		return Value{}
	}
	return Value{Text: v.Value, Line: v.Line, literal: v.Style&yaml.LiteralStyle != 0}
}

// scalar is like value, but fails for a list or a mapping. what names the
// key in errors.
func scalar(n *yaml.Node, what string) (Value, error) {
	if n != nil && deref(n).Kind != yaml.ScalarNode {
		return Value{}, fmt.Errorf("line %d: %s must be a string", n.Line, what)
	}
	return value(n), nil
}

// values returns the scalar values of a mapping. Anything else has none.
func values(n *yaml.Node) map[string]Value {
	if n == nil {
		return nil
	}
	m := deref(n)
	if m.Kind != yaml.MappingNode {
		return nil
	}
	out := make(map[string]Value, len(m.Content)/2)
	for i := 0; i < len(m.Content); i += 2 {
		if v := deref(m.Content[i+1]); v.Kind == yaml.ScalarNode {
			out[m.Content[i].Value] = value(v)
		}
	}
	return out
}

// names returns a scalar or a list of scalars.
func names(n *yaml.Node, what string) ([]string, error) {
	if n == nil || isNull(n) {
		return nil, nil
	}
	v := deref(n)
	switch v.Kind {
	case yaml.ScalarNode:
		return []string{v.Value}, nil
	case yaml.SequenceNode:
		out := make([]string, 0, len(v.Content))
		for _, c := range v.Content {
			if deref(c).Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: %s must be a list of names", c.Line, what)
			}
			out = append(out, deref(c).Value)
		}
		return out, nil
	}
	return nil, fmt.Errorf("line %d: %s must be a name or a list of names", n.Line, what)
}

// triggers reads the value of "on".
func triggers(n *yaml.Node) ([]Trigger, error) {
	if n == nil {
		return nil, nil
	}
	m := deref(n)
	if m.Kind != yaml.MappingNode {
		events, err := names(n, "on")
		if err != nil {
			return nil, err
		}
		var out []Trigger
		for _, e := range events {
			out = append(out, Trigger{Event: e})
		}
		return out, nil
	}
	var out []Trigger
	for i := 0; i < len(m.Content); i += 2 {
		t := Trigger{Event: m.Content[i].Value}
		if f := deref(m.Content[i+1]); f.Kind == yaml.MappingNode {
			es, err := lookup(f, "types", "workflows")
			if err != nil {
				return nil, err
			}
			if t.Types, err = names(es[0].val, "types"); err != nil {
				return nil, err
			}
			if t.Workflows, err = names(es[1].val, "workflows"); err != nil {
				return nil, err
			}
		}
		out = append(out, t)
	}
	return out, nil
}

// permissions reads a "permissions" key. A key without a value sets
// nothing.
func permissions(e entry) (*Permissions, error) {
	if e.val == nil || isNull(e.val) {
		return nil, nil
	}
	p := &Permissions{Line: e.key.Line}
	v := deref(e.val)
	switch v.Kind {
	case yaml.ScalarNode:
		if v.Value != "read-all" && v.Value != "write-all" {
			return nil, fmt.Errorf("line %d: permissions must be read-all, write-all or a mapping, not %q", e.val.Line, v.Value)
		}
		p.All = v.Value
		return p, nil
	case yaml.MappingNode:
		p.Scopes = map[string]string{}
		for i := 0; i < len(v.Content); i += 2 {
			s, err := scalar(v.Content[i+1], "a permission")
			if err != nil {
				return nil, err
			}
			p.Scopes[v.Content[i].Value] = s.Text
		}
		return p, nil
	}
	return nil, fmt.Errorf("line %d: permissions must be read-all, write-all or a mapping", e.val.Line)
}

// workingDirectory returns defaults.run.working-directory.
func workingDirectory(defaults *yaml.Node) string {
	for _, key := range []string{"run", "working-directory"} {
		if defaults == nil || deref(defaults).Kind != yaml.MappingNode {
			return ""
		}
		es, err := lookup(deref(defaults), key)
		if err != nil {
			return ""
		}
		defaults = es[0].val
	}
	return value(defaults).Text
}

// texts returns every scalar value at or below the values of the mapping m,
// except those of the key skip, each node once.
func texts(m *yaml.Node, skip string) (out []string, size int) {
	seen := map[*yaml.Node]bool{}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		n = deref(n)
		if seen[n] {
			return
		}
		seen[n] = true
		if n.Kind == yaml.ScalarNode {
			out = append(out, n.Value)
			size += len(n.Value) + 16
			return
		}
		for i, c := range n.Content {
			if n.Kind != yaml.MappingNode || i%2 == 1 {
				walk(c)
			}
		}
	}
	for i := 0; i < len(m.Content); i += 2 {
		if skip == "" || m.Content[i].Value != skip {
			walk(m.Content[i+1])
		}
	}
	return out, size
}

// readText counts text against the limit.
func (w *walker) readText(line, size int) error {
	if w.text += size; w.text > maxText {
		return fmt.Errorf("line %d: jobs and steps hold more than %d MiB of text", line, maxText>>20)
	}
	return nil
}

// step returns the model of the step mapping n.
func (w *walker) step(n *yaml.Node, line int) (*Step, error) {
	if s := w.stepOf[n]; s != nil {
		return s, w.readText(line, s.size)
	}
	es, err := lookup(n, "id", "name", "if", "uses", "with", "run", "env", "working-directory", "continue-on-error")
	if err != nil {
		return nil, err
	}
	s := &Step{
		ID: value(es[0].val).Text, Name: value(es[1].val).Text, Line: line,
		Uses: value(es[3].val), With: values(es[4].val), Env: values(es[6].val), WorkingDirectory: value(es[7].val).Text,
		ContinueOnError: value(es[8].val),
	}
	if s.If, err = scalar(es[2].val, "if"); err != nil {
		return nil, err
	}
	if s.Run, err = scalar(es[5].val, "run"); err != nil {
		return nil, err
	}
	s.Strings, s.size = texts(n, "parallel")
	w.stepOf[n] = s
	return s, w.readText(line, s.size)
}

// readJob returns the model of the job mapping n without its steps.
func (w *walker) readJob(id string, n *yaml.Node, line int) (*Job, error) {
	es, err := lookup(n, "if", "needs", "environment", "permissions", "env", "defaults", "uses", "with", "outputs", "continue-on-error")
	if err != nil {
		return nil, err
	}
	j := &Job{
		ID: id, Line: line, Environment: es[2].val != nil && !isNull(es[2].val), Env: values(es[4].val),
		WorkingDirectory: workingDirectory(es[5].val), Uses: value(es[6].val), With: values(es[7].val),
		Outputs: values(es[8].val), ContinueOnError: value(es[9].val),
	}
	if j.If, err = scalar(es[0].val, "if"); err != nil {
		return nil, err
	}
	if j.Needs, err = names(es[1].val, "needs"); err != nil {
		return nil, err
	}
	if j.Permissions, err = permissions(es[3]); err != nil {
		return nil, err
	}
	var size int
	j.Strings, size = texts(n, "steps")
	return j, w.readText(line, size)
}
