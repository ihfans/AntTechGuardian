// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"context"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	// maxSteps bounds the jobs and steps visited in one file, also through
	// aliases, which can repeat the same steps any number of times.
	maxSteps = 1 << 14
	// maxParallel bounds the nesting of "parallel" steps.
	maxParallel = 8
)

// use is one "uses" key.
type use struct {
	ref reference
	// raw is the value as written.
	raw string
	// line is the line of the key.
	line int
	// comment is the comment at the end of the line, with its "#".
	comment string
	// job is true for a reusable workflow called by a job.
	job bool
}

// Keys of each level that are known not to hold another "uses" key. A
// "uses" key below any other key means that the format has grown in a way
// this parser does not know, and must not be skipped.
var (
	workflowKeys = keySet("name description run-name on permissions env defaults concurrency jobs")
	jobKeys      = keySet("name uses with secrets needs if permissions concurrency strategy runs-on environment " +
		"outputs env defaults timeout-minutes cancel-timeout-minutes continue-on-error container services steps snapshot")
	stepKeys = keySet("name id if uses run with env shell working-directory continue-on-error timeout-minutes " +
		"background wait wait-all cancel parallel")
	runsKeys = keySet("using steps main pre pre-if post post-if plugin image entrypoint pre-entrypoint post-entrypoint args env")
	// actionKeys hold names chosen by the author. The other keys of an
	// action file are free-form too, so they only matter without "runs".
	actionKeys = keySet("name description author branding inputs outputs runs")
)

func keySet(s string) map[string]bool {
	m := map[string]bool{}
	for k := range strings.FieldsSeq(s) {
		m[k] = true
	}
	return m
}

type walker struct {
	ctx    context.Context
	uses   []use
	images []image
	seen   map[*yaml.Node]bool
	steps  int
	// stepOf holds the model of every step, text the size of the visited
	// text.
	stepOf map[*yaml.Node]*Step
	text   int
	// matrix is the matrix of the job that is read, nil for none.
	matrix   *yaml.Node
	matrices matrixExpander
	// seenImage holds the images looked at, recorded those that were found.
	seenImage map[imageUse]bool
	recorded  map[keyImage]bool
}

func newWalker(ctx context.Context) *walker {
	return &walker{
		ctx: ctx, seen: map[*yaml.Node]bool{}, stepOf: map[*yaml.Node]*Step{},
		seenImage: map[imageUse]bool{}, recorded: map[keyImage]bool{},
	}
}

// parseWorkflow reads a workflow. A file without jobs, or without content,
// runs nothing.
func parseWorkflow(ctx context.Context, data []byte) (*File, error) {
	f := &File{}
	root, err := load(data)
	if err != nil || root == nil {
		return f, err
	}
	w := newWalker(ctx)
	if root, err = mapping(root, "a workflow"); err != nil {
		return nil, err
	}
	if err := unknownUses(root, workflowKeys); err != nil {
		return nil, err
	}
	es, err := lookup(root, "jobs", "name", "on", "permissions", "env", "defaults")
	if err != nil {
		return nil, err
	}
	f.Name, f.Env, f.WorkingDirectory = value(es[1].val).Text, values(es[4].val), workingDirectory(es[5].val)
	if f.Triggers, err = triggers(es[2].val); err != nil {
		return nil, err
	}
	if f.Permissions, err = permissions(es[3]); err != nil {
		return nil, err
	}
	if es[0].val == nil {
		return f, nil
	}
	jobs, err := mapping(es[0].val, "jobs")
	if err != nil || jobs == nil {
		return f, err
	}
	for i := 0; i < len(jobs.Content); i += 2 {
		j, err := w.job(jobs.Content[i], jobs.Content[i+1])
		if err != nil {
			return nil, err
		}
		if j != nil {
			f.Jobs = append(f.Jobs, j)
		}
	}
	f.uses, f.images = w.uses, w.images
	return f, nil
}

// parseAction reads an action file. Only composite actions have steps, and
// only Docker actions an image. A file without "runs" is not an action
// GitHub could run.
func parseAction(ctx context.Context, data []byte) (*File, error) {
	f := &File{}
	root, err := load(data)
	if err != nil || root == nil {
		return f, err
	}
	w := newWalker(ctx)
	if root, err = mapping(root, "an action"); err != nil {
		return nil, err
	}
	es, err := lookup(root, "runs")
	if err != nil {
		return nil, err
	}
	if es[0].val == nil {
		return f, unknownUses(root, actionKeys)
	}
	runs, err := mapping(es[0].val, "runs")
	if err != nil || runs == nil {
		return f, err
	}
	if err := unknownUses(runs, runsKeys); err != nil {
		return nil, err
	}
	if es, err = lookup(runs, "steps", "using", "image"); err != nil {
		return nil, err
	}
	img, err := actionImage(es[1], es[2])
	if err != nil {
		return nil, err
	}
	if img != nil {
		f.images = append(f.images, *img)
	}
	if es[0].val == nil {
		return f, nil
	}
	j := &Job{Line: es[0].key.Line}
	if err := w.stepList(j, es[0].val, 0); err != nil {
		return nil, err
	}
	f.Jobs, f.uses = []*Job{j}, w.uses
	return f, nil
}

// visit counts a job or step against the limit.
func (w *walker) visit(n *yaml.Node) error {
	if w.steps++; w.steps > maxSteps {
		return fmt.Errorf("line %d: more than %d jobs and steps", n.Line, maxSteps)
	}
	return w.ctx.Err()
}

// job reads one job; nil for one without a value.
func (w *walker) job(key, n *yaml.Node) (*Job, error) {
	if err := w.visit(n); err != nil {
		return nil, err
	}
	job, err := mapping(n, fmt.Sprintf("job %q", key.Value))
	if err != nil || job == nil {
		return nil, err
	}
	if err := unknownUses(job, jobKeys); err != nil {
		return nil, err
	}
	es, err := lookup(job, "uses", "steps", "container", "services")
	if err != nil {
		return nil, err
	}
	if es[0].val != nil {
		if err := w.add(es[0], job, true); err != nil {
			return nil, err
		}
	}
	w.matrix = matrixOf(job)
	if err := w.jobImages(es[2], es[3]); err != nil {
		return nil, err
	}
	j, err := w.readJob(key.Value, job, key.Line)
	if err != nil {
		return nil, err
	}
	if es[1].val != nil {
		if err := w.stepList(j, es[1].val, 0); err != nil {
			return nil, err
		}
	}
	return j, nil
}

// stepList appends the steps of the list n to j.
func (w *walker) stepList(j *Job, n *yaml.Node, depth int) error {
	if depth > maxParallel {
		return fmt.Errorf("line %d: parallel steps are nested deeper than %d levels", n.Line, maxParallel)
	}
	if isNull(n) {
		return nil
	}
	list := deref(n)
	if list.Kind != yaml.SequenceNode {
		return fmt.Errorf("line %d: steps must be a list", n.Line)
	}
	for _, item := range list.Content {
		if err := w.visit(item); err != nil {
			return err
		}
		step, err := mapping(item, "a step")
		if err != nil {
			return err
		}
		if step == nil {
			continue
		}
		if err := unknownUses(step, stepKeys); err != nil {
			return err
		}
		es, err := lookup(step, "uses", "parallel")
		if err != nil {
			return err
		}
		if es[0].val != nil {
			if err := w.add(es[0], step, false); err != nil {
				return err
			}
		}
		s, err := w.step(step, item.Line)
		if err != nil {
			return err
		}
		j.Steps = append(j.Steps, s)
		if es[1].val != nil {
			if err := w.stepList(j, es[1].val, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// add records a "uses" key of the mapping parent. A key reached again
// through an alias is the same line of the file and recorded once.
func (w *walker) add(e entry, parent *yaml.Node, job bool) error {
	if w.seen[e.key] {
		return nil
	}
	w.seen[e.key] = true
	v := deref(e.val)
	if v.Kind != yaml.ScalarNode || v.Tag == "!!null" {
		return fmt.Errorf("line %d: uses must be a string", e.key.Line)
	}
	ref, err := parseReference(v.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", e.key.Line, err)
	}
	if job {
		if err := checkWorkflowReference(ref, v.Value); err != nil {
			return fmt.Errorf("line %d: %w", e.key.Line, err)
		}
	}
	u := use{ref: ref, raw: v.Value, line: e.key.Line, job: job, comment: e.val.LineComment}
	if u.comment == "" {
		u.comment = v.LineComment
	}
	if u.comment == "" && parent.Style&yaml.FlowStyle != 0 {
		// "- { uses: owner/repo@ref } # v1": the comment follows the step.
		u.comment = parent.LineComment
	}
	w.uses = append(w.uses, u)
	return nil
}

// checkWorkflowReference applies the rules for the "uses" key of a job,
// which can only call a workflow file.
func checkWorkflowReference(r reference, raw string) error {
	p := r.Path
	if r.Kind == referenceLocal {
		p = r.Local
	}
	if r.Kind == referenceImage || !workflowPathRe.MatchString(p) {
		return fmt.Errorf("uses %q of a job does not name a workflow file in .github/workflows", raw)
	}
	return nil
}

// unknownUses fails when a key of the mapping m that is not in known has a
// "uses" key anywhere below it.
func unknownUses(m *yaml.Node, known map[string]bool) error {
	for i := 0; i < len(m.Content); i += 2 {
		k := m.Content[i]
		if known[k.Value] {
			continue
		}
		if line := findUses(m.Content[i+1], map[*yaml.Node]bool{}); line > 0 {
			return fmt.Errorf("line %d: uses below the unknown key %q (line %d) cannot be interpreted", line, k.Value, k.Line)
		}
	}
	return nil
}

// findUses returns the line of the first "uses" key at or below n, or 0.
func findUses(n *yaml.Node, seen map[*yaml.Node]bool) int {
	n = deref(n)
	if seen[n] {
		return 0
	}
	seen[n] = true
	for i, c := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 {
			if strings.EqualFold(c.Value, "uses") {
				return c.Line
			}
			continue
		}
		if line := findUses(c, seen); line > 0 {
			return line
		}
	}
	return 0
}
