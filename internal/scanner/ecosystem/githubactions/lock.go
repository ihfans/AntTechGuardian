// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"context"
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

// LockName is the name of the lockfile for actions, which is in the
// directory of the workflows. "gh actions-lock" writes it.
const LockName = "actions.lock"

// lockVersion is the only version of the format this package reads.
const lockVersion = "v0.0.3"

var lockCommitRe = regexp.MustCompile(`^(?:sha1-[0-9a-f]{40}|sha256-[0-9a-f]{64})$`)

// Lock is a lockfile for actions. For a workflow it lists, GitHub runs the
// recorded commit of an action whatever the ref in the workflow names today,
// and refuses a commit that does not belong to the repository of the action.
type Lock struct {
	// workflows maps the path of a workflow in the repository to the
	// actions with a recorded commit, as "owner/repo@ref".
	workflows map[string]map[string]bool
}

// Covers reports whether the commit of an action is recorded for the
// workflow with the given path in the repository. A reusable workflow is
// never covered; the caller has to tell it apart.
func (l *Lock) Covers(workflow, name, ref string) bool {
	return l != nil && l.workflows[workflow][strings.ToLower(name)+"@"+ref]
}

// Lists reports whether a workflow uses the lockfile.
func (l *Lock) Lists(workflow string) bool {
	return l != nil && l.workflows[workflow] != nil
}

// ReadLock parses the lockfile p of fsys. It fails when the file differs in
// any way from the format it knows, because a wrong answer would hide an
// action whose code can change.
func ReadLock(ctx context.Context, fsys fs.FS, p string) (*Lock, error) {
	data, err := readLimited(ctx, fsys, p)
	if err != nil {
		return nil, err
	}
	return parseLock(data)
}

func parseLock(data []byte) (*Lock, error) {
	root, err := load(data)
	if err != nil {
		return nil, err
	}
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("a lockfile must be a mapping")
	}
	top, err := lockFields(root, "version", "workflows", "dependencies")
	if err != nil {
		return nil, err
	}
	if v := value(top["version"]).Text; v != lockVersion {
		return nil, fmt.Errorf("lockfile version %q is not supported", v)
	}
	locked := map[string]bool{}
	if err := eachField(top["dependencies"], "dependencies", func(key string, n *yaml.Node) error {
		fields, err := lockFields(n, "hostname", "ref", "commit", "owner_id", "repo_id", "uses")
		if err != nil {
			return err
		}
		if !lockCommitRe.MatchString(value(fields["commit"]).Text) {
			return fmt.Errorf("line %d: %q has no valid commit", n.Line, key)
		}
		pin, err := lockPin(key)
		if err != nil {
			return fmt.Errorf("line %d: %w", n.Line, err)
		}
		locked[pin] = true
		return nil
	}); err != nil {
		return nil, err
	}
	l := &Lock{workflows: map[string]map[string]bool{}}
	err = eachField(top["workflows"], "workflows", func(file string, n *yaml.Node) error {
		if n.Kind != yaml.SequenceNode {
			return fmt.Errorf("line %d: the actions of a workflow must be a list", n.Line)
		}
		pins := map[string]bool{}
		for _, c := range n.Content {
			pin, err := lockPin(value(c).Text)
			if err != nil {
				return fmt.Errorf("line %d: %w", c.Line, err)
			}
			if !locked[pin] {
				return fmt.Errorf("line %d: %q is not in dependencies", c.Line, pin)
			}
			pins[pin] = true
		}
		l.workflows[file] = pins
		return nil
	})
	return l, err
}

// lockPin returns the key "owner/repo@ref" with a lower-case name.
func lockPin(s string) (string, error) {
	r, err := parseReference(s)
	if err != nil {
		return "", err
	}
	if r.Kind != referenceRepository || r.Path != "" {
		return "", fmt.Errorf("%q does not have the form owner/repo@ref", s)
	}
	return strings.ToLower(r.Name()) + "@" + r.Ref, nil
}

// eachField calls f for every key of the mapping n, which may be absent.
func eachField(n *yaml.Node, what string, f func(key string, val *yaml.Node) error) error {
	if n == nil || isNull(n) {
		return nil
	}
	if n.Kind != yaml.MappingNode { // the tool writes no aliases
		return fmt.Errorf("line %d: %s must be a mapping", n.Line, what)
	}
	for i := 0; i < len(n.Content); i += 2 {
		if err := f(n.Content[i].Value, n.Content[i+1]); err != nil {
			return err
		}
	}
	return nil
}

// lockFields returns the values of a mapping and refuses unknown keys.
func lockFields(n *yaml.Node, known ...string) (map[string]*yaml.Node, error) {
	out := map[string]*yaml.Node{}
	err := eachField(n, "an entry", func(key string, val *yaml.Node) error {
		for _, k := range known {
			if k == key {
				out[key] = val
				return nil
			}
		}
		return fmt.Errorf("line %d: unknown key %q", n.Line, key)
	})
	return out, err
}
