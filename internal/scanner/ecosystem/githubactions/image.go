// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/docker"
)

const imagePrefix = "docker://"

// image is one image that a file runs without a "uses" key: the container
// of a job, a service container, or the image of a Docker action.
type image struct {
	// ref is the reference as written, without "docker://".
	ref string
	// masked is ref with every expression replaced by [docker.UnknownPart].
	masked string
	line   int
	// what names the place in errors.
	what string
	// dockerfile is set when ref is the path of a Dockerfile that a Docker
	// action is built from.
	dockerfile bool
}

// container records the image of a "container" key or of one service: a
// string, or a mapping with an "image" key. The credentials next to it are
// not looked at. No value and an empty image mean no container, which is how a
// matrix switches one off. An image that takes its parts from a matrix with
// fixed values is recorded once for each value.
func (w *walker) container(e entry, what string) error {
	if err := w.visit(e.val); err != nil {
		return err
	}
	whole := true // the value can be a mapping in the matrix
	if deref(e.val).Kind == yaml.MappingNode {
		whole = false
		es, err := lookup(deref(e.val), "image")
		if err != nil {
			return err
		}
		if es[0].val == nil {
			return fmt.Errorf("line %d: %s has no image", e.key.Line, what)
		}
		e = es[0]
	}
	// Jobs can share a container through an alias and have other matrices.
	use := imageUse{e.key, w.matrix}
	if w.seenImage[use] {
		return nil
	}
	w.seenImage[use] = true
	v, err := scalar(e.val, what)
	if err != nil {
		return err
	}
	ref := strings.TrimPrefix(v.Text, imagePrefix)
	if ref == "" {
		return nil
	}
	masked, err := maskExpressions(ref)
	if err != nil {
		return fmt.Errorf("line %d: %s: %w", e.key.Line, what, err)
	}
	refs, complete := []string{ref}, true
	if masked != ref {
		refs, complete = w.matrices.imagesOf(v.Text, w.matrix, whole)
	}
	for _, r := range refs {
		w.addImage(e.key, image{ref: r, masked: r, line: e.key.Line, what: what})
	}
	if !complete {
		w.addImage(e.key, image{ref: ref, masked: masked, line: e.key.Line, what: what})
	}
	return nil
}

// imageUse is a key with an image in a job with a matrix, nil for none.
type imageUse struct{ key, matrix *yaml.Node }

// addImage records an image of the given key once.
func (w *walker) addImage(key *yaml.Node, img image) {
	id := keyImage{key, img.ref}
	if !w.recorded[id] {
		w.recorded[id] = true
		w.images = append(w.images, img)
	}
}

type keyImage struct {
	key *yaml.Node
	ref string
}

// jobImages records the images of the "container" and "services" keys of a
// job.
func (w *walker) jobImages(container, services entry) error {
	if container.val != nil {
		if err := w.container(container, "container"); err != nil {
			return err
		}
	}
	if services.val == nil || isNull(services.val) {
		return nil
	}
	m := deref(services.val)
	if m.Kind == yaml.ScalarNode && strings.Contains(m.Value, "${{") {
		// The whole mapping is computed. A matrix would have to hold the
		// mapping of all services, which is not looked at.
		w.matrix = nil
		return w.container(services, "services")
	}
	if m.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: services must be a mapping", services.val.Line)
	}
	for i := 0; i < len(m.Content); i += 2 {
		if err := w.container(entry{m.Content[i], m.Content[i+1]}, fmt.Sprintf("service %q", m.Content[i].Value)); err != nil {
			return err
		}
	}
	return nil
}

// actionImage reads "runs.image" by the rules of the runner: an image after
// "docker://", or the path of a Dockerfile.
func actionImage(using, e entry) (*image, error) {
	v, err := scalar(e.val, "runs.image")
	if err != nil {
		return nil, err
	}
	if v.Text == "" {
		if strings.EqualFold(value(using.val).Text, "docker") {
			return nil, fmt.Errorf("line %d: a Docker action needs an image", using.key.Line)
		}
		return nil, nil
	}
	img := &image{ref: v.Text, masked: v.Text, line: e.key.Line, what: "runs.image"}
	base := strings.ToLower(path.Base(v.Text))
	switch {
	case strings.Contains(v.Text, "${{"):
		err = errors.New("contains an expression, which GitHub does not allow there")
	case hasControl(v.Text):
		err = errors.New("contains control characters")
	case len(v.Text) >= len(imagePrefix) && strings.EqualFold(v.Text[:len(imagePrefix)], imagePrefix):
		img.ref = v.Text[len(imagePrefix):]
		img.masked = img.ref
	case strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, "dockerfile"):
		img.dockerfile = true
	default:
		err = errors.New("is neither the path of a Dockerfile nor docker://image")
	}
	if err != nil {
		return nil, fmt.Errorf("line %d: runs.image %w", e.key.Line, err)
	}
	return img, nil
}

// maskExpressions replaces every "${{ ... }}" of s by [docker.UnknownPart].
// Inside an expression, "}}" can be part of a quoted text.
func maskExpressions(s string) (string, error) {
	var b strings.Builder
	for {
		before, rest, found := strings.Cut(s, "${{")
		b.WriteString(before)
		if !found {
			return b.String(), nil
		}
		quoted, end := false, -1
		for i := range len(rest) {
			if rest[i] == '\'' {
				quoted = !quoted
			} else if !quoted && strings.HasPrefix(rest[i:], "}}") {
				end = i
				break
			}
		}
		if end < 0 {
			return "", errors.New("the image has an expression without an end")
		}
		b.WriteString(docker.UnknownPart)
		s = rest[end+2:]
	}
}

// addTo adds the image to the result of the file p: a package, or a
// requirement when an expression decides about it.
func (m *image) addTo(res *domain.ParseResult, fsys fs.FS, p string) error {
	loc := domain.Location{Path: p, Line: m.line}
	if m.dockerfile {
		// A Dockerfile in the scanned directory is first-party code that
		// is scanned on its own.
		target := path.Join(path.Dir(p), m.ref)
		if info, err := fs.Stat(fsys, target); path.IsAbs(m.ref) || err != nil || !info.Mode().IsRegular() || !(docker.Adapter{}).Handles(target) {
			res.Requirements = append(res.Requirements, domain.Requirement{
				Ecosystem: domain.EcosystemContainerImage, Kind: domain.RequirementPath,
				Source: registryurl.RedactText(m.ref), Location: loc,
			})
		}
		return nil
	}
	if m.masked != m.ref {
		res.Requirements = append(res.Requirements, docker.UnresolvedImage(display(m.ref), m.masked, domain.ScopeUnknown, loc))
		return nil
	}
	pkg, err := docker.ImagePackage(m.ref, domain.ScopeUnknown, loc)
	if err != nil {
		return fmt.Errorf("line %d: %s: %w", m.line, m.what, err)
	}
	if _, err := res.Graph.AddPackage(pkg); err != nil {
		return fmt.Errorf("line %d: %s: %w", m.line, m.what, err)
	}
	return nil
}

// userInfoRe matches "user:password@" in text that is not a URL, but not a
// tag before a digest.
var (
	userInfoRe = regexp.MustCompile(`[^\s/:@{}]+:[^\s/@{}]+@`)
	digestRe   = regexp.MustCompile(`^sha(?:256|384|512):`)
)

// display returns a reference with expressions on one line, without
// credentials and with a bounded length.
func display(ref string) string {
	s := registryurl.RedactText(strings.Join(strings.Fields(ref), " "))
	var b strings.Builder
	for {
		i := userInfoRe.FindStringIndex(s)
		if i == nil {
			break
		}
		if digestRe.MatchString(s[i[1]:]) {
			b.WriteString(s[:i[1]])
		} else {
			b.WriteString(s[:i[0]] + "...@")
		}
		s = s[i[1]:]
	}
	b.WriteString(s)
	s = b.String()
	if len(s) > maxReferenceLength {
		s = strings.ToValidUTF8(s[:maxReferenceLength], "") + "..."
	}
	return s
}
