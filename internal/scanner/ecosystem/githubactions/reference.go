// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// maxReferenceLength bounds the value of a "uses" key.
const maxReferenceLength = 1024

type referenceKind int

const (
	// referenceRepository: "owner/repo[/path]@ref".
	referenceRepository referenceKind = iota
	// referenceImage: "docker://image".
	referenceImage
	// referenceLocal: "./path" (the checked out workspace) or "$/path" (the
	// repository of the file itself).
	referenceLocal
)

// reference is a parsed value of a "uses" key.
type reference struct {
	Kind referenceKind
	// Owner, Repo, Path and Ref are the parts of a repository reference.
	// Path is the action or workflow inside the repository, empty for an
	// action at its root.
	Owner, Repo, Path, Ref string
	// Image is the image of a "docker://" reference.
	Image string
	// Local is the path of a local reference relative to the root of the
	// repository, with forward slashes and not cleaned.
	Local string
}

var (
	ownerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
	repoRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	// workflowPathRe matches the only place GitHub accepts reusable
	// workflows in.
	workflowPathRe = regexp.MustCompile(`^\.github/workflows/[^/]+\.ya?ml$`)
)

// parseReference parses the value of a "uses" key by the rules of the
// GitHub Actions runner.
func parseReference(s string) (reference, error) {
	switch {
	case s == "":
		return reference{}, errors.New("uses is empty")
	case len(s) > maxReferenceLength:
		return reference{}, fmt.Errorf("uses is longer than %d bytes", maxReferenceLength)
	case strings.Contains(s, "${{"):
		return reference{}, fmt.Errorf("uses %q contains an expression, which GitHub does not allow there", s)
	case hasControl(s):
		return reference{}, fmt.Errorf("uses %q contains control characters", s)
	}
	if image, ok := strings.CutPrefix(s, "docker://"); ok {
		return reference{Kind: referenceImage, Image: image}, nil
	}
	if p, ok := strings.CutPrefix(s, "$/"); ok {
		if strings.Contains(p, "@") {
			return reference{}, fmt.Errorf("uses %q: a reference to the same repository has no @ref", s)
		}
		return reference{Kind: referenceLocal, Local: strings.TrimLeft(slashes(p), "/")}, nil
	}
	if strings.HasPrefix(s, "./") || strings.HasPrefix(s, `.\`) {
		return reference{Kind: referenceLocal, Local: strings.TrimLeft(slashes(s[2:]), "/")}, nil
	}

	name, ref, ok := strings.Cut(s, "@")
	if !ok || ref == "" || strings.Contains(ref, "@") {
		return reference{}, fmt.Errorf("uses %q does not have the form owner/repo[/path]@ref", s)
	}
	var parts []string
	for p := range strings.SplitSeq(slashes(name), "/") {
		if p != "" { // the runner ignores empty elements
			parts = append(parts, p)
		}
	}
	if len(parts) < 2 {
		return reference{}, fmt.Errorf("uses %q does not have the form owner/repo[/path]@ref", s)
	}
	if !ownerRe.MatchString(parts[0]) || !repoRe.MatchString(parts[1]) || parts[1] == "." || parts[1] == ".." {
		return reference{}, fmt.Errorf("uses %q does not name a GitHub repository", s)
	}
	for _, p := range parts[2:] {
		if p == "." || p == ".." {
			return reference{}, fmt.Errorf("uses %q has a relative path element", s)
		}
	}
	if !validGitRef(ref) {
		return reference{}, fmt.Errorf("uses %q has an invalid git ref", s)
	}
	return reference{Owner: parts[0], Repo: parts[1], Path: strings.Join(parts[2:], "/"), Ref: ref}, nil
}

func slashes(s string) string { return strings.ReplaceAll(s, `\`, "/") }

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// validGitRef applies the rules of git-check-ref-format that matter for a
// name that git could resolve.
func validGitRef(ref string) bool {
	if strings.ContainsAny(ref, " ~^:?*[\\") || strings.Contains(ref, "..") || strings.HasSuffix(ref, ".") {
		return false
	}
	for p := range strings.SplitSeq(ref, "/") {
		if p == "" || strings.HasPrefix(p, ".") || strings.HasSuffix(p, ".lock") {
			return false
		}
	}
	return true
}

// Name returns "owner/repo" as written.
func (r reference) Name() string { return r.Owner + "/" + r.Repo }

// String returns the repository reference with its path.
func (r reference) String() string {
	s := r.Name()
	if r.Path != "" {
		s += "/" + r.Path
	}
	return s + "@" + r.Ref
}

// PURL returns the Package URL of the repository at the ref. GitHub does not
// distinguish the letter case of owners and repositories, and neither does
// the "github" type, which lowers both.
func (r reference) PURL() (packageurl.PackageURL, error) {
	p := *packageurl.NewPackageURL(packageurl.TypeGithub, r.Owner, r.Repo, r.Ref, nil, "")
	err := p.Normalize()
	return p, err
}

// releaseRe matches a complete version number, optionally as a tag.
var releaseRe = regexp.MustCompile(`^(?:refs/tags/)?v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+.][0-9A-Za-z.+-]+)?$`)

// fixed reports whether the ref names one particular revision or release: a
// commit, or a complete version number. "v4" and "main" name whatever they
// point to today. A complete version number can still be moved; that the
// ref is not a commit stays visible in its kind.
func (r reference) fixed() bool {
	switch domain.ClassifyGitRef(r.Ref) {
	case domain.GitRefCommit:
		return true
	case domain.GitRefTag, domain.GitRefTagOrBranch:
		return releaseRe.MatchString(r.Ref)
	}
	return false
}

// versionCommentRe matches the comments people and update tools write next
// to a pinned commit: "# v4.1.1", "# tag=v4.1.1", "# pin@v4",
// "# ratchet:actions/checkout@v4", "# renovate: tag=v4". A bare number
// needs a dot, so that ordinary text is not taken for a version.
var versionCommentRe = regexp.MustCompile(`^#+\s*(?:(?:renovate:\s*)?tag\s*[=:]\s*|pin@|ratchet:[^\s@]+@|@|(?:refs/)?tags/)?` +
	`(v[0-9]+(?:\.[0-9]+)*(?:[-+][0-9A-Za-z.+-]+)?|[0-9]+(?:\.[0-9]+)+(?:[-+][0-9A-Za-z.+-]+)?)(?:[\s,;)]|$)`)

// versionComment returns the version a comment names, or "".
func versionComment(comment string) string {
	line, _, _ := strings.Cut(comment, "\n")
	if len(line) > maxReferenceLength {
		return ""
	}
	if m := versionCommentRe.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return ""
}
