// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"bytes"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// requirementsKind is what the path of a file says about it.
type requirementsKind int

const (
	notRequirements requirementsKind = iota
	// isRequirements: the usual name. The file is always parsed.
	isRequirements
	// maybeRequirements: a name that other texts have too. The content
	// decides, see [looksLikeRequirements].
	maybeRequirements
	// maybeConstraints: like maybeRequirements, but the file limits
	// versions and installs nothing by itself.
	maybeConstraints
	// anyText: a name that says nothing, see [looksLikeAnyRequirements].
	anyText
)

// constraintsRe matches the names of constraints files, without extension,
// and of directories for them.
var constraintsRe = regexp.MustCompile(`(?i)(^|[-_.])constraints?([-_.]|$)`)

func requirementsKindOf(p string) requirementsKind {
	f, ok := scanner.Classify(p)
	switch {
	case !ok || f.Ecosystem != domain.EcosystemPyPI:
		return notRequirements
	case !f.Uncertain:
		if path.Ext(p) == ".txt" {
			return isRequirements
		}
		return notRequirements
	case f.AnyText:
		if constraintsRe.MatchString(path.Base(p)) || installed(path.Dir(p)) {
			return notRequirements
		}
		return anyText
	case constraintsRe.MatchString(path.Base(p)) || constraintsRe.MatchString(path.Base(path.Dir(p))):
		return maybeConstraints
	}
	return maybeRequirements
}

const nameAndExtras = `[A-Za-z0-9][A-Za-z0-9._-]*[ \t]*(?:\[[^\]]*\][ \t]*)?`

var (
	// requirementSignRe matches the start of a line that hardly any other
	// text has: an exact pin, an option of pip, a repository, a direct
	// reference or a variable.
	requirementSignRe = regexp.MustCompile(`^(?:` +
		`["']?` + nameAndExtras + `\(?[ \t]*={2,3}[ \t]*(?:v?[0-9]|\$\{|\{\{)` +
		`|` + nameAndExtras + `@[ \t]*[A-Za-z][A-Za-z0-9+.-]*://` +
		`|-[rceif][ \t=]+\S|-[rc]\S+\.(?:txt|in)$` +
		`|--(?:index-url|extra-index-url|no-index|constraint|requirement|editable|find-links|no-binary|only-binary|prefer-binary|require-hashes|pre|trusted-host|use-feature)(?:[ \t=]|$)` +
		`|(?i:git|hg|svn|bzr)\+[a-z]` +
		`|\$\{[A-Z0-9_]+\})`)
	// versionRe matches a name with a version, also in forms that pip does
	// not accept: "name=1.0" of conda, "name 1.0" of "pip list" and a pin
	// without its version.
	versionRe = regexp.MustCompile(`^` + nameAndExtras + `(?:\(?[ \t]*(?:={2,3}|(?:[~!<>]=?|=)[ \t]*v?[0-9])|[ \t]v?[0-9][A-Za-z0-9.+!-]*$)`)
	// markupRe matches lines that template engines and unfinished merges
	// put between those of a file. They say nothing about the other lines.
	markupRe = regexp.MustCompile(`^(?:\{[{%#]|<{7}|={7}$|>{7})`)
)

// looksLikeRequirements tells a requirements file, also a broken one, from
// another text that has such a name. pip refuses a file with a single line it
// cannot read, so what is told apart here is not which files pip accepts but
// which failures must be reported: a file is only another text when no line
// has a sign of a requirements file and less than half of the lines could be
// requirements. A file without any line is an empty requirements file, and
// text in an encoding that is not read is left to the parser, which fails.
func looksLikeRequirements(data []byte) bool {
	if bytes.IndexByte(data, 0) >= 0 || bytes.HasPrefix(data, []byte("\xff\xfe")) || bytes.HasPrefix(data, []byte("\xfe\xff")) {
		return true
	}
	lines, possible := 0, 0
	for _, ll := range joinLines(string(data)) {
		text := strings.TrimSpace(commentRe.ReplaceAllString(ll.text, ""))
		if text == "" || markupRe.MatchString(text) {
			continue
		}
		if requirementSignRe.MatchString(text) || strings.Contains(text, " --hash=") {
			return true
		}
		lines++
		if possibleRequirement(text) {
			possible++
		}
	}
	return 2*possible >= lines
}

// possibleRequirement reports whether a line can be a requirement. Unlike
// the parser it takes no text with spaces for a URL or path, which many
// sentences would be.
func possibleRequirement(line string) bool {
	if versionRe.MatchString(line) {
		return true
	}
	args, options := breakArgsOptions(line)
	if _, err := parseOptions(options); err != nil {
		return false // "Term - explanation"
	}
	target, _, _ := strings.Cut(args, " ;")
	if looksLikeURL(target) || looksLikePath(target) {
		return !strings.ContainsAny(strings.TrimSpace(target), " \t")
	}
	_, err := parsePEP508(args)
	return err == nil
}

// installed reports whether dir belongs to an installed package. Its
// metadata has lists such as requires.txt, which repeat what was declared.
func installed(dir string) bool {
	for e := range strings.SplitSeq(dir, "/") {
		if e == "site-packages" || strings.HasSuffix(e, ".egg-info") || strings.HasSuffix(e, ".dist-info") {
			return true
		}
	}
	return false
}

var (
	// strongSignRe is like requirementSignRe, for files whose name says
	// nothing. Short options are left out except with a file name: many
	// texts explain those of other programs.
	strongSignRe = regexp.MustCompile(`^(?:` +
		`["']?` + nameAndExtras + `\(?[ \t]*={2,3}[ \t]*v?[0-9]` +
		`|` + nameAndExtras + `@[ \t]*(?:https?|file|(?:git|hg|svn|bzr)\+[a-z]+)://` +
		`|-[rc][ \t]*\S+\.(?:txt|in)$` +
		`|--(?:index-url|extra-index-url|constraint|requirement|require-hashes)(?:[ \t=]|$)` +
		`|(?i:git|hg|svn|bzr)\+[a-z]+://)`)
	// rangeRe matches a name with a range of versions.
	rangeRe = regexp.MustCompile(`^` + nameAndExtras + `\(?[ \t]*(?:~=|[<>]=?)[ \t]*v?[0-9]`)
	// listNameRe matches the names of files and directories for lists of
	// dependencies.
	listNameRe = regexp.MustCompile(`(?i)(?:^|[-_.])(?:deps?|dependencies|reqs?)(?:[-_.]|$)`)
	// otherListRe matches the names of lists for other package managers.
	otherListRe = regexp.MustCompile(`(?i)(?:^|[-_.])(?:apt|apk|yum|dnf|rpm|deb|debian|ubuntu|fedora|alpine|brew|system|sys|os|conda|npm|node|cran|gems?)(?:[-_.]|$)`)
)

// looksLikeAnyRequirements is like [looksLikeRequirements] for a file whose
// name says nothing. Any list of words is a valid requirements file for pip,
// so more is needed:
//
//   - a line with a sign that hardly any other text has, and at least half of
//     the lines could be requirements; or
//   - a range of versions, and every line could be a requirement; or
//   - a name for a list of dependencies, and every line could be one.
func looksLikeAnyRequirements(p string, data []byte) bool {
	// PowerShell writes the output of "pip freeze" as UTF-16. It is not read,
	// but it must not go unnoticed.
	if bytes.HasPrefix(data, []byte("\xff\xfe")) || bytes.HasPrefix(data, []byte("\xfe\xff")) {
		data = bytes.ReplaceAll(data[2:], []byte{0}, nil)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return false
	}
	lines, possible, signs, ranges := 0, 0, 0, 0
	for _, ll := range joinLines(string(data)) {
		text := strings.TrimSpace(commentRe.ReplaceAllString(ll.text, ""))
		if text == "" || markupRe.MatchString(text) {
			continue
		}
		lines++
		switch {
		case strongSignRe.MatchString(text) || strings.Contains(text, " --hash=sha"):
			signs++
			possible++
			continue
		case rangeRe.MatchString(text):
			ranges++
		}
		if possibleRequirement(text) {
			possible++
		}
	}
	base := strings.TrimSuffix(path.Base(p), path.Ext(p))
	listed := !otherListRe.MatchString(base) && (listNameRe.MatchString(base) || listNameRe.MatchString(path.Base(path.Dir(p))))
	switch {
	case lines == 0:
		return false
	case signs > 0:
		return 2*possible >= lines
	}
	return possible == lines && (ranges > 0 || listed)
}

// textHead is how much of a file without a telling name is looked at first.
const textHead = 64 << 10

// readText reads a file whose name says nothing. It returns nil when the
// file is something else, which the start of a large one is enough for.
func readText(fsys fs.FS, p string) ([]byte, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	head, err := io.ReadAll(io.LimitReader(f, textHead))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	data := bytes.TrimPrefix(head, []byte("\xef\xbb\xbf"))
	if len(head) == textHead {
		// The last line can be cut off.
		data = data[:bytes.LastIndexByte(data, '\n')+1]
	}
	if !looksLikeAnyRequirements(p, data) {
		return nil, nil
	}
	if len(head) < textHead {
		return data, nil
	}
	if data, err = readFile(fsys, p); err != nil || !looksLikeAnyRequirements(p, data) {
		return nil, err
	}
	return data, nil
}
