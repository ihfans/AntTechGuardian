// SPDX-License-Identifier: AGPL-3.0-or-later

package pypi

import (
	"bytes"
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
