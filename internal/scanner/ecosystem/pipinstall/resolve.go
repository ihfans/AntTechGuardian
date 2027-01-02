// SPDX-License-Identifier: AGPL-3.0-or-later

package pipinstall

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	scan "github.com/ihfans/AntTechGuardian/internal/scanner"
)

// Reasons why a named file is not read, as they appear in a report.
const (
	notKnown = "path not known"
	notFound = "not among the scanned files"
	excluded = "excluded from the scan"
	remote   = "never fetched"
	linked   = "behind a symbolic link"
	tooMany  = "too many files are named"
)

// maxRaw bounds how much of a name is shown.
const maxRaw = 200

// Collector adds the files that the commands of one file name to its result.
type Collector struct {
	fsys  fs.FS
	res   *domain.ParseResult
	seen  map[string]bool
	count int
}

// NewCollector returns a collector for a file of fsys.
func NewCollector(fsys fs.FS, res *domain.ParseResult) *Collector {
	return &Collector{fsys: fsys, res: res, seen: map[string]bool{}}
}

// Place returns where a file that a command names can be: its location in the
// file with the command and the paths relative to the scan root, the most
// likely first. Paths that leave the scan root are ignored. known is false when
// the commands do not determine all of the places.
type Place func(Ref) (loc domain.Location, paths []string, known bool)

// Add records the files that a command names. A name of a file to install that
// leads to none is an unresolved requirement: what it installs is not known,
// and it can be made while the commands run. Constraints install nothing. What
// they would have pinned stays unresolved where it is required, so nothing is
// said about those that are not found.
func (c *Collector) Add(in Install, place Place) {
	var constraints []string
	for _, ref := range in.Constraints {
		if c.count++; c.count > maxRefs {
			break
		}
		loc, paths, known := place(ref)
		if p, _ := c.find(ref, paths, known); p != "" {
			constraints = append(constraints, p)
			c.include(domain.FileReference{Path: p, Location: loc, Name: shown(ref), Constraint: true})
		}
	}
	slices.Sort(constraints)
	constraints = slices.Compact(constraints)
	for _, ref := range in.Files {
		loc, paths, known := place(ref)
		if c.count++; c.count > maxRefs {
			c.unresolved(ref, loc, tooMany)
			return
		}
		if p, reason := c.find(ref, paths, known); p != "" {
			c.include(domain.FileReference{Path: p, Location: loc, Name: shown(ref), Constraints: constraints})
		} else {
			c.unresolved(ref, loc, reason)
		}
	}
}

// include adds a file once for each way in which it is used.
func (c *Collector) include(r domain.FileReference) {
	r.Ecosystem = domain.EcosystemPyPI
	id := fmt.Sprintf("\x00%s\x00%t\x00%s", r.Path, r.Constraint, strings.Join(r.Constraints, "\x00"))
	if !c.seen[id] {
		c.seen[id] = true
		c.res.Includes = append(c.res.Includes, r)
	}
}

// find returns the first of the paths with a file, or why there is none.
func (c *Collector) find(ref Ref, paths []string, known bool) (found, reason string) {
	reason = notFound
	switch {
	case strings.Contains(ref.Raw, "://"):
		return "", remote
	case !known:
		reason = notKnown
	}
	for _, p := range paths {
		if strings.Contains(p, Unknown) || !fs.ValidPath(p) || p == "." {
			continue
		}
		info, err := fs.Stat(c.fsys, p)
		switch {
		case errors.Is(err, scan.ErrExcluded):
			if reason != linked {
				reason = excluded
			}
			continue
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrInvalid), err == nil && info.IsDir():
			continue
		case err != nil:
			// A place is only possible below a directory.
			if parent, perr := fs.Stat(c.fsys, path.Dir(p)); errors.Is(perr, scan.ErrSymlink) {
				reason = linked
				continue
			} else if perr != nil || !parent.IsDir() {
				continue
			}
		}
		// A file that cannot be read is for the scanner to report.
		return p, ""
	}
	return "", reason
}

var userRe = regexp.MustCompile(`://[^/\s]*@`)

func (c *Collector) unresolved(ref Ref, loc domain.Location, reason string) {
	req := scan.UnresolvedInclude(domain.FileReference{
		Ecosystem: domain.EcosystemPyPI, Name: shown(ref), Location: loc,
	}, reason)
	if !c.seen[req.Source] {
		c.seen[req.Source] = true
		c.res.Requirements = append(c.res.Requirements, req)
	}
}

// shown returns how a command names a file for a report, without credentials.
func shown(ref Ref) string {
	name := strings.Join(strings.Fields(strings.Trim(ref.Raw, `"'`)), " ")
	name = userRe.ReplaceAllString(registryurl.RedactText(name), "://")
	if len(name) > maxRaw {
		name = strings.ToValidUTF8(name[:maxRaw], "") + "..."
	}
	return ref.Option + " " + name
}
