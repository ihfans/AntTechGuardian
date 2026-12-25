// SPDX-License-Identifier: AGPL-3.0-or-later

package pipinstall

import (
	"errors"
	"io/fs"
	"path"
	"regexp"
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

// Add records the file that ref names on loc. paths are where it can be,
// relative to the scan root, the most likely first. Paths that leave the scan
// root are ignored. known is false when the commands do not determine all of
// the places. A name that leads to no file is an unresolved requirement: what
// it installs is not known, and it can be made while the commands run.
func (c *Collector) Add(ref Ref, loc domain.Location, paths []string, known bool) {
	if c.count++; c.count > maxRefs+1 {
		return
	}
	if c.count > maxRefs {
		c.unresolved(ref, loc, tooMany)
		return
	}
	reason := notFound
	switch {
	case strings.Contains(ref.Raw, "://"):
		reason, paths = remote, nil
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
		if id := "\x00" + p; !c.seen[id] {
			c.seen[id] = true
			c.res.Includes = append(c.res.Includes, domain.FileReference{
				Ecosystem: domain.EcosystemPyPI, Path: p, Name: shown(ref.Raw), Location: loc,
			})
		}
		return
	}
	c.unresolved(ref, loc, reason)
}

var userRe = regexp.MustCompile(`://[^/\s]*@`)

func (c *Collector) unresolved(ref Ref, loc domain.Location, reason string) {
	req := scan.UnresolvedInclude(domain.FileReference{
		Ecosystem: domain.EcosystemPyPI, Name: shown(ref.Raw), Location: loc,
	}, reason)
	if !c.seen[req.Source] {
		c.seen[req.Source] = true
		c.res.Requirements = append(c.res.Requirements, req)
	}
}

// shown returns the name of a file for a report, without credentials.
func shown(name string) string {
	name = strings.Join(strings.Fields(strings.Trim(name, `"'`)), " ")
	name = userRe.ReplaceAllString(registryurl.RedactText(name), "://")
	if len(name) > maxRaw {
		name = strings.ToValidUTF8(name[:maxRaw], "") + "..."
	}
	return "-r " + name
}
