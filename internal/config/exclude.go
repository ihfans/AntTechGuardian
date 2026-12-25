// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

// MaxExclusionTerm is the longest a path may stay excluded, counted from
// the time of the scan, for the same reason as [MaxAcknowledgementTerm].
const MaxExclusionTerm = MaxAcknowledgementTerm

// maxExclusions bounds the number of excluded paths.
const maxExclusions = 10_000

// Exclusion is one entry of scope.exclude: a file or a directory that a
// scan leaves out.
type Exclusion struct {
	// Path is relative to the scanned directory, with forward slashes. A
	// directory ends with a slash ("testdata/broken/"), so that a reviewer
	// sees that everything below it is left out.
	Path string `koanf:"path"`
	// Reason says why the path is left out. It is required.
	Reason string `koanf:"reason"`
	// ExpiresText is expires as written; see [Acknowledgement].
	ExpiresText any `koanf:"expires"`
	// Expires is when the exclusion stops applying, with the same meaning
	// of a date as for an [Acknowledgement].
	Expires time.Time `koanf:"-"`
}

// resolveExclusions validates scope.exclude and parses the expiry times.
func (s *Scope) resolveExclusions() error {
	if len(s.Exclude) > maxExclusions {
		return i18n.NewError("cfg_too_many", map[string]any{"Key": "scope.exclude", "Count": len(s.Exclude), "Max": maxExclusions})
	}
	var errs []error
	seen := make(map[string]int, len(s.Exclude))
	for i := range s.Exclude {
		x := &s.Exclude[i]
		where := fmt.Sprintf("scope.exclude[%d]", i)
		x.Path = strings.TrimSpace(x.Path)
		name := strings.TrimSuffix(x.Path, "/")
		if err := checkExcludePath(x.Path); err != nil {
			errs = append(errs, fmt.Errorf("%s: path %w", where, err))
		} else if first, dup := seen[name]; dup {
			errs = append(errs, fmt.Errorf("%s: path %w", where, i18n.NewError("cfg_path_excluded", map[string]any{"Value": fmt.Sprintf("%q", x.Path), "Entry": first})))
		} else {
			seen[name] = i
		}
		x.Reason = strings.TrimSpace(x.Reason)
		if err := checkReason(x.Reason); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		exp, err := parseExpires(x.ExpiresText)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: expires %w", where, err))
		}
		x.Expires = exp
	}
	// One path has one reason and one expiry: an entry inside another
	// excluded directory would keep a part excluded after the other expired.
	for i := range s.Exclude {
		name := strings.TrimSuffix(s.Exclude[i].Path, "/")
		if at, ok := seen[name]; !ok || at != i {
			continue
		}
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			if outer, ok := seen[dir]; ok {
				errs = append(errs, fmt.Errorf("scope.exclude[%d]: path %w", i, i18n.NewError("cfg_path_inside", map[string]any{"Value": fmt.Sprintf("%q", s.Exclude[i].Path), "Outer": fmt.Sprintf("%q", s.Exclude[outer].Path), "Entry": outer})))
				break
			}
		}
	}
	return errors.Join(errs...)
}

// checkExcludePath accepts the clean relative path of one file, or of one
// directory with a slash at the end. Whatever stands for the whole project
// and every pattern is refused: a pattern would also leave out files that
// were added after the review.
func checkExcludePath(p string) error {
	name := strings.TrimSuffix(p, "/")
	switch c := path.Clean(p); {
	case p == "":
		return i18n.NewError("cfg_required")
	case !strings.Contains(p, `\`) && (c == "." || strings.Trim(c, "/*.") == "" && !strings.HasPrefix(c, "..")):
		return i18n.NewError("cfg_path_too_broad", map[string]any{"Value": fmt.Sprintf("%q", p)})
	case strings.ContainsAny(p, "*?["):
		return i18n.NewError("cfg_path_exclude_pattern", map[string]any{"Value": fmt.Sprintf("%q", p)})
	}
	return checkAckPath(name)
}
