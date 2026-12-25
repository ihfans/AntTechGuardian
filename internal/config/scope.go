// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ihfans/AntTechGuardian/internal/i18n"
)

// MaxAcknowledgementTerm is the longest an acknowledgement of an
// unsupported file may stay valid, counted from the time of the scan. A
// gap accepted for longer would stop being reviewed.
const MaxAcknowledgementTerm = 90 * 24 * time.Hour

// maxAcknowledgements bounds the number of acknowledged paths.
const maxAcknowledgements = 10_000

// maxReasonLen bounds the length of an acknowledgement reason.
const maxReasonLen = 1024

// Scope holds the scan scope settings of the configuration file. Scope is
// only read from the configuration file, never from the environment or
// flags, so that every accepted gap is written down where it is reviewed.
type Scope struct {
	// AcknowledgeUnsupported lists unsupported files the user accepts as
	// coverage gaps, one path at a time.
	AcknowledgeUnsupported []Acknowledgement `koanf:"acknowledge_unsupported"`
	// Exclude lists files and directories that are left out of the scan.
	Exclude []Exclusion `koanf:"exclude"`
}

// Acknowledgement is one entry of scope.acknowledge_unsupported.
type Acknowledgement struct {
	// Path is the file, relative to the scanned directory, with forward
	// slashes, for example "legacy/Gemfile.lock".
	Path string `koanf:"path"`
	// Reason says why the gap is accepted. It is required.
	Reason string `koanf:"reason"`
	// ExpiresText is expires as written: a date (YYYY-MM-DD) or an RFC 3339
	// time.
	ExpiresText any `koanf:"expires"`
	// Expires is when the acknowledgement stops applying. A date means
	// 00:00 UTC of that day: on the day itself the file is a gap again.
	Expires time.Time `koanf:"-"`
}

// resolve validates the scope and parses the expiry times.
func (s *Scope) resolve() error {
	if len(s.AcknowledgeUnsupported) > maxAcknowledgements {
		return i18n.NewError("cfg_too_many", map[string]any{"Key": "scope.acknowledge_unsupported", "Count": len(s.AcknowledgeUnsupported), "Max": maxAcknowledgements})
	}
	var errs []error
	seen := make(map[string]int, len(s.AcknowledgeUnsupported))
	for i := range s.AcknowledgeUnsupported {
		a := &s.AcknowledgeUnsupported[i]
		where := fmt.Sprintf("scope.acknowledge_unsupported[%d]", i)
		a.Path = strings.TrimSpace(a.Path)
		if err := checkAckPath(a.Path); err != nil {
			errs = append(errs, fmt.Errorf("%s: path %w", where, err))
		} else if first, dup := seen[a.Path]; dup {
			errs = append(errs, fmt.Errorf("%s: path %w", where, i18n.NewError("cfg_path_acknowledged", map[string]any{"Value": fmt.Sprintf("%q", a.Path), "Entry": first})))
		} else {
			seen[a.Path] = i
		}
		a.Reason = strings.TrimSpace(a.Reason)
		if err := checkReason(a.Reason); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		exp, err := parseExpires(a.ExpiresText)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: expires %w", where, err))
		}
		a.Expires = exp
	}
	errs = append(errs, s.resolveExclusions())
	return errors.Join(errs...)
}

// checkAckPath accepts a clean, relative, slash-separated file path that
// does not leave the scanned directory.
func checkAckPath(p string) error {
	switch {
	case p == "":
		return i18n.NewError("cfg_required")
	case !printable(p):
		return i18n.NewError("cfg_control_characters")
	case strings.Contains(p, `\`):
		return i18n.NewError("cfg_path_slashes", map[string]any{"Value": fmt.Sprintf("%q", p)})
	case strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':'):
		return i18n.NewError("cfg_path_relative", map[string]any{"Value": fmt.Sprintf("%q", p)})
	case strings.ContainsAny(p, "*?["):
		return i18n.NewError("cfg_path_pattern", map[string]any{"Value": fmt.Sprintf("%q", p)})
	case path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../"):
		return i18n.NewError("cfg_path_unclean", map[string]any{"Value": fmt.Sprintf("%q", p)})
	}
	return nil
}

// parseExpires parses a YAML date or an RFC 3339 time. The YAML parser
// may already have decoded an unquoted timestamp.
func parseExpires(v any) (time.Time, error) {
	var s string
	switch x := v.(type) {
	case nil:
		return time.Time{}, i18n.NewError("cfg_expires_required")
	case time.Time:
		return x.UTC(), nil
	case string:
		s = strings.TrimSpace(x)
	default:
		return time.Time{}, i18n.NewError("cfg_expires_type", map[string]any{"Value": v})
	}
	if s == "" {
		return time.Time{}, i18n.NewError("cfg_expires_required")
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Time{}, i18n.NewError("cfg_expires_format", map[string]any{"Value": fmt.Sprintf("%q", s)})
}

func printable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}
