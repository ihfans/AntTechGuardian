// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// kind says what an entry of the lockfile stands for.
type kind int

const (
	// kindPackage is a third-party package.
	kindPackage kind = iota
	// kindWorkspace is a workspace of a Yarn 2 lockfile: first-party
	// code whose dependencies are roots.
	kindWorkspace
	// kindLocal is a local directory ("portal:", "link:", a "file:"
	// directory): first-party code whose dependencies are roots with the
	// scope it is used with.
	kindLocal
)

// dep is one dependency of an entry: the declared name and range, which
// together form the descriptor of the entry it resolves to.
type dep struct {
	name, rng string
	scope     domain.Scope // prod or optional
	line      int
}

// entry is one entry of the lockfile, in either format.
type entry struct {
	line        int
	descriptors []string
	kind        kind
	// name and version identify the package; name is the real name
	// (not an alias).
	name, version       string
	resolved, integrity string
	// conditional is set for a package limited to some platforms by a
	// "conditions" field; Yarn records no checksum for the ones it did not
	// download.
	conditional bool
	// wsPath is the directory of a workspace, relative to the lockfile.
	wsPath string
	deps   []dep
	// declared is set for a Yarn 1 entry whose keys name different
	// packages: the package each descriptor names, in the same order.
	declared []string
}

// lockfile is a parsed lockfile: its entries in file order and an index
// of the descriptors.
type lockfile struct {
	berry   bool
	entries []*entry
	byDesc  map[string]*entry
	// byBase indexes the descriptors that Yarn bound to the project
	// ("file:./x::locator=root%40workspace%3A.") by their part before
	// the parameters, which is how dependencies and resolutions write
	// them.
	byBase map[string][]*entry
}

func newLockfile(berry bool) *lockfile {
	return &lockfile{berry: berry, byDesc: make(map[string]*entry), byBase: make(map[string][]*entry)}
}

// add records an entry. Every descriptor must name one entry only.
func (lf *lockfile) add(e *entry) error {
	for _, d := range e.descriptors {
		if prev, ok := lf.byDesc[d]; ok {
			return fmt.Errorf("line %d: descriptor %q is also the key of the entry at line %d", e.line, d, prev.line)
		}
		lf.byDesc[d] = e
		if base, _, ok := strings.Cut(d, "::"); ok && lf.berry {
			if es := lf.byBase[base]; len(es) == 0 || es[len(es)-1] != e {
				lf.byBase[base] = append(es, e)
			}
		}
	}
	lf.entries = append(lf.entries, e)
	return nil
}

// lookup returns the entry a dependency "name": "rng" of the entry from
// resolves to. In the Yarn 2 format, a range without protocol is also
// looked up with the default "npm:" protocol, as Yarn does, and a range
// that Yarn bound to the locator of the depending entry
// ("portal:../x::locator=ws%40workspace%3Apackages%2Fws") or of the
// project is found without those parameters.
func (lf *lockfile) lookup(from *entry, name, rng string) (*entry, bool) {
	if e, ok := lf.byDesc[name+"@"+rng]; ok {
		return e, true
	}
	if !lf.berry {
		return nil, false
	}
	if !hasProtocol(rng) {
		if e, ok := lf.byDesc[name+"@npm:"+rng]; ok {
			return e, true
		}
	}
	es := lf.byBase[name+"@"+rng]
	if len(es) == 1 {
		return es[0], true
	}
	var match *entry
	for _, e := range es {
		for _, d := range e.descriptors {
			base, params, ok := strings.Cut(d, "::")
			if !ok || base != name+"@"+rng {
				continue
			}
			q, err := url.ParseQuery(params)
			if err != nil || from == nil || q.Get("locator") != from.resolved {
				continue
			}
			if match != nil && match != e {
				return nil, false
			}
			match = e
		}
	}
	return match, match != nil
}

// hasProtocol reports whether a range starts with a protocol such as
// "npm:", "workspace:" or "https:".
func hasProtocol(rng string) bool {
	i := strings.IndexByte(rng, ':')
	if i <= 0 {
		return false
	}
	for j, c := range rng[:i] {
		switch {
		case c >= 'a' && c <= 'z':
		case j > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return true
}

// splitDescriptor splits "name@range" and "@scope/name@range" at the "@"
// that ends the name, and validates the name.
func splitDescriptor(s string) (name, rng string, err error) {
	start := 0
	if strings.HasPrefix(s, "@") {
		start = 1
	}
	i := strings.IndexByte(s[start:], '@')
	if i < 0 {
		return "", "", fmt.Errorf("invalid descriptor %q", s)
	}
	name, rng = s[:start+i], s[start+i+1:]
	if err := npm.CheckName(name); err != nil {
		return "", "", fmt.Errorf("descriptor %q: %w", s, err)
	}
	return name, rng, nil
}

// checkDepName validates the name of a dependency.
func checkDepName(what, name string) error {
	if err := npm.CheckName(name); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}
