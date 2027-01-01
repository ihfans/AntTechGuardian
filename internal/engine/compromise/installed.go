// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
	"github.com/ihfans/AntTechGuardian/internal/version"
	"github.com/ihfans/AntTechGuardian/internal/version/osvrange"
)

// Limits of the search for installed copies. They are variables for tests.
var (
	installedTime       = 10 * time.Second
	maxInstalledEntries = 1_000_000
)

const (
	// maxInstalledDepth bounds how deep directories are nested. Each level
	// keeps one directory open.
	maxInstalledDepth = 64
	maxPackageFile    = 4 << 20
	// maxListed bounds the paths that are listed one by one.
	maxListed = 1000
)

// What an installed copy is.
const (
	// CopyMalicious: an advisory lists the installed version.
	CopyMalicious = "malicious"
	// CopyOther: another version of the package, which none of its advisories
	// about malicious code lists.
	CopyOther = "other_version"
	// CopyUnknown: the version could not be read or compared.
	CopyUnknown = "unknown"
)

// Where the version of an installed copy comes from.
const (
	BasisPackageJSON   = "package_json"
	BasisMetadata      = "python_metadata"
	BasisDirectoryName = "directory_name"
)

// Why something was not looked at.
const (
	// UnreadLink: a symbolic link to a place that was not searched.
	UnreadLink = "symbolic_link"
	// UnreadFile: a file or directory that could not be read.
	UnreadFile = "unreadable"
	// UnreadInvalid: a package.json that is not valid.
	UnreadInvalid = "invalid"
	// UnreadDepth: a directory that is nested too deeply.
	UnreadDepth = "depth_limit"
)

// Limits that end the search early.
const (
	LimitEntries = "entry_limit"
	LimitTime    = "time_limit"
)

// Copy is an installed copy of a malicious package.
type Copy struct {
	// Path is the directory or file relative to the scan target.
	Path    string
	Name    string
	Version string
	Status  string
	Basis   string
	// OtherName is the name in the package.json when it differs from the name
	// the package is installed under. Its version is then not certain to be
	// one of this package.
	OtherName string
	// Advisory lists the version when Status is [CopyMalicious].
	Advisory domain.AdvisoryID
}

// Unread is something that may hold a copy but was not looked at.
type Unread struct{ Path, Reason string }

// Installed describes the search for installed copies.
type Installed struct {
	// NodeModules and Python count the directories with installed packages,
	// Packages the packages in them.
	NodeModules, Python, Packages int
	// UnreadCount counts what was not looked at. Unread lists the first ones.
	UnreadCount int
	Unread      []Unread
	// Limit is set when the search ended early.
	Limit string
}

// Complete reports whether everything was looked at.
func (s *Installed) Complete() bool { return s.Limit == "" && s.UnreadCount == 0 }

func (s *Installed) unread(p, reason string) {
	s.UnreadCount++
	if len(s.Unread) < maxListed {
		s.Unread = append(s.Unread, Unread{p, reason})
	}
}

// CanBeInstalled reports whether installed copies of the package of the
// subject are searched for. That is so for npm and PyPI.
func (s *Subject) CanBeInstalled() bool { return len(wantedPackages(s)) > 0 }

// wantedKey names a package independent of its spelling.
type wantedKey struct {
	eco  domain.Ecosystem
	name string
}

func keyOf(eco domain.Ecosystem, name string) wantedKey {
	return wantedKey{eco, domain.PackageNameKey(eco, name)}
}

// wantedPackages returns the packages of a subject to search for.
func wantedPackages(s *Subject) []wantedKey {
	var out []wantedKey
	add := func(eco domain.Ecosystem, name string) {
		if k := keyOf(eco, name); (eco == domain.EcosystemNPM || eco == domain.EcosystemPyPI) && name != "" && !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	if s.Package != nil {
		add(s.Package.Ecosystem, s.Package.Name)
		return out
	}
	for _, r := range s.Records {
		for _, af := range r.Advisory.Affected {
			add(af.Ecosystem, af.Name)
		}
	}
	return out
}

// judge says what the advisories of a subject say about an installed
// version.
func (s *Subject) judge(k wantedKey, v string) (string, domain.AdvisoryID) {
	c, err := version.ForEcosystem(k.eco)
	if err != nil {
		return CopyUnknown, ""
	}
	if _, err := c.Compare(v, v); err != nil {
		return CopyUnknown, ""
	}
	status := CopyOther
	for _, r := range s.Records {
		for _, af := range r.Advisory.Affected {
			if keyOf(af.Ecosystem, af.Name) != k {
				continue
			}
			switch osvrange.Evaluate(af, v).Status {
			case osvrange.Affected:
				return CopyMalicious, r.Advisory.ID
			case osvrange.NotEvaluable:
				status = CopyUnknown
			}
		}
	}
	if s.Package != nil && (len(s.Records) == 0 || len(s.RecordedAs) > 0 && status == CopyOther && k == keyOf(s.Package.Ecosystem, s.Package.Name)) {
		// The records could not be read, or they list the versions of another
		// package. The finding still names a version.
		if n, err := c.Compare(v, s.Package.Version); err == nil && n == 0 {
			return CopyMalicious, ""
		}
		return CopyUnknown, ""
	}
	return status, ""
}

// installedSearch walks the directories in which package managers install
// packages. It reads the name and version of a package and nothing else.
type installedSearch struct {
	ctx      context.Context
	top      *os.Root
	bases    []string // absolute paths of top, for absolute links
	subjects []Subject
	guides   []Guide
	wanted   map[wantedKey][]int
	names    [][]byte // the npm names in wanted
	entries  int
	// visited holds the node_modules directories and the packages in them,
	// links the links that should lead to one.
	visited map[string]bool
	links   []pendingLink
	res     *Installed
}

type pendingLink struct{ path, target string }

var errInstalledLimit = errors.New("limit reached")

// installed searches dir for installed copies of the packages of the
// subjects and adds them to the guides. It returns nil when there is nothing
// to search for. Symbolic links are not followed; one that leads to a place
// the search does not visit is reported.
func installed(ctx context.Context, dir string, subjects []Subject, guides []Guide) (*Installed, error) {
	s := &installedSearch{subjects: subjects, guides: guides, wanted: map[wantedKey][]int{}, visited: map[string]bool{}, res: &Installed{}}
	for i := range subjects {
		for _, k := range wantedPackages(&subjects[i]) {
			if s.wanted[k] == nil && k.eco == domain.EcosystemNPM {
				s.names = append(s.names, []byte(k.name))
			}
			s.wanted[k] = append(s.wanted[k], i)
		}
	}
	if len(s.wanted) == 0 {
		return nil, nil
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	base, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	s.bases = []string{base, abs}
	if s.top, err = os.OpenRoot(dir); err != nil {
		return nil, err
	}
	defer s.top.Close()
	sctx, cancel := context.WithTimeout(ctx, installedTime)
	defer cancel()
	s.ctx = sctx

	visit := s.project
	if filepath.Base(s.bases[0]) == "node_modules" {
		visit = s.nodeModules
	}
	if err = visit(s.top, ".", 0); err == nil {
		s.checkLinks()
	}
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case errors.Is(err, errInstalledLimit):
	case err != nil:
		return nil, err
	}
	for i := range guides {
		slices.SortStableFunc(guides[i].Copies, func(a, b Copy) int { return copyRank(a) - copyRank(b) })
	}
	return s.res, nil
}

func copyRank(c Copy) int {
	return slices.Index([]string{CopyMalicious, CopyUnknown, CopyOther}, c.Status)
}

// list returns the entries of the directory r. A directory that cannot be
// read is recorded, and only a limit is an error.
func (s *installedSearch) list(r *os.Root, p string) ([]fs.DirEntry, error) {
	if s.ctx.Err() != nil {
		s.res.Limit = LimitTime
		return nil, errInstalledLimit
	}
	f, err := r.Open(".")
	if err != nil {
		if p == "." {
			return nil, err
		}
		s.res.unread(p, UnreadFile)
		return nil, nil
	}
	defer f.Close()
	var out []fs.DirEntry
	for {
		some, err := f.ReadDir(4096)
		out = append(out, some...)
		if s.entries += len(some); s.entries > maxInstalledEntries {
			s.res.Limit = LimitEntries
			return nil, errInstalledLimit
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.res.unread(p, UnreadFile)
			break
		}
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// enter calls f with the directory name of r, unless it cannot be opened.
func (s *installedSearch) enter(r *os.Root, name, p string, depth int, f func(*os.Root, string, int) error) error {
	if s.ctx.Err() != nil {
		s.res.Limit = LimitTime
		return errInstalledLimit
	}
	if depth >= maxInstalledDepth {
		s.res.unread(p, UnreadDepth)
		return nil
	}
	sub, err := r.OpenRoot(name)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.res.unread(p, UnreadFile)
		}
		return nil
	}
	defer sub.Close()
	return f(sub, p, depth+1)
}

// isLink reports whether an entry leads to another place: a symbolic link,
// or on Windows also a junction.
func isLink(m fs.FileMode) bool { return m&(fs.ModeSymlink|fs.ModeIrregular) != 0 }

// checkLinks reports the links to places that the search did not visit after
// all, because another link stands in between.
func (s *installedSearch) checkLinks() {
	for _, l := range s.links {
		if s.visited[l.target] {
			continue
		}
		if _, err := s.top.Stat(filepath.FromSlash(l.target)); !errors.Is(err, fs.ErrNotExist) {
			s.res.unread(l.path, UnreadLink)
		}
	}
}

// environment notes a link with the name of a directory for installed
// packages.
func (s *installedSearch) environment(r *os.Root, name, p string) {
	target, ok := s.target(r, name, p)
	switch {
	case !ok || name == "node_modules" && path.Base(target) != name:
		s.res.unread(path.Join(p, name), UnreadLink)
	case name == "node_modules":
		s.links = append(s.links, pendingLink{path.Join(p, name), target})
	}
}

// isPythonDir reports whether a directory holds installed Python packages
// and nothing else of interest.
func isPythonDir(name string) bool { return name == "site-packages" || name == "dist-packages" }

// environmentLinks are names of directories that hold installed packages. A
// link with such a name is reported when it leads elsewhere.
var environmentLinks = []string{"node_modules", "site-packages", "dist-packages", "__pypackages__", ".venv", "venv", ".virtualenv", "virtualenv"}

// project visits a directory that is not itself an installed package.
func (s *installedSearch) project(r *os.Root, p string, depth int) error {
	entries, err := s.list(r, p)
	if err != nil {
		return err
	}
	python := isPythonDir(path.Base(p)) || p == "." && isPythonDir(filepath.Base(s.bases[0]))
	found := python
	for _, e := range entries {
		name := e.Name()
		child := path.Join(p, name)
		if metadata := pythonMetadata(name); metadata != nil {
			// An "egg-info" without a version is that of a source tree.
			found = found || !strings.HasSuffix(name, ".egg-info")
			s.python(r, e, child, metadata)
		}
		switch {
		case isLink(e.Type()):
			if slices.Contains(environmentLinks, name) {
				s.environment(r, name, p)
			}
		case !e.IsDir(), name == ".git", name == ".hg", name == ".svn":
		case name == "node_modules":
			err = s.enter(r, name, child, depth, s.nodeModules)
		case !python:
			err = s.enter(r, name, child, depth, s.project)
		}
		if err != nil {
			return err
		}
	}
	if found {
		s.res.Python++
	}
	return nil
}

// nodeModules visits a node_modules directory, or a scope in one.
func (s *installedSearch) nodeModules(r *os.Root, p string, depth int) error {
	entries, err := s.list(r, p)
	if err != nil {
		return err
	}
	scope := ""
	if base := path.Base(p); strings.HasPrefix(base, "@") {
		scope = base + "/"
	} else {
		s.res.NodeModules++
		s.visited[p] = true
	}
	for _, e := range entries {
		name := e.Name()
		child := path.Join(p, name)
		switch {
		case isLink(e.Type()):
			if !strings.HasPrefix(name, ".") {
				s.link(r, name, child, scope+name)
			}
		case !e.IsDir():
		case strings.HasPrefix(name, "@") && scope == "":
			err = s.enter(r, name, child, depth, s.nodeModules)
		case strings.HasPrefix(name, "."):
			// ".pnpm", ".store" and ".bun" hold the packages of some package
			// managers in node_modules directories of their own.
			if name != ".bin" {
				err = s.enter(r, name, child, depth, s.project)
			}
		default:
			err = s.enter(r, name, child, depth, func(r *os.Root, p string, depth int) error {
				s.res.Packages++
				s.visited[p] = true
				s.npm(r, p, scope+name)
				switch fi, err := r.Lstat("node_modules"); {
				case errors.Is(err, fs.ErrNotExist):
				case err != nil:
					s.res.unread(path.Join(p, "node_modules"), UnreadFile)
				case fi.IsDir():
					return s.enter(r, "node_modules", path.Join(p, "node_modules"), depth, s.nodeModules)
				case isLink(fi.Mode()):
					s.environment(r, "node_modules", p)
				}
				return nil
			})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// target returns where the link name in the directory p leads, relative to
// the scan target. ok is false when that is outside of it. Only the text of
// the link is used.
func (s *installedSearch) target(r *os.Root, name, p string) (string, bool) {
	to, err := r.Readlink(name)
	if err != nil {
		return "", false
	}
	if filepath.IsAbs(to) {
		for _, base := range s.bases {
			if rel, err := filepath.Rel(base, to); err == nil && filepath.IsLocal(rel) {
				return filepath.ToSlash(rel), true
			}
		}
		return "", false
	}
	to = path.Join(p, filepath.ToSlash(to))
	return to, filepath.IsLocal(filepath.FromSlash(to))
}

// link looks at a package that is a link. One that leads to a node_modules
// directory is visited there.
func (s *installedSearch) link(r *os.Root, name, p, pkg string) {
	to, ok := s.target(r, name, path.Dir(p))
	if !ok {
		s.res.unread(p, UnreadLink)
		return
	}
	parent := path.Dir(to)
	if strings.HasPrefix(path.Base(parent), "@") {
		parent = path.Dir(parent)
	}
	if path.Base(parent) == "node_modules" {
		s.links = append(s.links, pendingLink{p, to})
		return
	}
	sub, err := s.top.OpenRoot(filepath.FromSlash(to))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.res.unread(p, UnreadLink)
		}
		return
	}
	defer sub.Close()
	s.res.Packages++
	s.npm(sub, p, pkg)
}

// npm looks at the package in the directory r, installed as name.
func (s *installedSearch) npm(r *os.Root, p, name string) {
	asName := s.wanted[keyOf(domain.EcosystemNPM, name)] != nil
	data, err := fs.ReadFile(scanner.NewFS(r, maxPackageFile), "package.json")
	if errors.Is(err, fs.ErrNotExist) && !asName {
		return // not a package
	}
	if err == nil && !asName && !slices.ContainsFunc(s.names, func(n []byte) bool { return bytes.Contains(data, n) }) &&
		!bytes.Contains(data, []byte(`\u`)) && !bytes.Contains(data, []byte(`\/`)) {
		return // also not under another name
	}
	// A struct would also take a "Name" or "VERSION" that npm ignores.
	var m map[string]json.RawMessage
	if err == nil {
		if json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &m) != nil {
			s.res.unread(path.Join(p, "package.json"), UnreadInvalid)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		s.res.unread(path.Join(p, "package.json"), UnreadFile)
	}
	var manifest, v string
	_ = json.Unmarshal(m["name"], &manifest) // empty when it is no text
	_ = json.Unmarshal(m["version"], &v)
	v = strings.TrimLeft(strings.TrimSpace(v), "v=")
	if manifest != "" && s.wanted[keyOf(domain.EcosystemNPM, manifest)] != nil {
		s.found(keyOf(domain.EcosystemNPM, manifest), Copy{Path: p, Name: manifest, Version: v, Basis: BasisPackageJSON})
	} else if asName {
		// Either another package under this name, as with "npm:" aliases, or
		// one whose package.json does not tell the truth.
		c := Copy{Path: p, Name: name, Version: v, Basis: BasisPackageJSON}
		if manifest != name {
			c.OtherName = manifest
		}
		s.found(keyOf(domain.EcosystemNPM, name), c)
	}
}

// pythonMetadata returns the files that can hold the metadata of an
// installed Python distribution, relative to its directory entry, by the
// name of the entry; nil for other entries.
func pythonMetadata(name string) []string {
	switch {
	case strings.HasSuffix(name, ".dist-info"):
		return []string{"METADATA"}
	case strings.HasSuffix(name, ".egg-info"):
		return []string{"PKG-INFO"}
	case strings.HasSuffix(name, ".egg"):
		return []string{"EGG-INFO", "PKG-INFO"}
	}
	return nil
}

// distribution returns the name and version in the name of a metadata
// directory, such as "Foo_Bar-1.2.dist-info" or "foo-1.2-py3.9.egg-info".
func distribution(entry string) (name, v string) {
	base := strings.TrimSuffix(entry, path.Ext(entry))
	name, rest, _ := strings.Cut(base, "-")
	v, _, _ = strings.Cut(rest, "-")
	if path.Ext(entry) == ".dist-info" {
		// Old tools kept a "-" in the name.
		if i := strings.LastIndexByte(base, '-'); i >= 0 {
			name, v = base[:i], base[i+1:]
		}
	}
	return name, strings.ReplaceAll(v, "_", "-")
}

// python looks at the metadata entry e of an installed distribution. The
// metadata is only read for the packages that are searched for.
func (s *installedSearch) python(r *os.Root, e fs.DirEntry, p string, metadata []string) {
	s.res.Packages++
	name, v := distribution(e.Name())
	k := keyOf(domain.EcosystemPyPI, name)
	if s.wanted[k] == nil {
		return
	}
	c := Copy{Path: p, Name: name, Version: v, Basis: BasisDirectoryName}
	file := e.Name()
	if e.IsDir() {
		file = path.Join(append([]string{file}, metadata...)...)
	}
	if !strings.HasSuffix(file, ".egg") { // a zip archive
		if n, mv, err := readMetadata(scanner.NewFS(r, maxPackageFile), file); err == nil && mv != "" && keyOf(domain.EcosystemPyPI, n) == k {
			// The name of the directory is what pip goes by. If the two
			// disagree, a malicious version in either one counts.
			if v == "" || mv == v || !s.malicious(k, v) {
				c.Name, c.Version, c.Basis = n, mv, BasisMetadata
			}
		}
	}
	s.found(k, c)
}

func (s *installedSearch) malicious(k wantedKey, v string) bool {
	return slices.ContainsFunc(s.wanted[k], func(i int) bool {
		status, _ := s.subjects[i].judge(k, v)
		return status == CopyMalicious
	})
}

// readMetadata returns the name and version in the header of a METADATA or
// PKG-INFO file.
func readMetadata(fsys fs.FS, file string) (name, v string, err error) {
	f, err := fsys.Open(file)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || fi.IsDir() {
		return "", "", errors.Join(err, scanner.ErrNotRegular)
	}
	lines := bufio.NewScanner(f)
	for lines.Scan() && (name == "" || v == "") {
		line := strings.TrimSuffix(lines.Text(), "\r")
		if line == "" {
			break // the description follows
		}
		key, value, _ := strings.Cut(line, ":")
		switch strings.ToLower(key) {
		case "name":
			name = strings.TrimSpace(value)
		case "version":
			v = strings.TrimSpace(value)
		}
	}
	return name, v, lines.Err()
}

// found adds a copy to the guides about its package.
func (s *installedSearch) found(k wantedKey, c Copy) {
	for _, i := range s.wanted[k] {
		c := c
		c.Status, c.Advisory = s.subjects[i].judge(k, c.Version)
		if c.OtherName != "" && c.Status == CopyMalicious {
			c.Status, c.Advisory = CopyUnknown, ""
		}
		g := &s.guides[i]
		n := 0
		for _, o := range g.Copies {
			if o.Status == c.Status {
				n++
			}
		}
		if n >= maxListed {
			g.MoreCopies++
			continue
		}
		g.Copies = append(g.Copies, c)
	}
}
