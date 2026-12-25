// SPDX-License-Identifier: AGPL-3.0-or-later

package gitrepo

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// In a linked worktree and in a submodule, .git is a file that names the git
// directory, usually outside of the scanned directory. Whoever made the
// scanned directory chose that name, so it proves nothing. What they cannot
// do is write to a directory outside. A link is therefore only followed when
// the named directory points back to the work tree:
//
//   - a linked worktree: DIR/worktrees/NAME, whose file "gitdir" names the
//     .git file, and whose file "commondir" is "../..", so that the
//     repository is DIR;
//   - a submodule: a git directory whose core.worktree is the work tree.
//
// Until then only those small files are read, and nothing from them is
// reported. A target inside of the scanned directory can be made up
// completely. It is then no different from a made-up .git directory: all
// reads stay in it.

const (
	maxLink   = 16 << 10
	maxConfig = 1 << 20
)

// linkTime bounds the check of a link. The path comes from the scanned
// directory and could be on a file system that does not answer.
const linkTime = 5 * time.Second

func openLink(dir string) (*Repo, error) {
	type result struct {
		repo *Repo
		err  error
	}
	done := make(chan result) // not buffered: a late result is closed below
	expired := make(chan struct{})
	go func() {
		r, err := followLink(dir)
		if err != nil && !errors.Is(err, ErrGitFile) {
			// Whatever is wrong with an unrelated directory is not a
			// property of the scanned repository.
			err = notVerified("the link cannot be checked")
		}
		if err == nil {
			if err = r.init(); err != nil {
				_ = r.Close()
				r = nil
			}
		}
		select {
		case done <- result{r, err}:
		case <-expired:
			if r != nil {
				_ = r.Close()
			}
		}
	}()
	timer := time.NewTimer(linkTime)
	defer timer.Stop()
	select {
	case res := <-done:
		return res.repo, res.err
	case <-timer.C:
		close(expired)
		return nil, notVerified("the target does not answer")
	}
}

// notVerified says why a link is not followed. The detail names no path:
// it would come from the scanned directory.
func notVerified(why string) error { return fmt.Errorf("%w: %s", ErrGitFile, why) }

// followLink opens the git directory that dir/.git names, if it points back.
func followLink(dir string) (_ *Repo, err error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	work, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	workRoot, err := os.OpenRoot(work)
	if err != nil {
		return nil, err
	}
	defer workRoot.Close()
	workInfo, err := workRoot.Stat(".")
	if err != nil {
		return nil, err
	}
	data, err := newRepo(workRoot).readFile(".git", maxLink)
	if err != nil {
		return nil, err
	}
	target, err := parseGitFile(data)
	if err != nil {
		return nil, err
	}
	target, err = resolvePointer(work, target)
	if err != nil {
		return nil, err
	}
	if target, err = filepath.EvalSymlinks(target); err != nil {
		return nil, notVerified("the target cannot be found")
	}
	// Opening something else than a directory can block or have effects.
	if fi, err := os.Stat(target); err != nil || !fi.IsDir() {
		return nil, notVerified("the target is not a directory")
	}
	root, err := os.OpenRoot(target)
	if err != nil {
		return nil, notVerified("the target cannot be opened")
	}
	r := newRepo(root)
	defer func() {
		if err != nil {
			_ = r.Close()
		}
	}()
	_, err = root.Lstat("commondir")
	switch {
	case err == nil:
		common, err := r.openCommon(target, work, workInfo)
		if err != nil {
			return nil, err
		}
		_ = r.Close()
		r = common
	case errors.Is(err, fs.ErrNotExist):
		if err := r.checkWorkTree(target, workInfo); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	return r, nil
}

// openCommon opens the repository of the linked worktree whose directory
// below "worktrees" is r, after checking that it belongs to the work tree
// at workPath.
func (r *Repo) openCommon(target, workPath string, work fs.FileInfo) (*Repo, error) {
	parent, name := filepath.Dir(target), filepath.Base(target)
	if filepath.Base(parent) != "worktrees" {
		return nil, notVerified("the target is not a directory of a worktree")
	}
	// The repository is above "worktrees". Whoever made a scanned directory
	// that is "worktrees" or lies in it could write the whole proof, but not
	// that repository. All of their work trees are below "worktrees" too, and
	// git puts none there.
	if inside, err := isWithin(workPath, parent); err != nil || inside {
		return nil, notVerified("the work tree is inside of the target's directory")
	}
	common, err := r.readPointer("commondir")
	if err != nil {
		return nil, err
	}
	if path.Clean(filepath.ToSlash(common)) != "../.." {
		return nil, notVerified("the repository of the worktree is in an unusual place")
	}
	back, err := r.readPointer("gitdir")
	if err != nil {
		return nil, err
	}
	if back, err = resolvePointer(target, back); err != nil {
		return nil, err
	}
	if filepath.Base(back) != ".git" || !sameDir(filepath.Dir(back), work) {
		return nil, notVerified("the worktree is registered for another directory")
	}
	root, err := os.OpenRoot(filepath.Dir(parent))
	if err != nil {
		return nil, notVerified("the repository of the worktree cannot be opened")
	}
	linked := "worktrees/" + name
	want, err := r.root.Stat(".")
	if err == nil {
		var got fs.FileInfo
		if got, err = root.Lstat(filepath.FromSlash(linked)); err == nil && !os.SameFile(got, want) {
			err = notVerified("the target changed while it was opened")
		}
	}
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	out := newRepo(root)
	out.linked = linked
	return out, nil
}

// checkWorkTree checks that the git directory r names the work tree in
// core.worktree, as git sets it for submodules.
func (r *Repo) checkWorkTree(target string, work fs.FileInfo) error {
	data, err := r.readFile("config", maxConfig)
	if errors.Is(err, fs.ErrNotExist) {
		return notVerified("the target is not a git directory")
	}
	if err != nil {
		return err
	}
	cfg, err := parseConfig(data)
	if err != nil {
		return err
	}
	if cfg.perWorktree {
		// Sparse checkouts move the setting to this file.
		data, err := r.readFile("config.worktree", maxConfig)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		own, err := parseConfig(data)
		if err != nil {
			return err
		}
		if own.worktree != "" {
			cfg.worktree = own.worktree
		}
	}
	if cfg.worktree == "" {
		return notVerified("the target names no work tree")
	}
	p, err := resolvePointer(target, cfg.worktree)
	if err != nil {
		return err
	}
	if !sameDir(p, work) {
		return notVerified("the target belongs to another work tree")
	}
	return nil
}

// isWithin reports whether the directory p, an absolute path without symbolic
// links, is dir or lies below it.
func isWithin(p, dir string) (bool, error) {
	want, err := os.Stat(dir)
	if err != nil {
		return false, err
	}
	for {
		fi, err := os.Stat(p)
		if err != nil {
			return false, err
		}
		if os.SameFile(fi, want) {
			return true, nil
		}
		up := filepath.Dir(p)
		if up == p {
			return false, nil
		}
		p = up
	}
}

func sameDir(p string, want fs.FileInfo) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir() && os.SameFile(fi, want)
}

func (r *Repo) readPointer(name string) (string, error) {
	data, err := r.readFile(name, maxLink)
	if errors.Is(err, fs.ErrNotExist) {
		return "", notVerified("the target is incomplete")
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

// parseGitFile returns the path in a .git file.
func parseGitFile(data []byte) (string, error) {
	p, ok := strings.CutPrefix(string(data), "gitdir: ")
	if p = strings.TrimRight(p, "\r\n"); !ok || p == "" {
		return "", notVerified("it does not name a directory")
	}
	return p, nil
}

// resolvePointer returns the absolute path that a file in the directory
// base, or a setting there, names.
func resolvePointer(base, p string) (string, error) {
	p, absolute, err := checkPointer(p, filepath.VolumeName(base), runtime.GOOS == "windows")
	if err != nil {
		return "", err
	}
	if absolute {
		return filepath.Clean(filepath.FromSlash(p)), nil
	}
	return filepath.Join(base, filepath.FromSlash(p)), nil
}

// checkPointer refuses paths that must not even be looked up. On Windows,
// looking up a path on another computer sends it the login of the user, so a
// network path is only accepted when it is on the share volume, where the
// work tree is itself. Device paths, paths that depend on the current drive
// or directory, and alternate data streams are refused as well. The result
// uses slashes.
func checkPointer(p, volume string, windows bool) (_ string, absolute bool, _ error) {
	refused := notVerified("it names an unusual path")
	if p == "" || strings.ContainsFunc(p, func(c rune) bool { return c < ' ' || c == 0x7f }) {
		return "", false, refused
	}
	if !windows {
		return p, strings.HasPrefix(p, "/"), nil
	}
	p = strings.ReplaceAll(p, `\`, "/")
	rest := p
	switch {
	case strings.HasPrefix(p, "//"):
		volume = strings.ReplaceAll(volume, `\`, "/")
		if !strings.HasPrefix(volume, "//") || strings.HasPrefix(volume, "//?/") || strings.HasPrefix(volume, "//./") ||
			len(p) <= len(volume) || !strings.EqualFold(p[:len(volume)], volume) || p[len(volume)] != '/' {
			return "", false, refused
		}
		rest, absolute = p[len(volume):], true
	case len(p) >= 2 && p[1] == ':':
		if c := p[0] | 0x20; c < 'a' || c > 'z' || len(p) < 3 || p[2] != '/' {
			return "", false, refused
		}
		rest, absolute = p[2:], true
	case strings.HasPrefix(p, "/"):
		return "", false, refused
	}
	if strings.Contains(rest, ":") {
		return "", false, refused
	}
	return p, absolute, nil
}

// config holds the settings that are read from a git configuration.
type config struct {
	// worktree is core.worktree.
	worktree string
	// perWorktree is extensions.worktreeConfig.
	perWorktree bool
}

// parseConfig reads a git configuration. It does not follow includes: what
// they set is not known. A file that git would refuse is an error.
func parseConfig(data []byte) (config, error) {
	var cfg config
	corrupt := fmt.Errorf("%w: configuration", ErrCorrupt)
	s := strings.ReplaceAll(strings.TrimPrefix(string(data), "\ufeff"), "\r\n", "\n")
	section := ""
	for i := 0; i < len(s); {
		switch s[i] {
		case ' ', '\t', '\n':
			i++
		case '#', ';':
			i += lineLen(s[i:])
		case '[':
			n := headerLen(s[i:])
			if n < 0 {
				return config{}, corrupt
			}
			section = strings.ToLower(strings.TrimSpace(s[i+1 : i+n-1]))
			i += n
		default:
			start := i
			for i < len(s) && (s[i] == '-' || s[i]|0x20 >= 'a' && s[i]|0x20 <= 'z' || s[i] >= '0' && s[i] <= '9') {
				i++
			}
			key := section + "." + strings.ToLower(s[start:i])
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			if section == "" || start == i {
				return config{}, corrupt
			}
			value, set := "true", false
			if i < len(s) && s[i] == '=' {
				v, n, ok := configValue(s[i+1:])
				if !ok {
					return config{}, corrupt
				}
				value, set, i = v, true, i+1+n
			} else if i < len(s) && s[i] != '\n' && s[i] != '#' && s[i] != ';' {
				return config{}, corrupt
			}
			switch key {
			case "core.worktree":
				if !set {
					return config{}, corrupt
				}
				cfg.worktree = value
			case "extensions.worktreeconfig":
				switch strings.ToLower(value) {
				case "true", "yes", "on", "1":
					cfg.perWorktree = true
				default:
					cfg.perWorktree = false
				}
			}
		}
	}
	return cfg, nil
}

func lineLen(s string) int {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return i
	}
	return len(s)
}

// headerLen returns the length of the section header at the start of s, such
// as [core] or [remote "origin"], or -1. The name of a subsection can contain
// a bracket.
func headerLen(s string) int {
	quoted := false
	for i := 1; i < len(s) && s[i] != '\n'; i++ {
		switch {
		case quoted && s[i] == '\\':
			i++
		case s[i] == '"':
			quoted = !quoted
		case s[i] == ']' && !quoted:
			return i + 1
		}
	}
	return -1
}

// configValue parses the text after "=" and returns the value and the length
// of what was read, without the line end.
func configValue(s string) (string, int, bool) {
	var b strings.Builder
	quoted, keep := false, 0
	i := 0
	for ; i < len(s) && s[i] != '\n'; i++ {
		c := s[i]
		switch {
		case c == '"':
			quoted = !quoted
			keep = b.Len()
			continue
		case c == '\\':
			if i++; i == len(s) {
				return "", 0, false
			}
			switch s[i] {
			case '\n':
				continue // the value goes on in the next line
			case 'n':
				c = '\n'
			case 't':
				c = '\t'
			case 'b':
				c = '\b'
			case '\\', '"':
				c = s[i]
			default:
				return "", 0, false
			}
		case !quoted && (c == ' ' || c == '\t'):
			if b.Len() > 0 {
				b.WriteByte(c) // dropped at the end
			}
			continue
		case !quoted && (c == '#' || c == ';'):
			return b.String()[:keep], i + lineLen(s[i:]), true
		}
		b.WriteByte(c)
		keep = b.Len()
	}
	return b.String()[:keep], i, !quoted
}
