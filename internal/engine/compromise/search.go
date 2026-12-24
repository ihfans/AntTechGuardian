// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"context"
	"crypto/md5"  // #nosec G501 -- compares with digests recorded in advisories
	"crypto/sha1" // #nosec G505 -- compares with digests recorded in advisories
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// Limits of the file search.
const (
	searchTime       = 20 * time.Second
	maxSearchEntries = 1_000_000
	maxSearchFile    = 64 << 20
)

// Match is a file that corresponds to an indicator.
type Match struct {
	// Path is relative to the scan target.
	Path      string
	Indicator Indicator
}

// Search is what the walk of the scan target found.
type Search struct {
	// Files counts the regular files seen, Hashed those whose content was
	// compared with recorded hashes.
	Files, Hashed int
	// Unread counts files that could not be read or are too large.
	Unread int
	// Incomplete is true when the walk stopped early or a directory could
	// not be read.
	Incomplete bool
	// CI and Containers list files that show where dependencies may also
	// have been installed.
	CI, Containers []string

	byDigest map[string][]string // algorithm ":" digest -> paths
	byPath   map[string][]string // indicator path -> paths
}

var newHash = map[string]func() hash.Hash{
	"md5": md5.New, "sha1": sha1.New, "sha256": sha256.New, "sha512": sha512.New,
}

// ciFiles are the configuration files of CI services, relative to the root
// of a repository.
var ciFiles = []string{
	".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml", ".circleci/config.yml", "bitbucket-pipelines.yml",
	".travis.yml", ".drone.yml", ".buildkite/pipeline.yml",
}

func isCI(p string) bool {
	dir, name := path.Split(p)
	if ext := path.Ext(name); dir == ".github/workflows/" && (ext == ".yml" || ext == ".yaml") {
		return true
	}
	return slices.Contains(ciFiles, p)
}

func isContainerFile(name string) bool {
	return name == "Dockerfile" || name == "Containerfile" || strings.HasPrefix(name, "Dockerfile.") || strings.HasSuffix(name, ".Dockerfile")
}

func isArchive(name string) bool {
	for _, ext := range []string{".tgz", ".tar.gz", ".whl", ".zip", ".crate", ".gem"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

// pathMatches reports whether p, or the end of p after a "/", matches the
// pattern. Letter case is ignored because some file systems do.
func pathMatches(pattern, p string) bool {
	pattern, p = strings.ToLower(pattern), strings.ToLower(p)
	elems := strings.Split(p, "/")
	n := strings.Count(pattern, "/") + 1
	if len(elems) < n {
		return false
	}
	ok, err := path.Match(pattern, strings.Join(elems[len(elems)-n:], "/"))
	return err == nil && ok
}

// search walks dir once for all indicators. Unlike the scan it also visits
// installed packages (node_modules): a recorded file there shows that the
// package was unpacked on this machine. Version control metadata is skipped,
// symbolic links are not followed and nothing is executed.
func search(ctx context.Context, dir string, indicators []Indicator) (*Search, error) {
	s := &Search{byDigest: map[string][]string{}, byPath: map[string][]string{}}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	sctx, cancel := context.WithTimeout(ctx, searchTime)
	defer cancel()

	wanted := map[string]bool{}
	var files, archives, patterns []string
	for _, i := range indicators {
		list := &files
		switch {
		case i.Type == IndicatorPath:
			if !slices.Contains(patterns, i.Path) {
				patterns = append(patterns, i.Path)
			}
			continue
		case i.Archive:
			list = &archives
		}
		wanted[i.Algorithm+":"+i.Digest] = true
		if !slices.Contains(*list, i.Algorithm) {
			*list = append(*list, i.Algorithm)
		}
	}
	for _, a := range files {
		if !slices.Contains(archives, a) {
			archives = append(archives, a)
		}
	}

	fsys := scanner.NewFS(root, maxSearchFile)
	entries := 0
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if sctx.Err() != nil {
			return sctx.Err()
		}
		if err != nil {
			if p == "." {
				return err
			}
			s.Incomplete = true
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if entries++; entries > maxSearchEntries {
			s.Incomplete = true
			return fs.SkipAll
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == ".hg" || n == ".svn" {
				return fs.SkipDir
			}
			return nil
		}
		for _, pat := range patterns {
			if pathMatches(pat, p) {
				s.byPath[pat] = append(s.byPath[pat], p)
			}
		}
		if !d.Type().IsRegular() {
			return nil
		}
		s.Files++
		if isCI(p) {
			s.CI = append(s.CI, p)
		}
		if isContainerFile(d.Name()) && !strings.Contains("/"+p, "/node_modules/") {
			s.Containers = append(s.Containers, p)
		}
		algorithms := files
		if isArchive(d.Name()) {
			algorithms = archives
		}
		if len(algorithms) == 0 {
			return nil
		}
		sums, err := digests(sctx, fsys, p, algorithms)
		if err != nil {
			if sctx.Err() != nil {
				return sctx.Err()
			}
			s.Unread++
			return nil
		}
		s.Hashed++
		for _, sum := range sums {
			if wanted[sum] {
				s.byDigest[sum] = append(s.byDigest[sum], p)
			}
		}
		return nil
	})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		s.Incomplete = true
		err = nil
	}
	return s, err
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// digests returns "algorithm:hex" for each algorithm.
func digests(ctx context.Context, fsys fs.FS, name string, algorithms []string) ([]string, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hs := make([]hash.Hash, len(algorithms))
	ws := make([]io.Writer, len(algorithms))
	for i, a := range algorithms {
		hs[i] = newHash[a]()
		ws[i] = hs[i]
	}
	if _, err := io.Copy(io.MultiWriter(ws...), ctxReader{ctx, f}); err != nil {
		return nil, err
	}
	out := make([]string, len(algorithms))
	for i, a := range algorithms {
		out[i] = a + ":" + hex.EncodeToString(hs[i].Sum(nil))
	}
	return out, nil
}

// matches returns the files that correspond to the indicators.
func (s *Search) matches(indicators []Indicator) []Match {
	var out []Match
	for _, i := range indicators {
		paths := s.byPath[i.Path]
		if i.Type == IndicatorHash {
			paths = s.byDigest[i.Algorithm+":"+i.Digest]
		}
		for _, p := range paths {
			if i.Archive && !isArchive(p) {
				continue
			}
			out = append(out, Match{Path: p, Indicator: i})
		}
	}
	return out
}
