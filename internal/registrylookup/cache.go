// SPDX-License-Identifier: AGPL-3.0-or-later

package registrylookup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/npmregistry"
)

const (
	cacheSchema = 1
	// maxCacheSize bounds the file that is read.
	maxCacheSize = 64 << 20
	// maxCacheVersions bounds the versions that are written.
	maxCacheVersions = 200_000
)

// Cache remembers publication times between scans in a file. An entry never
// expires: npm does not allow a version number to be used again, so its
// publication time does not change. What the registry did not know is never
// stored, because it may appear at any time.
//
// The nil cache remembers nothing.
type Cache struct {
	path string

	mu      sync.Mutex
	npm     map[string]map[string]entry
	changed bool
}

type entry struct {
	Published time.Time `json:"published"`
	// Observed is when the registry said so.
	Observed time.Time `json:"observed"`
}

type cacheFile struct {
	Schema int                         `json:"schema"`
	NPM    map[string]map[string]entry `json:"npm"`
}

// OpenCache reads the cache at path. The returned cache can always be used:
// with an error it is empty, and saving it replaces the file. A file that
// does not exist is no error.
func OpenCache(path string, now time.Time) (*Cache, error) {
	c := &Cache{path: path, npm: map[string]map[string]entry{}}
	f, err := os.Open(path) // #nosec G304 -- next to the database that the user chose
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > maxCacheSize {
		return c, errors.New("registry cache: not a regular file of a usable size")
	}
	npm, err := parseCache(io.LimitReader(f, maxCacheSize), now)
	if err != nil {
		return c, err
	}
	c.npm = npm
	return c, nil
}

// parseCache reads a cache file. Entries that cannot be true are left out.
func parseCache(r io.Reader, now time.Time) (map[string]map[string]entry, error) {
	var doc cacheFile
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("registry cache: %w", err)
	}
	if doc.Schema != cacheSchema {
		return nil, fmt.Errorf("registry cache: schema %d is not supported", doc.Schema)
	}
	out := map[string]map[string]entry{}
	for name, versions := range doc.NPM {
		if !npmregistry.ValidName(name) {
			continue
		}
		for v, e := range versions {
			if e.Published.Year() < 2009 || e.Published.After(e.Observed) || e.Observed.After(now) {
				continue
			}
			if out[name] == nil {
				out[name] = map[string]entry{}
			}
			out[name][v] = e
		}
	}
	return out, nil
}

func (c *Cache) get(name, version string) (entry, bool) {
	if c == nil {
		return entry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.npm[name][version]
	return e, ok
}

// put remembers e, unless it is from the future: one of the clocks is wrong.
func (c *Cache) put(name, version string, e entry) {
	if c == nil || e.Published.After(e.Observed) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.npm[name] == nil {
		c.npm[name] = map[string]entry{}
	}
	c.npm[name][version] = e
	c.changed = true
}

// Save writes the cache when something was added. Of two scans that end at
// the same time one wins; the other one's answers are asked for again.
func (c *Cache) Save() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.changed {
		return nil
	}
	n := 0
	for name, versions := range c.npm {
		if n += len(versions); n > maxCacheVersions {
			delete(c.npm, name) // Any entry can be asked for again.
		}
	}
	data, err := json.Marshal(cacheFile{Schema: cacheSchema, NPM: c.npm})
	if err != nil {
		return err
	}
	// CreateTemp makes the file readable for its owner only.
	f, err := os.CreateTemp(filepath.Dir(c.path), filepath.Base(c.path)+".tmp-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), c.path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	c.changed = false
	return nil
}
