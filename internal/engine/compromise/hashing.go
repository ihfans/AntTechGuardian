// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sync"

	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

const (
	maxHashWorkers = 8
	// maxBatch bounds the files of one batch, so that a large directory is
	// spread over the workers.
	maxBatch = 64
)

// hashJob is a file to compare with recorded hashes.
type hashJob struct {
	seq        int // position in the walk
	name       string
	algorithms []string
}

// hashBatch are files of one directory.
type hashBatch struct {
	dir  string
	jobs []hashJob
}

type hashHit struct {
	seq       int
	path, sum string
}

// hasher compares files with the wanted hashes in several goroutines. It
// opens each directory once for a batch of its files: checking and opening
// every file by its whole path costs far more than reading it.
type hasher struct {
	ctx     context.Context
	cancel  context.CancelFunc
	root    *os.Root
	wanted  map[string]bool
	batches chan hashBatch
	wg      sync.WaitGroup
	pending hashBatch
	seq     int

	mu             sync.Mutex
	hits           []hashHit
	hashed, unread int
	err            error
}

// newHasher starts the workers. finish must be called to stop them.
func newHasher(ctx context.Context, root *os.Root, wanted map[string]bool) *hasher {
	h := &hasher{root: root, wanted: wanted}
	h.ctx, h.cancel = context.WithCancel(ctx)
	n := min(runtime.GOMAXPROCS(0), maxHashWorkers)
	h.batches = make(chan hashBatch, n)
	for range n {
		h.wg.Go(func() {
			// A panic in another goroutine would end the program.
			if err := guard(h.work); err != nil {
				h.mu.Lock()
				h.err = errors.Join(h.err, err)
				h.mu.Unlock()
				h.cancel()
			}
		})
	}
	return h
}

// add queues the file p. It is called in the order of the walk.
func (h *hasher) add(p string, algorithms []string) {
	dir, name := path.Dir(p), path.Base(p)
	if dir != h.pending.dir || len(h.pending.jobs) >= maxBatch {
		h.flush()
		h.pending.dir = dir
	}
	h.pending.jobs = append(h.pending.jobs, hashJob{h.seq, name, algorithms})
	h.seq++
}

func (h *hasher) flush() {
	if len(h.pending.jobs) > 0 {
		select {
		case h.batches <- h.pending:
		case <-h.ctx.Done(): // finish reports it
		}
	}
	h.pending = hashBatch{}
}

// finish waits for the workers and adds their results to s, in the order of
// the walk. The error is that of the context when files were left out.
func (h *hasher) finish(s *Search) error {
	h.flush()
	close(h.batches)
	h.wg.Wait()
	defer h.cancel()
	if h.err != nil {
		return h.err
	}
	s.Hashed += h.hashed
	s.Unread += h.unread
	slices.SortStableFunc(h.hits, func(a, b hashHit) int { return a.seq - b.seq })
	for _, hit := range h.hits {
		s.byDigest[hit.sum] = append(s.byDigest[hit.sum], hit.path)
	}
	if h.hashed+h.unread < h.seq {
		return h.ctx.Err()
	}
	return nil
}

func (h *hasher) work() error {
	buf := make([]byte, 64<<10)
	for {
		select {
		case <-h.ctx.Done():
			return nil
		case b, ok := <-h.batches:
			if !ok {
				return nil
			}
			h.batch(b, buf)
		}
	}
}

func (h *hasher) batch(b hashBatch, buf []byte) {
	var hits []hashHit
	hashed, unread := 0, 0
	dir, err := openDir(h.root, b.dir)
	if err != nil {
		unread = len(b.jobs)
	} else {
		defer dir.Close()
		fsys := scanner.NewFS(dir, maxSearchFile)
		for _, j := range b.jobs {
			sums, err := digests(h.ctx, fsys, j.name, j.algorithms, buf)
			if err != nil {
				if h.ctx.Err() != nil {
					break
				}
				unread++
				continue
			}
			hashed++
			for _, sum := range sums {
				if h.wanted[sum] {
					hits = append(hits, hashHit{j.seq, path.Join(b.dir, j.name), sum})
				}
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hits = append(h.hits, hits...)
	h.hashed += hashed
	h.unread += unread
}

// openDir opens a directory below root. Like the file system for adapters it
// refuses a path with a symbolic link in it, which the walk does not return
// but which may have been put there since.
func openDir(root *os.Root, name string) (*os.Root, error) {
	info, err := scanner.NewFS(root, maxSearchFile).Stat(name)
	if err != nil {
		return nil, err
	}
	dir, err := root.OpenRoot(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	opened, err := dir.Stat(".")
	if err == nil && !os.SameFile(info, opened) {
		err = &fs.PathError{Op: "open", Path: name, Err: errors.New("directory changed during the search")}
	}
	if err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}
