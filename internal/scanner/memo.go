// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"context"
	"sync"
)

// memo keeps what adapters work out once for a whole scan, for example what
// the root of a workspace says about all of its members.
type memo struct {
	mu      sync.Mutex
	entries map[string]*memoEntry
}

type memoEntry struct {
	mu    sync.Mutex
	done  bool
	value any
}

type memoKey struct{}

func withMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, memoKey{}, &memo{entries: map[string]*memoEntry{}})
}

// Once returns the value of f, which runs once for each key during a scan.
// Every caller gets the same value and must not change it. The value must only
// depend on the key and the scanned files. An error is not kept, because it
// can come from the time limit of one file. Outside of a scan, f always runs.
// Keys start with the name of the package that uses them. f must not call Once
// with the same key.
func Once[T any](ctx context.Context, key string, f func() (T, error)) (T, error) {
	m, ok := ctx.Value(memoKey{}).(*memo)
	if !ok {
		return f()
	}
	m.mu.Lock()
	e := m.entries[key]
	if e == nil {
		e = &memoEntry{}
		m.entries[key] = e
	}
	m.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done {
		if v, ok := e.value.(T); ok {
			return v, nil
		}
		return f() // another type under the same key
	}
	v, err := f()
	if err == nil {
		e.value, e.done = v, true
	}
	return v, err
}
