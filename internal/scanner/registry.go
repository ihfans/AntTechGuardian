// SPDX-License-Identifier: AGPL-3.0-or-later

package scanner

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Namer is implemented by adapters that want a stable name other than
// their Go type name. The name orders adapters of the same ecosystem and
// identifies duplicates.
type Namer interface {
	Name() string
}

// adapterName returns the name that orders and identifies an adapter.
func adapterName(a domain.EcosystemAdapter) string {
	if n, ok := a.(Namer); ok {
		return n.Name()
	}
	return fmt.Sprintf("%T", a)
}

// Registry holds ecosystem adapters in a deterministic order: by ecosystem
// name, then by adapter name. It is safe for concurrent use.
type Registry struct {
	mu       sync.RWMutex
	adapters []domain.EcosystemAdapter
}

// NewRegistry returns a registry holding adapters. It is meant for tests
// and embedders that do not want the process-wide default registry.
func NewRegistry(adapters ...domain.EcosystemAdapter) (*Registry, error) {
	r := &Registry{}
	for _, a := range adapters {
		if err := r.Register(a); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// Register adds an adapter. It fails for a nil adapter, an adapter without
// an ecosystem, and a second adapter with the same ecosystem and name.
func (r *Registry) Register(a domain.EcosystemAdapter) error {
	if a == nil {
		return errors.New("scanner: register nil adapter")
	}
	eco := a.Ecosystem()
	if eco == "" {
		return fmt.Errorf("scanner: adapter %s has no ecosystem", adapterName(a))
	}
	name := adapterName(a)
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, b := range r.adapters {
		if b.Ecosystem() == eco && adapterName(b) == name {
			return fmt.Errorf("scanner: adapter %s for ecosystem %s registered twice", name, eco)
		}
	}
	r.adapters = append(r.adapters, a)
	slices.SortStableFunc(r.adapters, compareAdapters)
	return nil
}

func compareAdapters(a, b domain.EcosystemAdapter) int {
	return cmp.Or(
		cmp.Compare(string(a.Ecosystem()), string(b.Ecosystem())),
		cmp.Compare(adapterName(a), adapterName(b)),
	)
}

// Adapters returns the registered adapters in their deterministic order.
func (r *Registry) Adapters() []domain.EcosystemAdapter {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.adapters)
}

// Len returns the number of registered adapters.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.adapters)
}

// Match returns the first adapter, in registry order, whose Handles
// accepts path, or nil if none does. If an adapter's Handles panics, Match
// returns that adapter together with an error, so the caller can treat the
// file as failed instead of skipping it.
func (r *Registry) Match(path string) (domain.EcosystemAdapter, error) {
	return matchAdapter(r.Adapters(), path)
}

func handles(a domain.EcosystemAdapter, path string) (ok bool, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("adapter %s panicked in Handles: %v", adapterName(a), v)
		}
	}()
	return a.Handles(path), nil
}

var defaultRegistry = &Registry{}

// Register adds an adapter to the default registry. It is meant to be
// called from the init function of an adapter package and panics on the
// errors [Registry.Register] reports, which are programming errors.
func Register(a domain.EcosystemAdapter) {
	if err := defaultRegistry.Register(a); err != nil {
		panic(err)
	}
}

// DefaultRegistry returns the process-wide registry that [Register] adds
// to. Adapter packages register themselves when they are imported.
func DefaultRegistry() *Registry { return defaultRegistry }
