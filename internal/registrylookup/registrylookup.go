// SPDX-License-Identifier: AGPL-3.0-or-later

// Package registrylookup asks a public registry when the packages of a scan
// were published, for ecosystems without a release index. It is only used
// when the user turned it on, because every request tells the registry the
// name of a package.
//
// [Rules] decides which names may be sent. [Source] sends them, bounded in
// number, time and concurrency, and remembers the answers in a [Cache]. An
// answer that is missing for any reason leaves the age of a version unknown.
package registrylookup

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/npmregistry"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
)

// Default limits of one scan.
const (
	DefaultConcurrency = 8
	DefaultMaxPackages = 5000
	DefaultMaxTime     = 5 * time.Minute
	// maxFailures is how many packages in a row may fail before the registry
	// counts as unreachable and is not asked again.
	maxFailures = 5
)

// Registry returns the publication times of all versions of a package.
type Registry interface {
	Times(ctx context.Context, name string) (map[string]time.Time, error)
}

// Options configure a [Source].
type Options struct {
	Registry Registry
	// Name identifies the registry in evidence, for example its host.
	Name  string
	Rules *Rules
	// Cache may be nil.
	Cache *Cache
	// Now is the time of the scan.
	Now time.Time
	// Concurrency, MaxPackages and MaxTime replace the defaults when they
	// are positive.
	Concurrency, MaxPackages int
	MaxTime                  time.Duration
	Logger                   *slog.Logger
}

// Source answers when npm package versions were published.
type Source struct {
	opts Options

	mu       sync.Mutex
	deadline time.Time // set by the first request
	answers  map[string]answer
	stats    Stats
	failures int             // in a row
	withheld map[string]bool // set by Prefetch
	cached   map[string]bool
}

type answer struct {
	times  map[string]time.Time
	reason releaseindex.Reason // when times is nil
}

// Stats counts package names, not versions.
type Stats struct {
	// Sent were sent to the registry.
	Sent int
	// Failed were sent, but there was no usable answer.
	Failed int
	// Withheld were not sent, because they are or could be private.
	Withheld int
	// Cached needed no request.
	Cached int
	// Skipped were not sent because a limit was reached.
	Skipped int
}

// New returns a source for one scan.
func New(opts Options) *Source {
	if opts.Concurrency <= 0 {
		opts.Concurrency = DefaultConcurrency
	}
	if opts.MaxPackages <= 0 {
		opts.MaxPackages = DefaultMaxPackages
	}
	if opts.MaxTime <= 0 {
		opts.MaxTime = DefaultMaxTime
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Source{opts: opts, answers: map[string]answer{}, withheld: map[string]bool{}, cached: map[string]bool{}}
}

// Stats returns the counts so far.
func (s *Source) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Withheld = len(s.withheld)
	for name := range s.cached {
		if _, asked := s.answers[name]; !asked {
			st.Cached++
		}
	}
	return st
}

// Prefetch asks for the npm packages among pkgs at once. Lookup would ask
// for them one after the other. The error is that of ctx.
func (s *Source) Prefetch(ctx context.Context, pkgs []*domain.Package) error {
	var names []string
	for _, p := range pkgs {
		if p.Ecosystem != domain.EcosystemNPM {
			continue
		}
		if s.opts.Rules.Refusal(p.Ecosystem, p.Name) != "" {
			s.withheld[p.Name] = true
			continue
		}
		if p.Unresolved {
			continue
		}
		if _, ok := s.opts.Cache.get(p.Name, p.Version); !ok {
			names = append(names, p.Name)
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	work := make(chan string)
	var wg sync.WaitGroup
	for range min(s.opts.Concurrency, len(names)) {
		wg.Go(func() {
			for name := range work {
				s.ask(ctx, name)
			}
		})
	}
	for _, name := range names {
		work <- name
	}
	close(work)
	wg.Wait()
	return ctx.Err()
}

// ask returns the answer for a package that may be asked about, from memory
// or from the registry. It does not run twice at once for the same name:
// Prefetch passes each name once, and Lookup runs after it.
func (s *Source) ask(ctx context.Context, name string) answer {
	s.mu.Lock()
	if a, ok := s.answers[name]; ok {
		s.mu.Unlock()
		return a
	}
	if s.deadline.IsZero() {
		s.deadline = time.Now().Add(s.opts.MaxTime)
	}
	deadline := s.deadline
	switch {
	case s.failures >= maxFailures:
		s.stats.Skipped++
		return s.store(name, answer{reason: releaseindex.LookupFailed})
	case s.stats.Sent >= s.opts.MaxPackages, !time.Now().Before(deadline):
		s.stats.Skipped++
		return s.store(name, answer{reason: releaseindex.LookupLimit})
	case !npmregistry.ValidName(name):
		return s.store(name, answer{reason: releaseindex.NotInRegistry})
	}
	s.stats.Sent++
	s.mu.Unlock()

	limited, cancel := context.WithDeadline(ctx, deadline)
	times, err := s.opts.Registry.Times(limited, name)
	expired := limited.Err() != nil && ctx.Err() == nil
	cancel()

	s.mu.Lock()
	switch {
	case err == nil:
		s.failures = 0
		return s.store(name, answer{times: times})
	case errors.Is(err, npmregistry.ErrNotFound):
		s.failures = 0
		return s.store(name, answer{reason: releaseindex.NotInRegistry})
	}
	s.stats.Failed++
	reason := releaseindex.LookupFailed
	if expired {
		reason = releaseindex.LookupLimit
	} else {
		s.failures++
	}
	s.opts.Logger.Info("registry lookup failed", "registry", s.opts.Name, "error", err)
	return s.store(name, answer{reason: reason})
}

// store keeps an answer and unlocks s.mu.
func (s *Source) store(name string, a answer) answer {
	defer s.mu.Unlock()
	s.answers[name] = a
	return a
}

// Lookup returns when a version of an npm package was published, like
// [releaseindex.Lookup]: Published, or Unknown with a reason.
func (s *Source) Lookup(ctx context.Context, name, version string) (releaseindex.Result, error) {
	unknown := func(r releaseindex.Reason) (releaseindex.Result, error) {
		return releaseindex.Result{Status: releaseindex.Unknown, Reason: r}, nil
	}
	if r := s.opts.Rules.Refusal(domain.EcosystemNPM, name); r != "" {
		return unknown(r)
	}
	if e, ok := s.opts.Cache.get(name, version); ok {
		s.mu.Lock()
		s.cached[name] = true
		s.mu.Unlock()
		return releaseindex.Result{Status: releaseindex.Published, Published: e.Published, Source: s.opts.Name, ObservedAt: e.Observed}, nil
	}
	a := s.ask(ctx, name)
	if err := ctx.Err(); err != nil {
		return releaseindex.Result{}, err
	}
	if a.times == nil {
		return unknown(a.reason)
	}
	t, ok := a.times[version]
	switch {
	case !ok:
		return unknown(releaseindex.NotInRegistry)
	case t.IsZero():
		return unknown(releaseindex.LookupFailed)
	}
	s.opts.Cache.put(name, version, entry{Published: t, Observed: s.opts.Now.UTC()})
	return releaseindex.Result{Status: releaseindex.Published, Published: t, Source: s.opts.Name, ObservedAt: s.opts.Now.UTC()}, nil
}
