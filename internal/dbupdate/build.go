// SPDX-License-Identifier: AGPL-3.0-or-later

package dbupdate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/kev"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/storage"
)

// ErrExists means a file that must be new already exists.
var ErrExists = errors.New("file already exists")

// BuildOptions configure [Build].
type BuildOptions struct {
	// Path is the database file to create.
	Path string
	// Replace allows Path to exist.
	Replace    bool
	Ecosystems []domain.Ecosystem
	OSV        *osv.Provider
	KEV        *kev.Provider
	// Logger receives diagnostics; nil discards them.
	Logger *slog.Logger
	// Now returns the current time; nil means [time.Now].
	Now func() time.Time
	// OnSource, if set, is called before each download.
	OnSource func(name, url string)
	// Lock is the update lock of Path, held by the caller.
	Lock *storage.Lock
}

// BuildReport describes a completed build.
type BuildReport struct {
	Report
	KEV KEVReport
}

// Build creates a database from the original sources: what [Update] with
// Fresh and [UpdateKEV] do one after the other, except that the new file
// takes its place only when every source was imported.
func Build(ctx context.Context, opts BuildOptions) (*BuildReport, error) {
	if opts.OSV == nil || opts.KEV == nil {
		return nil, errors.New("no provider")
	}
	if len(opts.Ecosystems) == 0 {
		return nil, errors.New("no ecosystems to import")
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if !opts.Replace {
		if err := MustNotExist(opts.Path); err != nil {
			return nil, err
		}
	}
	start := opts.Now()
	rep := &BuildReport{}
	path, size, err := apply(ctx, copyOptions{
		Path: opts.Path, Fresh: true, Lock: opts.Lock, Logger: opts.Logger, Now: opts.Now,
	}, func(st *storage.Store, fresh bool) error {
		for _, eco := range opts.Ecosystems {
			res, err := importEcosystem(ctx, st, Options{Provider: opts.OSV, Logger: opts.Logger, OnEcosystem: func(eco domain.Ecosystem, url string) {
				if opts.OnSource != nil {
					opts.OnSource(string(eco), url)
				}
			}}, eco, fresh)
			if err != nil {
				return err
			}
			rep.Archives = append(rep.Archives, res)
		}
		if opts.OnSource != nil {
			opts.OnSource(kev.SourceName, opts.KEV.URL())
		}
		if err := importKEV(ctx, st, KEVOptions{Provider: opts.KEV}, &rep.KEV); err != nil {
			return kevError(err)
		}
		var err error
		if rep.KEV.Coverage, err = st.KEVCoverage(ctx); err != nil {
			return err
		}
		rep.Advisories, err = st.CountAdvisories(ctx)
		return err
	})
	if err != nil {
		return nil, err
	}
	rep.Path = path
	rep.SizeBytes = size
	rep.Duration = opts.Now().Sub(start)
	return rep, nil
}

// MustNotExist returns an error matching [ErrExists] if there is anything
// at path, a dangling link included.
func MustNotExist(path string) error {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return fmt.Errorf("%w: %s", ErrExists, path)
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return err
}

// kevError adds the exit reason to an error of the KEV source.
func kevError(err error) error {
	if errors.Is(err, kev.ErrNetwork) || errors.Is(err, kev.ErrCatalog) || errors.Is(err, ErrKEVRollback) {
		return exitcode.New(domain.ReasonDBUpdateFailed, fmt.Errorf("%s: %w", kev.SourceName, err))
	}
	return err
}
