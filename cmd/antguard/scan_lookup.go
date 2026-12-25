// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"path/filepath"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/buildinfo"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/attestation"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/npmregistry"
	"github.com/ihfans/AntTechGuardian/internal/registrylookup"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// Names of the registries in reports.
const (
	npmRegistryName  = "registry.npmjs.org"
	pypiRegistryName = "pypi.org"
)

// registryLookupFlag allows a scan to ask public registries.
const registryLookupFlag = "registry-lookup"

// lookupCacheFile is the name of the file, next to the database, that keeps
// the answers of the npm registry.
const lookupCacheFile = "npm-release-times.json"

// Test hooks: the addresses of the registries.
var (
	npmRegistryURL  = npmregistry.BaseURL
	pypiRegistryURL = attestation.PyPIURL
)

// scanRegistryLookup describes what a scan asked a public registry; it is in
// the JSON report when the user turned registry lookups on. The counts are of
// package names.
type scanRegistryLookup struct {
	Registry string `json:"registry"`
	Sent     int    `json:"sent"`
	Failed   int    `json:"failed"`
	// Withheld were not sent, because they are or could be private.
	Withheld int `json:"withheld"`
	Cached   int `json:"cached"`
	// Skipped were not sent, because a limit was reached.
	Skipped int `json:"skipped"`
}

// allowLookup turns on registry lookups for this command when the user asked
// for them. Only "antguard scan" calls it. Air-gapped mode is a promise that
// nothing connects, so the two cannot be combined.
func (a *app) allowLookup(cmdPath string) error {
	if !a.cfg.RegistryLookup {
		return nil
	}
	if a.cfg.DB.Airgapped() {
		return newUsageError(cmdPath, a.loc.T("lookup_err_airgapped"))
	}
	a.lookup = true
	return nil
}

// lookupRules decides which package names of the scan may leave the machine.
func (a *app) lookupRules(res *scanner.Result, mo *matchOutcome) (*registrylookup.Rules, error) {
	internal, err := a.cfg.InternalPackages.Patterns()
	if err != nil {
		return nil, exitcode.New(domain.ReasonConfigInvalid, err)
	}
	declared, err := a.cfg.Registries.ByEcosystem()
	if err != nil {
		return nil, exitcode.New(domain.ReasonConfigInvalid, err)
	}
	return registrylookup.NewRules(registrylookup.Input{
		Packages: scannedPackages(res), Sources: mo.sources, Internal: internal,
		Declared: declared, Configured: res.Registries,
	}), nil
}

func scannedPackages(res *scanner.Result) []*domain.Package {
	nodes := res.Graph.Nodes()
	out := make([]*domain.Package, len(nodes))
	for i := range nodes {
		out[i] = &nodes[i].Package
	}
	return out
}

// lookupClient returns the HTTP client for registries. It does not follow
// redirects to other hosts, which would tell them the name too.
func (a *app) lookupClient() *inet.Client {
	h := inet.NewSameHostClient()
	h.Timeout = time.Minute
	return inet.New(inet.Options{
		UserAgent: "antguard/" + buildinfo.Get().Version, HTTP: h, Retries: 2, Backoff: osvRetryBackoff, Logger: a.logger,
	})
}

// askNPM makes opts.Lookup ask the npm registry about packages of which the
// database has no release index. The caller saves the cache of the returned
// source when it has asked everything.
func (a *app) askNPM(ctx context.Context, res *scanner.Result, mo *matchOutcome, rules *registrylookup.Rules, opts *cooldown.Options) (src *registrylookup.Source, save func(), err error) {
	var cache *registrylookup.Cache
	if mo.db.Path != "" {
		if cache, err = registrylookup.OpenCache(filepath.Join(filepath.Dir(mo.db.Path), lookupCacheFile), opts.Now); err != nil {
			a.logger.Info("the stored answers of the npm registry are not used", "error", err)
		}
	}
	src = registrylookup.New(registrylookup.Options{
		Registry: npmregistry.New(a.lookupClient(), npmRegistryURL), Name: npmRegistryName,
		Rules: rules, Cache: cache, Now: opts.Now, Logger: a.logger,
	})
	if err := src.Prefetch(ctx, scannedPackages(res)); err != nil {
		return nil, nil, err
	}
	index := opts.Lookup
	opts.Lookup = func(ctx context.Context, eco domain.Ecosystem, name, version string, since time.Time) (releaseindex.Result, error) {
		if eco == domain.EcosystemNPM {
			return src.Lookup(ctx, name, version)
		}
		if index == nil {
			return releaseindex.Result{Status: releaseindex.Unknown, Reason: releaseindex.NoIndex}, nil
		}
		return index(ctx, eco, name, version, since)
	}
	return src, func() {
		if err := cache.Save(); err != nil {
			a.logger.Info("the answers of the npm registry were not stored", "error", err)
		}
	}, nil
}

// askProvenance returns a source that asks the registries which attestations
// they have. It verifies no signature, so it never grants an exemption.
func (a *app) askProvenance(rules *registrylookup.Rules) *registrylookup.ProvenanceSource {
	c := a.lookupClient()
	return registrylookup.NewProvenance(registrylookup.ProvenanceOptions{
		Registries: []registrylookup.AttestationRegistry{
			{Ecosystem: domain.EcosystemNPM, Name: npmRegistryName, Ask: func(ctx context.Context, name, version, _, hash string) (attestation.Claim, error) {
				return attestation.NPM(ctx, c, npmRegistryURL, name, version, hash)
			}},
			{Ecosystem: domain.EcosystemPyPI, Name: pypiRegistryName, Ask: func(ctx context.Context, name, version, file, hash string) (attestation.Claim, error) {
				return attestation.PyPI(ctx, c, pypiRegistryURL, name, version, file, hash)
			}},
		},
		Rules: rules, Logger: a.logger,
	})
}

// scanProvenanceLookup describes what a scan asked a registry about
// provenance. The counts are of package versions.
type scanProvenanceLookup struct {
	Registry string `json:"registry"`
	Sent     int    `json:"sent"`
	Failed   int    `json:"failed"`
	Withheld int    `json:"withheld"`
	Skipped  int    `json:"skipped"`
}

func newProvenanceReport(src *registrylookup.ProvenanceSource) []scanProvenanceLookup {
	if src == nil {
		return nil
	}
	var out []scanProvenanceLookup
	for _, s := range src.Stats() {
		out = append(out, scanProvenanceLookup(s))
	}
	return out
}

// newLookupReport returns the counts of src, nil when nothing was allowed.
func newLookupReport(src *registrylookup.Source) *scanRegistryLookup {
	if src == nil {
		return nil
	}
	s := src.Stats()
	return &scanRegistryLookup{
		Registry: npmRegistryName, Sent: s.Sent, Failed: s.Failed, Withheld: s.Withheld, Cached: s.Cached, Skipped: s.Skipped,
	}
}

// lookupFields is the line about registry lookups in the head of the text
// report. A scan that may use the network always says so.
func (a *app) lookupFields(c *scanCooldownReport) []textField {
	var out []textField
	if l := c.RegistryLookup; l != nil {
		out = append(out, textField{a.loc.T("lookup_label"), a.loc.T("lookup_value", map[string]any{
			"Registry": l.Registry, "Sent": l.Sent, "Failed": l.Failed, "Withheld": l.Withheld, "Cached": l.Cached, "Skipped": l.Skipped,
		})})
	}
	for _, l := range c.ProvenanceLookups {
		out = append(out, textField{a.loc.T("lookup_provenance_label"), a.loc.T("lookup_provenance_value", map[string]any{
			"Registry": l.Registry, "Sent": l.Sent, "Failed": l.Failed, "Withheld": l.Withheld, "Skipped": l.Skipped,
		})})
	}
	return out
}
