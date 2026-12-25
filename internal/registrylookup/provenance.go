// SPDX-License-Identifier: AGPL-3.0-or-later

package registrylookup

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/attestation"
)

// Default limits of the provenance requests of one scan. Only versions that
// could be exempt from the cooldown are asked about, so there are few.
const (
	DefaultMaxFiles    = 100 // of one version
	DefaultMaxRequests = 300
	DefaultMaxAskTime  = 2 * time.Minute
)

// AskFunc asks a registry for the attestations of one file, given its hash in
// hex: SHA-256 for PyPI, SHA-512 for npm. The file name is empty for npm. The
// errors are those of package attestation.
type AskFunc func(ctx context.Context, name, version, file, hash string) (attestation.Claim, error)

// AttestationRegistry is a registry with attestations.
type AttestationRegistry struct {
	Ecosystem domain.Ecosystem
	// Name identifies the registry in reports, for example its host.
	Name string
	Ask  AskFunc
}

// ProvenanceOptions configure a [ProvenanceSource].
type ProvenanceOptions struct {
	Registries []AttestationRegistry
	Rules      *Rules
	// MaxFiles, MaxRequests and MaxTime replace the defaults when they are
	// positive.
	MaxFiles, MaxRequests int
	MaxTime               time.Duration
	Logger                *slog.Logger
}

// ProvenanceStats counts package versions of one registry.
type ProvenanceStats struct {
	Registry string
	// Sent were sent to the registry.
	Sent int
	// Failed were sent, but there was no usable answer.
	Failed int
	// Withheld were not sent, because they are or could be private.
	Withheld int
	// Skipped were not sent because a limit was reached.
	Skipped int
}

// ProvenanceSource tells which provenance the public registries show for a
// version. It implements [cooldown.ProvenanceSource].
//
// It never answers [cooldown.ProvenanceVerified], because nothing here
// verifies the signature of an attestation. It is not safe for concurrent
// use.
type ProvenanceSource struct {
	opts     ProvenanceOptions
	stats    []ProvenanceStats // like opts.Registries
	failures []int             // in a row, like opts.Registries
	requests int
	deadline time.Time // set by the first request
}

// NewProvenance returns a source for one scan.
func NewProvenance(opts ProvenanceOptions) *ProvenanceSource {
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = DefaultMaxFiles
	}
	if opts.MaxRequests <= 0 {
		opts.MaxRequests = DefaultMaxRequests
	}
	if opts.MaxTime <= 0 {
		opts.MaxTime = DefaultMaxAskTime
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	s := &ProvenanceSource{opts: opts, failures: make([]int, len(opts.Registries))}
	for _, r := range opts.Registries {
		s.stats = append(s.stats, ProvenanceStats{Registry: r.Name})
	}
	return s
}

// Stats returns the counts of the registries that there was something to ask.
func (s *ProvenanceSource) Stats() []ProvenanceStats {
	return slices.DeleteFunc(slices.Clone(s.stats), func(st ProvenanceStats) bool {
		return st == ProvenanceStats{Registry: st.Registry}
	})
}

// Provenance implements [cooldown.ProvenanceSource]. Every file that the
// scanned files record for the version must have an attestation, and all must
// name the same repository. The error is that of ctx.
func (s *ProvenanceSource) Provenance(ctx context.Context, p domain.Package) (cooldown.Provenance, error) {
	unknown := func(r cooldown.ProvenanceReason) (cooldown.Provenance, error) {
		return cooldown.Provenance{Status: cooldown.ProvenanceUnknown, Reason: r}, ctx.Err()
	}
	i := slices.IndexFunc(s.opts.Registries, func(r AttestationRegistry) bool { return r.Ecosystem == p.Ecosystem })
	if i < 0 {
		return unknown(cooldown.ProvenanceNotSupported)
	}
	reg, st := &s.opts.Registries[i], &s.stats[i]
	if r := s.opts.Rules.Refusal(p.Ecosystem, p.Name); r != "" {
		st.Withheld++
		return unknown(cooldown.ProvenanceReason(r))
	}
	files := recordedFiles(&p)
	switch {
	case len(files) == 0:
		return unknown(cooldown.ProvenanceNoHash)
	case s.failures[i] >= maxFailures:
		st.Skipped++
		return unknown(cooldown.ProvenanceFailed)
	case len(files) > s.opts.MaxFiles, s.requests+len(files) > s.opts.MaxRequests, !s.deadline.IsZero() && !time.Now().Before(s.deadline):
		st.Skipped++
		return unknown(cooldown.ProvenanceLimit)
	}
	if s.deadline.IsZero() {
		s.deadline = time.Now().Add(s.opts.MaxTime)
	}
	limited, cancel := context.WithDeadline(ctx, s.deadline)
	defer cancel()
	st.Sent++
	claim := &cooldown.ProvenanceClaim{Registry: reg.Name, Files: len(files)}
	for n, f := range files {
		s.requests++
		c, err := reg.Ask(limited, p.Name, p.Version, f.name, f.hash)
		if err == nil && n > 0 && !attestation.SameRepository(c.Repository, claim.Repository) {
			err = attestation.ErrRepository
		}
		if err != nil {
			if r, ok := unverifiedReason(err); ok {
				s.failures[i] = 0
				return cooldown.Provenance{Status: cooldown.ProvenanceUnverified, Reason: r}, ctx.Err()
			}
			st.Failed++
			s.opts.Logger.Info("provenance lookup failed", "registry", reg.Name, "error", err)
			if limited.Err() != nil {
				return unknown(cooldown.ProvenanceLimit)
			}
			s.failures[i]++
			return unknown(cooldown.ProvenanceFailed)
		}
		s.failures[i] = 0
		if n == 0 {
			claim.Repository, claim.Workflow, claim.Commit = c.Repository, c.Workflow, c.Commit
			continue
		}
		// What the files do not agree on is not said of the version.
		if c.Workflow != claim.Workflow {
			claim.Workflow = ""
		}
		if c.Commit != claim.Commit {
			claim.Commit = ""
		}
	}
	return cooldown.Provenance{Status: cooldown.ProvenanceClaimed, Claim: claim}, ctx.Err()
}

// unverifiedReason translates an answer of the registry that speaks against
// the provenance. Every other error means that there was no answer.
func unverifiedReason(err error) (cooldown.ProvenanceReason, bool) {
	switch {
	case errors.Is(err, attestation.ErrNone):
		return cooldown.ProvenanceNone, true
	case errors.Is(err, attestation.ErrOtherFile):
		return cooldown.ProvenanceOtherFile, true
	case errors.Is(err, attestation.ErrRepository):
		return cooldown.ProvenanceOtherRepository, true
	case errors.Is(err, attestation.ErrInvalid):
		return cooldown.ProvenanceInvalid, true
	}
	return "", false
}

type recordedFile struct{ name, hash string }

// recordedFiles returns the files that may be installed for p, with their
// hashes. It returns nil when one record does not say which they are: what is
// known about the others would say nothing about that one.
func recordedFiles(p *domain.Package) []recordedFile {
	var out []recordedFile
	for i := range p.Origins {
		var files []recordedFile
		if p.Ecosystem == domain.EcosystemNPM {
			files = sriFiles(p.Origins[i].Integrity)
		} else {
			files = pythonFiles(p.Name, p.Origins[i].Artifacts)
		}
		if len(files) == 0 {
			return nil
		}
		out = append(out, files...)
	}
	slices.SortFunc(out, func(a, b recordedFile) int {
		return strings.Compare(a.name+" "+a.hash, b.name+" "+b.hash)
	})
	return slices.Compact(out)
}

// sriFiles returns the SHA-512 hashes of an integrity value.
func sriFiles(integrity string) []recordedFile {
	var out []recordedFile
	for f := range strings.FieldsSeq(integrity) {
		b64, ok := strings.CutPrefix(f, "sha512-")
		if !ok {
			continue
		}
		b64, _, _ = strings.Cut(b64, "?")
		if sum, err := base64.StdEncoding.DecodeString(b64); err == nil && len(sum) == 64 {
			out = append(out, recordedFile{hash: hex.EncodeToString(sum)})
		}
	}
	return out
}

// pythonFiles returns nil when a file has no name of this project or no
// SHA-256 hash.
func pythonFiles(project string, artifacts []domain.Artifact) []recordedFile {
	var out []recordedFile
	for _, a := range artifacts {
		name := fileName(a)
		sum, ok := strings.CutPrefix(a.Integrity, "sha256:")
		if raw, err := hex.DecodeString(sum); !ok || err != nil || len(raw) != 32 || !isFileOf(project, name) {
			return nil
		}
		out = append(out, recordedFile{name: name, hash: strings.ToLower(sum)})
	}
	return out
}
