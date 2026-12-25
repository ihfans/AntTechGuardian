// SPDX-License-Identifier: AGPL-3.0-or-later

package registrylookup

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/cooldown"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/attestation"
	"github.com/ihfans/AntTechGuardian/internal/pkgpattern"
	"github.com/ihfans/AntTechGuardian/internal/registryurl"
	"github.com/ihfans/AntTechGuardian/internal/releaseindex"
)

var (
	sum = strings.Repeat("ab", 32)
	sri = "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))
)

const (
	simple = "https://pypi.org/simple"
	files  = "https://files.pythonhosted.org/packages/aa/bb/cc/"
)

func pyPkg(name string, origins ...domain.Origin) *domain.Package {
	p := &domain.Package{Ecosystem: domain.EcosystemPyPI, Name: name, Version: "1.0"}
	for i, o := range origins {
		o.Location = domain.Location{Path: fmt.Sprintf("d%d/uv.lock", i)}
		p.Origins = append(p.Origins, o)
	}
	return p
}

func artifact(url, file string) domain.Artifact {
	return domain.Artifact{URL: url, File: file, Integrity: "sha256:" + sum}
}

func uvOrigin(registry string, urls ...string) domain.Origin {
	o := domain.Origin{Registry: registry}
	for _, u := range urls {
		o.Artifacts = append(o.Artifacts, artifact(u, ""))
	}
	return o
}

func TestPyPIRules(t *testing.T) {
	pattern, err := pkgpattern.Parse(domain.EcosystemPyPI, "acme-*")
	if err != nil {
		t.Fatal(err)
	}
	private := "https://pypi.example.invalid/simple"
	poetry := domain.Origin{Artifacts: []domain.Artifact{artifact("", "demo-1.0.tar.gz")}}
	index := func(kind domain.RegistryKind, url string) []domain.RegistryRef {
		return []domain.RegistryRef{{Ecosystem: domain.EcosystemPyPI, Kind: kind, URL: url, Location: domain.Location{Path: "requirements.txt"}}}
	}
	for _, tt := range []struct {
		name       string
		pkg        *domain.Package
		configured []domain.RegistryRef
		declared   []string
		want       releaseindex.Reason
	}{
		{name: "index and files", pkg: pyPkg("demo", uvOrigin(simple, files+"demo-1.0.tar.gz"))},
		{name: "files only", pkg: pyPkg("demo", uvOrigin("", files+"Demo-1.0.tar.gz"))},
		{name: "index only", pkg: pyPkg("demo", uvOrigin(simple))},
		{name: "separators", pkg: pyPkg("demo-pkg", uvOrigin(simple, files+"demo_pkg-1.0.tar.gz"))},
		{name: "internal", pkg: pyPkg("Acme_Tool", uvOrigin(simple, files+"acme_tool-1.0.tar.gz")), want: releaseindex.InternalPackage},
		{name: "private index", pkg: pyPkg("demo", uvOrigin(private, files+"demo-1.0.tar.gz")), want: releaseindex.OtherRegistry},
		{name: "private file", pkg: pyPkg("demo", uvOrigin(simple, files+"demo-1.0.tar.gz", private+"/demo-1.0-py3-none-any.whl")), want: releaseindex.OtherRegistry},
		{name: "private in one file", pkg: pyPkg("demo", uvOrigin(simple), uvOrigin(private)), want: releaseindex.OtherRegistry},
		{name: "test index", pkg: pyPkg("demo", uvOrigin("https://test.pypi.org/simple")), want: releaseindex.OtherRegistry},
		{name: "third-party mirror", pkg: pyPkg("demo", uvOrigin("https://pypi.tuna.tsinghua.edu.cn/simple")), want: releaseindex.OtherRegistry},
		{name: "file of another project", pkg: pyPkg("secret", uvOrigin(simple, files+"demo-1.0.tar.gz")), want: releaseindex.OtherRegistry},
		{name: "file of a longer project", pkg: pyPkg("demo", uvOrigin(simple, files+"demo_pkg-1.0.tar.gz")), want: releaseindex.OtherRegistry},
		{name: "git", pkg: pyPkg("demo", domain.Origin{VCS: true, Resolved: "git+https://git.example.invalid/demo.git"}), want: releaseindex.OtherRegistry},
		{name: "not recorded", pkg: pyPkg("demo", poetry), want: releaseindex.RegistryNotRecorded},
		{name: "declared", pkg: pyPkg("demo", poetry), declared: []string{simple}},
		{name: "declared with another", pkg: pyPkg("demo", poetry), declared: []string{simple, private}, want: releaseindex.RegistryNotRecorded},
		{
			name: "declared, but a file searches elsewhere", pkg: pyPkg("demo", poetry), declared: []string{simple},
			configured: index(domain.RegistryExtraIndex, private), want: releaseindex.OtherRegistry,
		},
		{
			name: "unreadable index", pkg: pyPkg("demo", poetry), declared: []string{simple},
			configured: index(domain.RegistryIndex, "$INDEX"), want: releaseindex.OtherRegistry,
		},
		{
			name: "recorded, and another package is searched elsewhere", pkg: pyPkg("demo", uvOrigin(simple, files+"demo-1.0.tar.gz")),
			configured: index(domain.RegistryExtraIndex, private),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := Input{
				Packages: []*domain.Package{tt.pkg}, Configured: tt.configured, Internal: []pkgpattern.Pattern{pattern},
				Declared: map[domain.Ecosystem][]registryurl.URL{}, Sources: lockintegrity.NewSources(nil, tt.configured),
			}
			for _, u := range tt.declared {
				in.Declared[domain.EcosystemPyPI] = append(in.Declared[domain.EcosystemPyPI], mustURL(t, u))
			}
			if got := NewRules(in).Refusal(domain.EcosystemPyPI, tt.pkg.Name); got != tt.want {
				t.Errorf("refusal = %q, want %q", got, tt.want)
			}
		})
	}
}

func npmPkg(name, integrity string) *domain.Package {
	p := pkg(name, public(name))
	p.Origins[0].Integrity = integrity
	return p
}

// asker is a registry that records what it was asked.
type asker struct {
	asked  []string
	answer func(file string) (attestation.Claim, error)
}

func (a *asker) source(pkgs []*domain.Package, change func(*ProvenanceOptions)) *ProvenanceSource {
	ask := func(_ context.Context, name, version, file, hash string) (attestation.Claim, error) {
		a.asked = append(a.asked, strings.Join([]string{name, version, file, hash[:4]}, " "))
		return a.answer(file)
	}
	o := ProvenanceOptions{Rules: NewRules(Input{Packages: pkgs}), Registries: []AttestationRegistry{
		{Ecosystem: domain.EcosystemNPM, Name: "npm.test", Ask: ask}, {Ecosystem: domain.EcosystemPyPI, Name: "pypi.test", Ask: ask},
	}}
	if change != nil {
		change(&o)
	}
	return NewProvenance(o)
}

func TestProvenance(t *testing.T) {
	claim := attestation.Claim{Repository: "https://github.com/acme/demo", Workflow: "a.yml", Commit: "c"}
	good := func(string) (attestation.Claim, error) { return claim, nil }
	fail := func(err error) func(string) (attestation.Claim, error) {
		return func(string) (attestation.Claim, error) { return attestation.Claim{}, err }
	}
	wheel := func(c attestation.Claim, err error) func(string) (attestation.Claim, error) {
		return func(f string) (attestation.Claim, error) {
			if strings.HasSuffix(f, ".whl") {
				return c, err
			}
			return claim, nil
		}
	}
	two := pyPkg("demo", uvOrigin(simple, files+"demo-1.0.tar.gz", files+"demo-1.0-py3-none-any.whl"))
	noHash := pyPkg("demo", domain.Origin{Registry: simple, Integrity: "sha256:" + sum})
	partly := pyPkg("demo", uvOrigin(simple, files+"demo-1.0.tar.gz"), domain.Origin{Registry: simple, Integrity: "sha256:" + sum})
	crate := &domain.Package{Ecosystem: domain.EcosystemCratesIO, Name: "demo", Version: "1.0.0"}
	moved := claim
	moved.Repository = "https://github.com/evil/demo"
	const both = "demo 1.0 demo-1.0-py3-none-any.whl abab|demo 1.0 demo-1.0.tar.gz abab"
	for _, tt := range []struct {
		name   string
		pkg    *domain.Package
		answer func(string) (attestation.Claim, error)
		change func(*ProvenanceOptions)
		status cooldown.ProvenanceStatus
		reason cooldown.ProvenanceReason
		asked  string
	}{
		{name: "npm", pkg: npmPkg("demo", sri), answer: good, status: cooldown.ProvenanceClaimed, asked: "demo 1.0.0  0000"},
		{name: "every file", pkg: two, answer: good, status: cooldown.ProvenanceClaimed, asked: both},
		{name: "one file without", pkg: two, answer: wheel(attestation.Claim{}, attestation.ErrNone), status: cooldown.ProvenanceUnverified, reason: cooldown.ProvenanceNone, asked: "demo 1.0 demo-1.0-py3-none-any.whl abab"},
		{name: "files from two repositories", pkg: two, answer: wheel(moved, nil), status: cooldown.ProvenanceUnverified, reason: cooldown.ProvenanceOtherRepository, asked: both},
		{name: "other file", pkg: npmPkg("demo", sri), answer: fail(attestation.ErrOtherFile), status: cooldown.ProvenanceUnverified, reason: cooldown.ProvenanceOtherFile, asked: "demo 1.0.0  0000"},
		{name: "invalid", pkg: npmPkg("demo", sri), answer: fail(attestation.ErrInvalid), status: cooldown.ProvenanceUnverified, reason: cooldown.ProvenanceInvalid, asked: "demo 1.0.0  0000"},
		{name: "no answer", pkg: npmPkg("demo", sri), answer: fail(errors.New("down")), status: cooldown.ProvenanceUnknown, reason: cooldown.ProvenanceFailed, asked: "demo 1.0.0  0000"},
		{name: "weak hash", pkg: npmPkg("demo", "sha1-AAAA"), status: cooldown.ProvenanceUnknown, reason: cooldown.ProvenanceNoHash},
		{name: "checksum of Yarn", pkg: npmPkg("demo", "10c0/"+sum), status: cooldown.ProvenanceUnknown, reason: cooldown.ProvenanceNoHash},
		{name: "hash without file name", pkg: noHash, status: cooldown.ProvenanceUnknown, reason: cooldown.ProvenanceNoHash},
		{name: "hash without file name in one file", pkg: partly, status: cooldown.ProvenanceUnknown, reason: cooldown.ProvenanceNoHash},
		{name: "private", pkg: pkg("demo", "https://npm.example.invalid/demo/-/demo-1.0.0.tgz"), status: cooldown.ProvenanceUnknown, reason: cooldown.ProvenanceReason(releaseindex.OtherRegistry)},
		{name: "other ecosystem", pkg: crate, status: cooldown.ProvenanceUnknown, reason: cooldown.ProvenanceNotSupported},
		{name: "too many files", pkg: two, change: func(o *ProvenanceOptions) { o.MaxFiles = 1 }, status: cooldown.ProvenanceUnknown, reason: cooldown.ProvenanceLimit},
		{name: "too many requests", pkg: two, change: func(o *ProvenanceOptions) { o.MaxRequests = 1 }, status: cooldown.ProvenanceUnknown, reason: cooldown.ProvenanceLimit},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := &asker{answer: tt.answer}
			got, err := a.source([]*domain.Package{tt.pkg}, tt.change).Provenance(t.Context(), *tt.pkg)
			if err != nil || got.Status != tt.status || got.Reason != tt.reason || (got.Claim != nil) != (tt.status == cooldown.ProvenanceClaimed) {
				t.Errorf("got %+v, %v", got, err)
			}
			if asked := strings.Join(a.asked, "|"); asked != tt.asked {
				t.Errorf("asked %q, want %q", asked, tt.asked)
			}
			if c := got.Claim; c != nil && (c.Repository != claim.Repository || c.Commit != "c" || c.Files != len(a.asked)) {
				t.Errorf("claim = %+v", c)
			}
		})
	}
}

func TestProvenanceLimits(t *testing.T) {
	down := &asker{answer: func(string) (attestation.Claim, error) { return attestation.Claim{}, errors.New("down") }}
	p := npmPkg("demo", sri)
	s := down.source([]*domain.Package{p}, nil)
	for range maxFailures + 3 {
		if got, err := s.Provenance(t.Context(), *p); err != nil || got.Reason != cooldown.ProvenanceFailed {
			t.Fatalf("got %+v, %v", got, err)
		}
	}
	if st := s.Stats(); len(st) != 1 || st[0] != (ProvenanceStats{Registry: "npm.test", Sent: maxFailures, Failed: maxFailures, Skipped: 3}) {
		t.Errorf("stats = %+v", st)
	}

	slow := down.source([]*domain.Package{p}, func(o *ProvenanceOptions) {
		o.MaxTime = time.Millisecond
		o.Registries[0].Ask = func(ctx context.Context, _, _, _, _ string) (attestation.Claim, error) {
			<-ctx.Done()
			return attestation.Claim{}, ctx.Err()
		}
	})
	for range 2 {
		if got, err := slow.Provenance(t.Context(), *p); err != nil || got.Status != cooldown.ProvenanceUnknown || got.Reason != cooldown.ProvenanceLimit {
			t.Errorf("time: %+v, %v", got, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := down.source([]*domain.Package{p}, nil).Provenance(ctx, *p); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}
