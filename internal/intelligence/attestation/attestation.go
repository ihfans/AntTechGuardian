// SPDX-License-Identifier: AGPL-3.0-or-later

// Package attestation reads the provenance attestations that PyPI (PEP 740)
// and the npm registry publish for package files.
//
// It does NOT verify them. An attestation is a Sigstore bundle: a statement,
// a signature, a certificate and an entry of a transparency log. Nothing here
// checks the signature, the certificate chain or the log, so a [Claim] is
// what the registry shows and nothing more. Whoever controls the answer can
// write any claim. What is checked is only that the parts agree with each
// other and with the file that the caller names, which finds attestations
// that cannot be about this file.
package attestation

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/intelligence/inet"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/npmregistry"
)

// PyPIURL is the Python Package Index.
const PyPIURL = "https://pypi.org"

const (
	// MaxSize bounds one answer. Real ones have about 10 KiB per attestation.
	MaxSize = 4 << 20
	// maxAttestations bounds the attestations of one file.
	maxAttestations = 32
)

// Errors of the lookups. Any other error means that there was no answer.
var (
	// ErrNone: the registry has no provenance attestation for the file.
	ErrNone = errors.New("no provenance attestation")
	// ErrInvalid: the answer is not an attestation, or its parts disagree.
	ErrInvalid = errors.New("invalid attestation")
	// ErrOtherFile: the attestation is about another file, by name or hash.
	ErrOtherFile = errors.New("the attestation is about another file")
	// ErrRepository: the parts name different source repositories.
	ErrRepository = errors.New("the attestation names different repositories")
	// ErrInput: the package cannot be asked about. No request was made.
	ErrInput = errors.New("not a package version")
)

// Claim is what an unverified attestation says about a file.
type Claim struct {
	// Repository is the https URL of the source repository.
	Repository string
	// Workflow is the file that built the package, when it is named.
	Workflow string
	// Commit is the commit it was built from, when it is named.
	Commit string
}

// PyPI asks PyPI for the attestations of file, a file of version of project
// that has the given SHA-256 hash (hex). All attestations of the file must
// fit; the claim is that of the first.
func PyPI(ctx context.Context, c *inet.Client, base, project, version, file, sha256 string) (Claim, error) {
	for _, s := range []string{project, version, file} {
		if !validPart(s) {
			return Claim{}, ErrInput
		}
	}
	body, err := get(ctx, c, strings.TrimSuffix(base, "/")+"/integrity/"+url.PathEscape(project)+"/"+url.PathEscape(version)+"/"+url.PathEscape(file)+"/provenance",
		"application/vnd.pypi.integrity.v1+json")
	if err != nil {
		return Claim{}, err
	}
	return parsePyPI(body, file, sha256)
}

// NPM asks the npm registry for the provenance of a package version whose
// file has the given SHA-512 hash (hex).
func NPM(ctx context.Context, c *inet.Client, base, name, version, sha512 string) (Claim, error) {
	if !npmregistry.ValidName(name) || !validPart(version) {
		return Claim{}, ErrInput
	}
	body, err := get(ctx, c, strings.TrimSuffix(base, "/")+"/-/npm/v1/attestations/"+url.PathEscape(name)+"@"+url.PathEscape(version), "application/json")
	if err != nil {
		return Claim{}, err
	}
	return parseNPM(body, name, version, sha512)
}

var partRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+!-]*$`)

// validPart accepts names and versions that are one segment of a path.
func validPart(s string) bool { return len(s) <= 300 && partRe.MatchString(s) }

func get(ctx context.Context, c *inet.Client, u, accept string) ([]byte, error) {
	var body []byte
	err := c.Do(ctx, inet.Request{URL: u, Header: http.Header{"Accept": {accept}}}, func(resp *http.Response) error {
		var err error
		if body, err = io.ReadAll(io.LimitReader(resp.Body, MaxSize+1)); err != nil {
			return inet.Transient(fmt.Errorf("read attestations: %w", err))
		}
		if len(body) > MaxSize {
			return fmt.Errorf("%w: larger than %d bytes", ErrInvalid, MaxSize)
		}
		return nil
	})
	var se *inet.StatusError
	if errors.As(err, &se) && se.Status == http.StatusNotFound {
		return nil, ErrNone
	}
	return body, err
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// The predicate types of provenance.
const (
	pypiPublish = "https://docs.pypi.org/attestations/publish/v1"
	slsaV02     = "https://slsa.dev/provenance/v0.2"
	slsaV1      = "https://slsa.dev/provenance/v1"
)

// statement is an in-toto statement.
type statement struct {
	Type    string `json:"_type"`
	Subject []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

func parseStatement(raw []byte) (*statement, error) {
	var s statement
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, invalid("statement: %v", err)
	}
	if s.Type != "https://in-toto.io/Statement/v1" && s.Type != "https://in-toto.io/Statement/v0.1" {
		return nil, invalid("unknown statement type")
	}
	return &s, nil
}

// about checks that the statement is about exactly one file, this one.
// The hash decides; same compares the names.
func (s *statement) about(name, algorithm, digest string, same func(a, b string) bool) error {
	if len(s.Subject) != 1 {
		return ErrOtherFile
	}
	got := s.Subject[0]
	if digest == "" || !same(got.Name, name) || !strings.EqualFold(got.Digest[algorithm], digest) {
		return ErrOtherFile
	}
	return nil
}

var separators = regexp.MustCompile(`[-_.]+`)

// sameFile compares names of Python distribution files. PyPI accepts a
// statement whose subject is an equivalent spelling of the name.
func sameFile(a, b string) bool {
	return strings.EqualFold(separators.ReplaceAllString(a, "-"), separators.ReplaceAllString(b, "-"))
}

func parsePyPI(body []byte, file, sha256 string) (Claim, error) {
	var doc struct {
		Version int `json:"version"`
		Bundles []struct {
			Publisher struct {
				Kind             string `json:"kind"`
				Repository       string `json:"repository"`
				Workflow         string `json:"workflow"`
				WorkflowFilepath string `json:"workflow_filepath"`
			} `json:"publisher"`
			Attestations []struct {
				Material struct {
					Certificate string `json:"certificate"`
				} `json:"verification_material"`
				Envelope struct {
					Statement string `json:"statement"`
				} `json:"envelope"`
			} `json:"attestations"`
		} `json:"attestation_bundles"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Claim{}, invalid("%v", err)
	}
	if doc.Version != 1 {
		return Claim{}, invalid("version %d is not supported", doc.Version)
	}
	var out []Claim
	for _, b := range doc.Bundles {
		publisher := Claim{Workflow: b.Publisher.Workflow}
		switch b.Publisher.Kind {
		case "GitHub":
			publisher.Repository = "https://github.com/" + b.Publisher.Repository
		case "GitLab":
			publisher.Repository = "https://gitlab.com/" + b.Publisher.Repository
			publisher.Workflow = b.Publisher.WorkflowFilepath
		default:
			// Other publishers name an account, not a repository.
			return Claim{}, invalid("the publisher has no source repository")
		}
		for _, a := range b.Attestations {
			raw, err := base64.StdEncoding.DecodeString(a.Envelope.Statement)
			if err != nil {
				return Claim{}, invalid("statement: %v", err)
			}
			s, err := parseStatement(raw)
			if err != nil {
				return Claim{}, err
			}
			if s.PredicateType != pypiPublish && s.PredicateType != slsaV1 {
				continue // It may say anything, but not where the file is from.
			}
			if err := s.about(file, "sha256", sha256, sameFile); err != nil {
				return Claim{}, err
			}
			c, err := merge(publisher, a.Material.Certificate)
			if err != nil {
				return Claim{}, err
			}
			out = append(out, c)
		}
	}
	return first(out)
}

func parseNPM(body []byte, name, version, sha512 string) (Claim, error) {
	type rawBytes struct {
		RawBytes string `json:"rawBytes"`
	}
	var doc struct {
		Attestations []struct {
			PredicateType string `json:"predicateType"`
			Bundle        struct {
				Material struct {
					Certificate rawBytes `json:"certificate"`
					Chain       struct {
						Certificates []rawBytes `json:"certificates"`
					} `json:"x509CertificateChain"`
				} `json:"verificationMaterial"`
				Envelope struct {
					Payload     string `json:"payload"`
					PayloadType string `json:"payloadType"`
				} `json:"dsseEnvelope"`
			} `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Claim{}, invalid("%v", err)
	}
	subject := "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + version
	var out []Claim
	for _, a := range doc.Attestations {
		if a.PredicateType != slsaV02 && a.PredicateType != slsaV1 {
			continue // The registry's own statement that it took the file.
		}
		env := a.Bundle.Envelope
		raw, err := base64.StdEncoding.DecodeString(env.Payload)
		if err != nil || env.PayloadType != "application/vnd.in-toto+json" {
			return Claim{}, invalid("envelope")
		}
		s, err := parseStatement(raw)
		if err != nil {
			return Claim{}, err
		}
		if s.PredicateType != a.PredicateType {
			return Claim{}, invalid("the statement has another type")
		}
		if err := s.about(subject, "sha512", sha512, func(a, b string) bool { return a == b }); err != nil {
			return Claim{}, err
		}
		stated, err := slsaSource(s)
		if err != nil {
			return Claim{}, err
		}
		cert := a.Bundle.Material.Certificate.RawBytes
		if chain := a.Bundle.Material.Chain.Certificates; cert == "" && len(chain) > 0 {
			cert = chain[0].RawBytes
		}
		c, err := merge(stated, cert)
		if err != nil {
			return Claim{}, err
		}
		out = append(out, c)
	}
	return first(out)
}

// first returns the first claim. All must name the same repository.
func first(claims []Claim) (Claim, error) {
	switch {
	case len(claims) == 0:
		return Claim{}, ErrNone
	case len(claims) > maxAttestations:
		return Claim{}, invalid("too many attestations")
	case slices.ContainsFunc(claims, func(c Claim) bool { return !SameRepository(c.Repository, claims[0].Repository) }):
		return Claim{}, ErrRepository
	}
	return claims[0], nil
}

// slsaSource reads the source from a SLSA provenance predicate, as the
// builders of GitHub and GitLab write it for npm.
func slsaSource(s *statement) (Claim, error) {
	var p struct {
		BuildDefinition struct {
			ExternalParameters struct {
				Workflow struct {
					Repository string `json:"repository"`
					Path       string `json:"path"`
				} `json:"workflow"`
			} `json:"externalParameters"`
		} `json:"buildDefinition"`
		Invocation struct {
			ConfigSource struct {
				URI        string `json:"uri"`
				EntryPoint string `json:"entryPoint"`
			} `json:"configSource"`
		} `json:"invocation"`
	}
	if err := json.Unmarshal(s.Predicate, &p); err != nil {
		return Claim{}, invalid("predicate: %v", err)
	}
	w := p.BuildDefinition.ExternalParameters.Workflow
	c := Claim{Repository: w.Repository, Workflow: w.Path}
	if s.PredicateType == slsaV02 {
		uri, _, _ := strings.Cut(strings.TrimPrefix(p.Invocation.ConfigSource.URI, "git+"), "@")
		c = Claim{Repository: uri, Workflow: p.Invocation.ConfigSource.EntryPoint}
	}
	return c, nil
}

// Extensions that the certificate authority of Sigstore adds.
// https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md
var (
	oidRepository = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidCommit     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}
)

// merge compares the repository that the statement or the registry names with
// the one in the certificate, and adds the commit of the certificate. The
// certificate is only read. Anybody can make one that says the same.
func merge(c Claim, certificate string) (Claim, error) {
	der, err := base64.StdEncoding.DecodeString(certificate)
	if err != nil {
		return Claim{}, invalid("certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Claim{}, invalid("certificate: %v", err)
	}
	var repository string
	for _, e := range cert.Extensions {
		switch {
		case e.Id.Equal(oidRepository):
			repository = extensionText(e.Value)
		case e.Id.Equal(oidCommit):
			c.Commit = extensionText(e.Value)
		}
	}
	if !repositoryRe.MatchString(repository) || !repositoryRe.MatchString(c.Repository) {
		return Claim{}, invalid("no source repository")
	}
	if !SameRepository(repository, c.Repository) {
		return Claim{}, ErrRepository
	}
	if !workflowRe.MatchString(c.Workflow) {
		c.Workflow = ""
	}
	if !commitRe.MatchString(c.Commit) {
		c.Commit = ""
	}
	c.Repository = repository
	return c, nil
}

func extensionText(der []byte) string {
	var s string
	if rest, err := asn1.UnmarshalWithParams(der, &s, "utf8"); err != nil || len(rest) > 0 {
		return ""
	}
	return s
}

// The texts end up in reports, so only plain ones are accepted.
var (
	repositoryRe = regexp.MustCompile(`^https://[a-z0-9.-]{1,100}(/[A-Za-z0-9._-]{1,100}){2,10}$`)
	workflowRe   = regexp.MustCompile(`^[A-Za-z0-9._/ -]{1,200}$`)
	commitRe     = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
)

// SameRepository compares two URLs. The forges ignore the case of names.
func SameRepository(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, ".git"), strings.TrimSuffix(b, ".git"))
}
