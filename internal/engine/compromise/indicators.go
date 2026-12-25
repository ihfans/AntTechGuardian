// SPDX-License-Identifier: AGPL-3.0-or-later

package compromise

import (
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
)

// Where an indicator comes from.
const (
	// BasisData: a structured field of the advisory record.
	BasisData = "advisory_data"
	// BasisText: a workflow file or SHA-256 hash in the text of the
	// advisory, which may be mentioned for another reason than being planted.
	BasisText = "advisory_text"
	// BasisReport: a public report about the campaign the advisory names.
	BasisReport = "public_report"
)

// Types of indicators.
const (
	IndicatorHash = "file_hash"
	IndicatorPath = "file_path"
)

// Indicator is a static trace of the malware that can be searched for in a
// directory.
type Indicator struct {
	Type string
	// Algorithm and Digest (lower-case hexadecimal) are set for hashes.
	Algorithm string
	Digest    string
	// Path is the recorded file name. For [IndicatorPath] it is a path or
	// pattern (see [path.Match]) that a file path must end with.
	Path string
	// Archive is true for the hash of the published package file, which is
	// compared with package archives only.
	Archive  bool
	Basis    string
	Advisory domain.AdvisoryID
	// Source is the URL of the report for [BasisReport].
	Source string
}

// Elsewhere are recorded indicators that a directory cannot show.
type Elsewhere struct {
	// HostPaths are files outside a repository, or file names too general
	// to search for.
	HostPaths []string
	// Domains, IPs and URLs count network indicators.
	Domains, IPs, URLs int
}

// campaignWorkflow is a workflow file that a public report says a campaign
// writes into repositories.
type campaignWorkflow struct {
	name   *regexp.Regexp // the campaign as named in advisory texts
	path   string
	source string
}

var campaignWorkflows = []campaignWorkflow{
	{rx(`\bshai-?hulud\b`), ".github/workflows/shai-hulud-workflow.yml",
		"https://www.stepsecurity.io/blog/ctrl-tinycolor-and-40-npm-packages-compromised"},
	{rx(`\bshai-?hulud\b`), ".github/workflows/discussion.yaml",
		"https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack"},
	// The report shows formatter_123456789.yml; the number varies.
	{rx(`\bshai-?hulud\b`), ".github/workflows/formatter_[0-9]*.yml",
		"https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack"},
}

var workflowInText = rx(`\.github/workflows/([a-z0-9_][a-z0-9_.-]*\.ya?ml)\b`)

// hashInText matches SHA-256 hashes. The headings that introduce each source
// of a merged report hold the hash of the report, not of a file.
var (
	hashInText    = rx(`\b[0-9a-f]{64}\b`)
	sourceHeading = regexp.MustCompile(`(?m)^## Source: .*$`)
)

const maxIndicators = 5000

// The fields of an OSV record that hold indicators. Reports of the OpenSSF
// malicious packages repository use three layouts.
type iocFile struct {
	Digests map[string]string `json:"digests"`
	Paths   []string          `json:"paths"`
	Source  string            `json:"source"`
	Note    string            `json:"note"`
}

type iocSet struct {
	Files   []iocFile `json:"files"`
	Hashes  []string  `json:"hashes"`
	SHA256  []string  `json:"sha256"`
	Domains []string  `json:"domains"`
	IPs     []string  `json:"ips"`
	URLs    []string  `json:"urls"`
}

type rawRecord struct {
	Specific struct {
		IOCs json.RawMessage `json:"iocs"`
	} `json:"database_specific"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Specific struct {
			IOCs       json.RawMessage `json:"iocs"`
			Indicators json.RawMessage `json:"indicators"`
		} `json:"database_specific"`
	} `json:"affected"`
}

type evidence struct {
	Files     []json.RawMessage `json:"evidence_files"`
	Integrity []struct {
		Filename string            `json:"filename"`
		Hashes   map[string]string `json:"hashes"`
	} `json:"package_integrity"`
	Domains []string `json:"domains"`
	IPs     []string `json:"ips"`
	URLs    []string `json:"urls"`
}

// collected gathers the indicators of the records of one package.
type collected struct {
	indicators []Indicator
	elsewhere  Elsewhere
	notes      []string
	archives   []archiveHashes
	// unread is true when a field had an unexpected layout, so recorded
	// indicators may be missing.
	unread bool
}

func (c *collected) add(i Indicator) {
	if len(c.indicators) >= maxIndicators {
		c.unread = true
		return
	}
	if !slices.ContainsFunc(c.indicators, func(o Indicator) bool {
		return o.Type == i.Type && o.Digest == i.Digest && (i.Type == IndicatorHash || o.Path == i.Path)
	}) {
		c.indicators = append(c.indicators, i)
	}
}

// emptyDigests are the hashes of a file without content, which would match
// every empty file.
var emptyDigests = map[string]bool{
	"d41d8cd98f00b204e9800998ecf8427e":                                 true,
	"da39a3ee5e6b4b0d3255bfef95601890afd80709":                         true,
	"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": true,
	"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce" +
		"47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e": true,
}

// digestLength is the length of a hexadecimal digest per algorithm.
var digestLength = map[string]int{"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128}

func (c *collected) hash(id domain.AdvisoryID, algorithm, digest, name string, archive bool) {
	algorithm, digest = strings.ToLower(algorithm), strings.ToLower(strings.TrimSpace(digest))
	if _, err := hex.DecodeString(digest); err != nil || digestLength[algorithm] != len(digest) {
		c.unread = true
		return
	}
	if !emptyDigests[digest] {
		c.add(Indicator{Type: IndicatorHash, Algorithm: algorithm, Digest: digest, Path: name, Archive: archive, Basis: BasisData, Advisory: id})
	}
}

// strongest adds one hash of a file that is recorded with several.
func (c *collected) strongest(id domain.AdvisoryID, digests map[string]string, name string, archive bool) {
	for _, algorithm := range []string{"sha256", "sha512", "sha1", "md5"} {
		if d := digests[algorithm]; d != "" {
			c.hash(id, algorithm, d, name, archive)
			return
		}
	}
	if len(digests) > 0 {
		c.unread = true
	}
}

// decode reads an optional field; an unexpected layout is noted.
func (c *collected) decode(raw json.RawMessage, v any) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return false
	}
	if err := json.Unmarshal(raw, v); err != nil {
		c.unread = true
		return false
	}
	return true
}

func (c *collected) iocs(id domain.AdvisoryID, raw json.RawMessage) {
	var s iocSet
	if !c.decode(raw, &s) {
		return
	}
	c.network(s.Domains, s.IPs, s.URLs)
	for _, h := range slices.Concat(s.Hashes, s.SHA256) {
		algorithm, digest, ok := strings.Cut(h, ":")
		if !ok {
			algorithm, digest = "sha256", h
		}
		c.hash(id, algorithm, digest, "", false)
	}
	for _, f := range s.Files {
		if f.Note != "" {
			c.notes = append(c.notes, f.Note)
		}
		name := ""
		if len(f.Paths) > 0 {
			name = f.Paths[0]
		}
		c.strongest(id, f.Digests, name, false)
		// A file inside the package archive has an ordinary name such as
		// index.js. Only what the malware writes elsewhere is searched for
		// by name.
		for _, p := range f.Paths {
			switch q, ok := repositoryPath(p); {
			case ok && (f.Source == "DROPPED" || strings.HasPrefix(q, ".github/workflows/")):
				c.add(Indicator{Type: IndicatorPath, Path: q, Basis: BasisData, Advisory: id})
			case f.Source == "DROPPED" && !slices.Contains(c.elsewhere.HostPaths, p):
				c.elsewhere.HostPaths = append(c.elsewhere.HostPaths, p)
			}
		}
	}
}

func (c *collected) evidence(id domain.AdvisoryID, raw json.RawMessage) {
	var e evidence
	if !c.decode(raw, &e) {
		return
	}
	c.network(e.Domains, e.IPs, e.URLs)
	for _, rf := range e.Files {
		var f struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
		}
		if c.decode(rf, &f) {
			c.hash(id, "sha256", f.SHA256, f.Path, false)
		}
	}
	for _, p := range e.Integrity {
		if sri, ok := strings.CutPrefix(p.Hashes["sha512_sri"], "sha512-"); ok {
			if b, err := base64.StdEncoding.DecodeString(sri); err == nil {
				p.Hashes["sha512"] = hex.EncodeToString(b)
			}
		}
		c.strongest(id, p.Hashes, p.Filename, true)
		c.archives = append(c.archives, archiveHashes{id, p.Filename, p.Hashes})
	}
}

func (c *collected) network(domains, ips, urls []string) {
	c.elsewhere.Domains += len(domains)
	c.elsewhere.IPs += len(ips)
	c.elsewhere.URLs += len(urls)
}

// repositoryPath returns the path to search for when p names a file that can
// be recognized inside a repository: a relative path with a directory, or a
// workflow file. Paths with variables, home directories or placeholders
// belong to the machine, and a bare name such as "installer" is too general.
func repositoryPath(p string) (string, bool) {
	p = strings.TrimPrefix(p, "./")
	if p == "" || path.IsAbs(p) || strings.ContainsAny(p, "~$%<>*?[]\\:") || path.Clean(p) != p || strings.HasPrefix(p, "../") {
		return "", false
	}
	if strings.Contains(p, "/") {
		return p, true
	}
	if ext := path.Ext(p); ext == ".yml" || ext == ".yaml" {
		return ".github/workflows/" + p, true
	}
	return "", false
}

// Record is an advisory with its original source record.
type Record struct {
	Advisory *domain.Advisory
	// Raw is the OSV JSON as published; nil when it is not stored.
	Raw []byte
}

// collect reads the indicators of the records. With a package, fields that
// belong to other packages of a record are skipped.
func collect(records []Record, pkg *domain.Package) collected {
	var c collected
	for _, rec := range records {
		id := rec.Advisory.ID
		if len(rec.Raw) == 0 {
			c.unread = true
		} else {
			var r rawRecord
			if err := json.Unmarshal(rec.Raw, &r); err != nil {
				c.unread = true
			}
			c.iocs(id, r.Specific.IOCs)
			for _, af := range r.Affected {
				if pkg != nil && (af.Package.Ecosystem != string(pkg.Ecosystem) ||
					domain.PackageNameKey(pkg.Ecosystem, af.Package.Name) != domain.PackageNameKey(pkg.Ecosystem, pkg.Name)) {
					continue
				}
				c.iocs(id, af.Specific.IOCs)
				c.evidence(id, af.Specific.Indicators)
			}
		}
		text := rec.Advisory.Summary + "\n\n" + rec.Advisory.Details
		text = text[:min(len(text), maxText)]
		for _, m := range workflowInText.FindAllStringSubmatch(text, 50) {
			c.add(Indicator{Type: IndicatorPath, Path: ".github/workflows/" + m[1], Basis: BasisText, Advisory: id})
		}
		for _, h := range hashInText.FindAllString(sourceHeading.ReplaceAllString(text, ""), 50) {
			if h = strings.ToLower(h); !emptyDigests[h] {
				c.add(Indicator{Type: IndicatorHash, Algorithm: "sha256", Digest: h, Basis: BasisText, Advisory: id})
			}
		}
		for _, w := range campaignWorkflows {
			if w.name.MatchString(text) {
				c.add(Indicator{Type: IndicatorPath, Path: w.path, Basis: BasisReport, Advisory: id, Source: w.source})
			}
		}
	}
	slices.SortFunc(c.indicators, func(a, b Indicator) int {
		return cmp.Or(strings.Compare(a.Type, b.Type), strings.Compare(a.Path, b.Path), strings.Compare(a.Digest, b.Digest))
	})
	return c
}
