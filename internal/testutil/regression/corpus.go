// SPDX-License-Identifier: AGPL-3.0-or-later

// Package regression loads the regression corpus under testdata/regression
// and compares scan reports with it.
//
// A case is a small project and what a scan must say about it. The
// expectations are taken from the publishers of the advisories and from the
// documentation of the rules, never from the output of antguard, so the
// corpus can show that a scan is wrong and can be used to count false
// positives and false negatives. The format is described in
// testdata/regression/README.md.
package regression

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// SchemaVersion is the only version of corpus.json and case.json.
const SchemaVersion = 1

// maxFileSize bounds every JSON file of the corpus.
const maxFileSize = 4 << 20

// Kinds of a case.
const (
	// Positive: the checks in Covers must report something.
	Positive = "positive"
	// Negative: the checks in Covers must report nothing, or nothing that
	// fails the scan.
	Negative = "negative"
)

// Values of [Vulnerability.Status].
const (
	Affected    = "affected"
	NotAffected = "not_affected"
)

// Corpus is the whole corpus.
type Corpus struct {
	Dir string `json:"-"`

	SchemaVersion int `json:"schema_version"`
	// Now is the time of the scan for cases without their own.
	Now time.Time `json:"now"`
	// InactiveRules are labelled in the cases, but antguard does not have
	// them yet. The value says why. See [Corpus.Active].
	InactiveRules map[string]string `json:"inactive_rules"`
	// KnownDivergences are differences between antguard and the sources
	// that are not fixed yet.
	KnownDivergences []Divergence `json:"known_divergences"`

	Cases   []*Case           `json:"-"`
	Records map[string]Record `json:"-"`
	KEV     map[string]bool   `json:"-"`
	Release []Release         `json:"-"`
}

// Divergence is a [Difference] that is known, with the reason.
type Divergence struct {
	Case string `json:"case"`
	Difference
	Reason string `json:"reason"`
}

// Case is one project with its expectations.
type Case struct {
	// ID is "<ecosystem>/<name>", Dir the directory of the case.
	ID  string `json:"-"`
	Dir string `json:"-"`

	SchemaVersion int    `json:"schema_version"`
	Description   string `json:"description"`
	Ecosystem     string `json:"ecosystem"`
	Kind          string `json:"kind"`
	// Covers names the checks and rules the case is about.
	Covers      []string   `json:"covers"`
	Counterpart string     `json:"counterpart,omitempty"`
	Now         *time.Time `json:"now,omitempty"`
	Origin      Origin     `json:"origin"`
	Packages    []Package  `json:"packages"`
	// Vulnerabilities has one entry for every package and every
	// vulnerability that a record of the corpus describes for it.
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	NotChecked      []NotChecked    `json:"not_checked,omitempty"`
	NotMatched      []string        `json:"not_matched,omitempty"`
	Rules           []Rule          `json:"rules"`
	ExitCode        int             `json:"exit_code"`
	ExitReasons     []string        `json:"exit_reasons"`
	References      []string        `json:"references"`
	Notes           string          `json:"notes,omitempty"`
}

// Origin says how the files of a case came to be.
type Origin struct {
	// Type is generated, edited or reconstructed.
	Type   string `json:"type"`
	Detail string `json:"detail"`
}

// Package is a package version the scan must list.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Policy is the expected verdict on a finding.
type Policy struct {
	Action string   `json:"action"`
	Rules  []string `json:"rules"`
}

// Vulnerability says whether a package version is affected.
type Vulnerability struct {
	Package string `json:"package"`
	Version string `json:"version"`
	// IDs are the records that describe the vulnerability. They are aliases
	// of each other.
	IDs    []string `json:"ids"`
	Status string   `json:"status"`
	// FixedIn is the first fixed version for the installed one; empty if
	// the sources name none.
	FixedIn string `json:"fixed_in,omitempty"`
	// Severity is the rating of the GitHub Advisory Database, or "unknown".
	Severity  string `json:"severity,omitempty"`
	Malicious bool   `json:"malicious,omitempty"`
	// KEV is "listed" or "ransomware" for entries of the KEV catalog.
	KEV    string  `json:"kev,omitempty"`
	Policy *Policy `json:"policy,omitempty"`
}

// NotChecked is a dependency with advisories whose version the files do not
// tell.
type NotChecked struct {
	Package string   `json:"package"`
	Version string   `json:"version"`
	IDs     []string `json:"ids"`
}

// Rule is an expected finding of a rule. Level and Policy are left out
// where the documentation does not define them.
type Rule struct {
	Rule    string  `json:"rule"`
	Package string  `json:"package,omitempty"`
	Path    string  `json:"path"`
	Level   string  `json:"level,omitempty"`
	Policy  *Policy `json:"policy,omitempty"`
}

// Record is an entry of data/sources.json: where an advisory record comes
// from, and what GitHub says about it.
type Record struct {
	File     string  `json:"file"`
	URL      string  `json:"url"`
	Modified string  `json:"modified"`
	Source   string  `json:"source"`
	License  string  `json:"license"`
	GitHub   *GitHub `json:"github,omitempty"`

	names   []string
	aliases []string
	fixed   []string
}

// GitHub is the statement of the GitHub Advisory Database.
type GitHub struct {
	URL             string `json:"url"`
	Severity        string `json:"severity"`
	Vulnerabilities []struct {
		Package      string `json:"package"`
		Range        string `json:"range"`
		FirstPatched string `json:"first_patched"`
	} `json:"vulnerabilities"`
}

// Release is an entry of data/releases.json.
type Release struct {
	Ecosystem string    `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Published time.Time `json:"published"`
	URL       string    `json:"url"`
}

// Ecosystems maps the directory names of the corpus to the names OSV uses;
// the value is empty for ecosystems without advisories.
var Ecosystems = map[string]string{
	"npm": "npm", "pnpm": "npm", "yarn": "npm", "bun": "npm",
	"pypi": "PyPI", "go": "Go", "cargo": "crates.io",
	"github-actions": "GitHub Actions", "docker": "",
}

// Project is the directory to scan.
func (c *Case) Project() string { return filepath.Join(c.Dir, "project") }

// Time is the time of the scan of a case.
func (c *Corpus) Time(cs *Case) time.Time {
	if cs.Now != nil {
		return *cs.Now
	}
	return c.Now
}

// Active reports whether a case can be scanned: a case that is only about
// inactive rules cannot.
func (c *Corpus) Active(cs *Case) bool {
	return !slices.ContainsFunc(cs.Covers, func(s string) bool { return c.InactiveRules[s] != "" }) ||
		slices.ContainsFunc(cs.Covers, func(s string) bool { return c.InactiveRules[s] == "" })
}

// RecordPath returns the path of the record with the given ID, or "".
func (c *Corpus) RecordPath(id string) string {
	if r, ok := c.Records[id]; ok {
		return filepath.Join(c.Dir, "data", filepath.FromSlash(r.File))
	}
	return ""
}

// Load reads and validates the corpus in dir.
func Load(dir string) (*Corpus, error) {
	c := &Corpus{Dir: dir, Records: map[string]Record{}, KEV: map[string]bool{}}
	if err := readJSON(filepath.Join(dir, "corpus.json"), c, true); err != nil {
		return nil, err
	}
	if err := c.loadData(); err != nil {
		return nil, err
	}
	cases := filepath.Join(dir, "cases")
	ecos, err := os.ReadDir(cases)
	if err != nil {
		return nil, err
	}
	for _, eco := range ecos {
		entries, err := os.ReadDir(filepath.Join(cases, eco.Name()))
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			cs := &Case{ID: eco.Name() + "/" + e.Name(), Dir: filepath.Join(cases, eco.Name(), e.Name())}
			// A directory without case.json is an error, so that no case
			// can drop out unnoticed.
			if err := readJSON(filepath.Join(cs.Dir, "case.json"), cs, true); err != nil {
				return nil, err
			}
			c.Cases = append(c.Cases, cs)
		}
	}
	return c, c.validate()
}

func (c *Corpus) loadData() error {
	data := filepath.Join(c.Dir, "data")
	var src struct {
		Retrieved string   `json:"retrieved"`
		Records   []Record `json:"records"`
	}
	if err := readJSON(filepath.Join(data, "sources.json"), &src, true); err != nil {
		return err
	}
	for _, r := range src.Records {
		// Records of upstream have fields that are not needed here.
		var rec struct {
			ID       string   `json:"id"`
			Modified string   `json:"modified"`
			Aliases  []string `json:"aliases"`
			Affected []struct {
				Package struct{ Ecosystem, Name string }
				Ranges  []struct {
					Type   string
					Events []struct{ Fixed string }
				}
			} `json:"affected"`
		}
		if err := readJSON(filepath.Join(data, filepath.FromSlash(r.File)), &rec, false); err != nil {
			return err
		}
		if rec.ID+".json" != path.Base(r.File) || rec.Modified != r.Modified || r.URL == "" || r.Source == "" || r.License == "" {
			return fmt.Errorf("sources.json does not describe %s", r.File)
		}
		if _, dup := c.Records[rec.ID]; dup {
			return fmt.Errorf("record %s is listed twice", rec.ID)
		}
		r.aliases = append(rec.Aliases, rec.ID)
		for _, a := range rec.Affected {
			r.names = append(r.names, packageKey(a.Package.Ecosystem, a.Package.Name))
			for _, rg := range a.Ranges {
				for _, e := range rg.Events {
					if rg.Type != "GIT" && e.Fixed != "" {
						r.fixed = append(r.fixed, e.Fixed)
					}
				}
			}
		}
		if r.GitHub != nil {
			for _, v := range r.GitHub.Vulnerabilities {
				r.fixed = append(r.fixed, v.FirstPatched)
			}
		}
		c.Records[rec.ID] = r
	}
	files, err := filepath.Glob(filepath.Join(data, "osv", "*", "*.json"))
	if err != nil {
		return err
	}
	if len(files) != len(c.Records) {
		return fmt.Errorf("%d record files, but sources.json lists %d", len(files), len(c.Records))
	}
	var kev struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := readJSON(filepath.Join(data, "kev.json"), &kev, false); err != nil {
		return err
	}
	for _, v := range kev.Vulnerabilities {
		c.KEV[v.CVE] = v.Ransomware == "Known"
	}
	return readJSON(filepath.Join(data, "releases.json"), &c.Release, true)
}

// packageKey identifies a package of the corpus. No two packages in it
// differ only in case.
func packageKey(eco, name string) string { return eco + " " + strings.ToLower(name) }

var (
	idPattern   = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9.-]+$`)
	severities  = []string{"critical", "high", "medium", "low", "unknown"}
	actions     = []string{"fail", "warn", "ignore"}
	originTypes = []string{"generated", "edited", "reconstructed"}
)

func (c *Corpus) validate() error {
	var errs []error
	if c.SchemaVersion != SchemaVersion || c.Now.IsZero() {
		errs = append(errs, errors.New("corpus.json: schema_version must be 1 and now must be set"))
	}
	ids := map[string]bool{}
	for _, cs := range c.Cases {
		ids[cs.ID] = true
	}
	for _, cs := range c.Cases {
		for _, p := range c.problems(cs) {
			errs = append(errs, fmt.Errorf("%s: %s", cs.ID, p))
		}
		if cs.Counterpart != "" && !ids[cs.Counterpart] {
			errs = append(errs, fmt.Errorf("%s: counterpart %s does not exist", cs.ID, cs.Counterpart))
		}
	}
	for _, d := range c.KnownDivergences {
		if !ids[d.Case] || d.Reason == "" || d.Kind == "" {
			errs = append(errs, fmt.Errorf("known divergence of %q needs an existing case, a kind and a reason", d.Case))
		}
	}
	return errors.Join(errs...)
}

// problems checks one case, also against the data of the corpus. A record
// that nobody labelled is a problem: a finding from it could not be judged.
func (c *Corpus) problems(cs *Case) (out []string) {
	add := func(format string, args ...any) { out = append(out, fmt.Sprintf(format, args...)) }
	eco, known := Ecosystems[cs.Ecosystem]
	if !known || !idPattern.MatchString(cs.ID) || cs.Ecosystem != path.Dir(cs.ID) {
		add("ecosystem %q or the directory name is not valid", cs.Ecosystem)
	}
	if cs.SchemaVersion != SchemaVersion || cs.Description == "" || len(cs.Covers) == 0 || len(cs.References) == 0 ||
		cs.Kind != Positive && cs.Kind != Negative || !slices.Contains(originTypes, cs.Origin.Type) || cs.Origin.Detail == "" {
		add("schema_version, description, kind, covers, origin and references are required")
	}
	if st, err := os.Stat(cs.Project()); err != nil || !st.IsDir() {
		add("no project directory")
	}
	checkPolicy := func(what string, p *Policy) {
		if p != nil && (!slices.Contains(actions, p.Action) || len(p.Rules) == 0) {
			add("%s: policy is not valid", what)
		}
	}

	labels := map[string]bool{} // "package version record"
	pkgs := map[Package]bool{}
	for _, p := range cs.Packages {
		if pkgs[p] {
			add("%s %s is listed twice", p.Name, p.Version)
		}
		pkgs[p] = true
	}
	label := func(p Package, ids []string) {
		if !pkgs[p] || len(ids) == 0 {
			add("%s %s: no such package, or no ids", p.Name, p.Version)
		}
		for _, id := range ids {
			key := p.Name + " " + p.Version + " " + id
			if labels[key] {
				add("%s is labelled twice", key)
			}
			labels[key] = true
			if !slices.Contains(c.Records[id].names, packageKey(eco, p.Name)) {
				add("%s: the corpus has no record %s for the package", p.Name, id)
			}
		}
	}
	for _, v := range cs.Vulnerabilities {
		label(Package{v.Package, v.Version}, v.IDs)
		what := v.Package + " " + strings.Join(v.IDs, ",")
		checkPolicy(what, v.Policy)
		if v.Status == NotAffected {
			if v.FixedIn != "" || v.Severity != "" || v.Malicious || v.KEV != "" || v.Policy != nil {
				add("%s: only an affected version has details", what)
			}
			continue
		}
		if v.Status != Affected || !slices.Contains(severities, v.Severity) || v.Policy == nil {
			add("%s: status, severity or policy is not valid", what)
		}
		var fixed, aliases []string
		for _, id := range v.IDs {
			fixed = append(fixed, c.Records[id].fixed...)
			aliases = append(aliases, c.Records[id].aliases...)
		}
		if v.FixedIn != "" && !slices.Contains(fixed, v.FixedIn) {
			add("%s: no source names %s as fixed", what, v.FixedIn)
		}
		kev := ""
		for _, a := range aliases {
			if ransomware, ok := c.KEV[a]; ok && ransomware {
				kev = "ransomware"
			} else if ok && kev == "" {
				kev = "listed"
			}
		}
		if v.KEV != kev {
			add("%s: kev is %q, the catalog says %q", what, v.KEV, kev)
		}
		if v.Malicious != slices.ContainsFunc(v.IDs, func(s string) bool { return strings.HasPrefix(s, "MAL-") }) {
			add("%s: malicious does not agree with the records", what)
		}
	}
	for _, n := range cs.NotChecked {
		label(Package{n.Package, n.Version}, n.IDs)
	}
	for id, r := range c.Records {
		for p := range pkgs {
			if slices.Contains(r.names, packageKey(eco, p.Name)) && !labels[p.Name+" "+p.Version+" "+id] {
				add("%s %s has no label for %s", p.Name, p.Version, id)
			}
		}
	}
	for _, r := range cs.Rules {
		checkPolicy(r.Rule, r.Policy)
		if r.Rule == "" || r.Path == "" {
			add("a rule needs an ID and a path")
		}
		if _, err := os.Stat(filepath.Join(cs.Project(), filepath.FromSlash(r.Path))); err != nil {
			add("%s: %s does not exist", r.Rule, r.Path)
		}
	}
	slices.Sort(out)
	return out
}

func readJSON(name string, v any, strict bool) error {
	f, err := os.Open(name) // #nosec G304 -- files of the test corpus
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return err
	}
	if err := decodeJSON(data, v, strict); err != nil {
		return fmt.Errorf("%s: %w", filepath.ToSlash(name), err)
	}
	return nil
}

func decodeJSON(data []byte, v any, strict bool) error {
	if len(data) > maxFileSize {
		return errors.New("file is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the document")
	}
	return nil
}
