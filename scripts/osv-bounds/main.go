// SPDX-License-Identifier: AGPL-3.0-or-later

// Command osv-bounds compares how antguard and api.osv.dev read the advisories
// whose ranges have a bound that is not a valid version, such as "19.03.9" for
// a Go module or "2.6.0-NA" for a Python package.
//
//	go run ./scripts/osv-bounds -data DIR > result.tsv
//
// DIR holds the OSV exports as DIR/<ecosystem>/all.zip, downloaded from
// https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip.
// An ecosystem without a file is skipped and named on standard error.
//
// For every range with such a bound it asks both sides about versions on
// either side of each bound of the range and writes one line for each
// question. The questions are made from the numbers in the bound, not from the
// way antguard reads it, and need not be published versions. Different answers
// are for a person to explain: neither side is right by definition. The last
// column helps with that: it names the other records about the same
// vulnerability that the API reports for the version. The exit
// status is 1 when antguard says "not affected" and the API says "affected".
//
// -offline leaves the API out, to count the undecided answers of two builds.
package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/intelligence/osv"
	"github.com/ihfans/AntTechGuardian/internal/version"
	"github.com/ihfans/AntTechGuardian/internal/version/osvrange"
	"github.com/ihfans/AntTechGuardian/internal/version/semver"
)

const (
	endpoint  = "https://api.osv.dev/v1/querybatch"
	userAgent = "osv-bounds-check/1"
	batchSize = 200
	pause     = time.Second // between requests
	attempts  = 4
	maxBody   = 64 << 20
)

var ecosystems = []domain.Ecosystem{
	domain.EcosystemGo, domain.EcosystemNPM, domain.EcosystemPyPI,
	domain.EcosystemCratesIO, domain.EcosystemGitHubActions,
}

// question is one version of a package that one advisory is about.
type question struct {
	eco          domain.Ecosystem
	pkg, version string
	id           domain.AdvisoryID
	aliases      []domain.AdvisoryID
	bounds       string // the invalid bounds, for the reader
	antguard     osvrange.Status
	reason       osvrange.Reason
}

func main() {
	data := flag.String("data", "", "directory with <ecosystem>/all.zip")
	offline := flag.Bool("offline", false, "do not ask api.osv.dev")
	flag.Parse()
	if *data == "" || flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	missed, err := run(context.Background(), *data, *offline, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "osv-bounds:", err)
		os.Exit(2)
	}
	if missed > 0 {
		os.Exit(1)
	}
}

func run(ctx context.Context, data string, offline bool, out, log io.Writer) (missed int, err error) {
	var questions []question
	for _, eco := range ecosystems {
		path := filepath.Join(data, string(eco), "all.zip")
		qs, bounds, err := readExport(path, eco)
		if errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintf(log, "%s: skipped, no %s\n", eco, path)
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("%s: %w", path, err)
		}
		fmt.Fprintf(log, "%s: %d invalid bounds, %d questions\n", eco, bounds, len(qs))
		questions = append(questions, qs...)
	}
	api := map[string]map[string]bool{}
	if !offline {
		if api, err = ask(ctx, questions, log); err != nil {
			return 0, err
		}
	}
	counts := map[string]int{}
	fmt.Fprintln(out, "ecosystem\tadvisory\tpackage\tinvalid bounds\tversion\tantguard\treason\tapi.osv.dev\tapi.osv.dev by alias")
	for _, q := range questions {
		answer, twins := "not asked", ""
		if !offline {
			for _, id := range q.aliases {
				if api[q.key()][string(id)] {
					twins = strings.TrimSpace(twins + " " + string(id))
				}
			}
			answer = "not-affected"
			if api[q.key()][string(q.id)] {
				answer = "affected"
			}
		}
		if q.antguard == osvrange.NotAffected && answer == "affected" {
			missed++
		}
		counts[fmt.Sprintf("%s: antguard %s, api.osv.dev %s", q.eco, q.antguard, answer)]++
		fmt.Fprintln(out, strings.Join([]string{string(q.eco), string(q.id), q.pkg, q.bounds, q.version,
			q.antguard.String(), string(q.reason), answer, twins}, "\t"))
	}
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		fmt.Fprintf(log, "%5d  %s\n", counts[k], k)
	}
	return missed, nil
}

// readExport returns the questions about the records of one export, and the
// number of invalid bounds in them.
func readExport(path string, eco domain.Ecosystem) ([]question, int, error) {
	z, err := zip.OpenReader(path)
	if err != nil {
		return nil, 0, err
	}
	defer z.Close()
	var out []question
	bounds := 0
	for _, f := range z.File {
		raw, err := readFile(f)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", f.Name, err)
		}
		n, err := osv.Normalize(raw, osv.Provenance{FetchedAt: time.Now()})
		if err != nil {
			return nil, 0, fmt.Errorf("%s: %w", f.Name, err)
		}
		if n.Advisory.IsWithdrawn() {
			continue
		}
		qs, invalid := questionsFor(n.Advisory, eco)
		out = append(out, qs...)
		bounds += invalid
	}
	slices.SortStableFunc(out, func(a, b question) int {
		return cmp.Or(strings.Compare(a.pkg, b.pkg), strings.Compare(string(a.id), string(b.id)))
	})
	return out, bounds, nil
}

func readFile(f *zip.File) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, osv.MaxRecordSize+1))
}

// questionsFor returns what to ask about the packages of adv that have an
// invalid bound, and the number of these bounds.
func questionsFor(adv *domain.Advisory, eco domain.Ecosystem) ([]question, int) {
	comparator, err := version.ForEcosystem(eco)
	if err != nil {
		return nil, 0
	}
	invalid := map[string][]string{}  // package -> invalid bounds
	versions := map[string][]string{} // package -> versions to ask about
	total := 0
	for _, af := range adv.Affected {
		if af.Ecosystem != eco {
			continue
		}
		for _, r := range af.Ranges {
			var bad, near []string
			for _, e := range r.Events {
				b := e.Introduced + e.Fixed + e.LastAffected
				if r.Type == domain.RangeGit || b == "" || b == "0" && e.Introduced != "" {
					continue
				}
				if !valid(comparator, eco, r.Type, b) {
					bad = append(bad, b)
				}
				near = append(near, around(eco, b)...)
			}
			if len(bad) > 0 {
				total += len(bad)
				invalid[af.Name] = append(invalid[af.Name], bad...)
				versions[af.Name] = append(versions[af.Name], near...)
			}
		}
	}
	var out []question
	for _, name := range slices.Sorted(maps.Keys(invalid)) {
		vs := versions[name]
		slices.Sort(vs)
		for _, v := range slices.Compact(vs) {
			if _, err := comparator.Compare(v, v); err != nil {
				continue // never an installed version
			}
			status, reason := evaluate(adv, eco, name, v)
			out = append(out, question{eco: eco, pkg: name, version: v, id: adv.ID, aliases: adv.Aliases,
				bounds: strings.Join(invalid[name], " "), antguard: status, reason: reason})
		}
	}
	return out, total
}

func valid(c domain.VersionComparator, eco domain.Ecosystem, t domain.RangeType, b string) bool {
	if _, err := c.Compare(b, b); err != nil {
		return false
	}
	if t == domain.RangeSemver && eco != domain.EcosystemGitHubActions {
		_, err := semver.Parse(strings.TrimPrefix(b, "v"))
		return err == nil
	}
	return true
}

// evaluate combines the entries of adv about one package.
func evaluate(adv *domain.Advisory, eco domain.Ecosystem, name, v string) (osvrange.Status, osvrange.Reason) {
	status, reason := osvrange.NotAffected, osvrange.ReasonOutsideRanges
	for _, af := range adv.Affected {
		if af.Ecosystem != eco || af.Name != name {
			continue
		}
		switch r := osvrange.Evaluate(af, v); r.Status {
		case osvrange.Affected:
			return r.Status, r.Reason
		case osvrange.NotEvaluable:
			status, reason = r.Status, r.Reason
		}
	}
	return status, reason
}

var leadingNumbers = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)*)`)

// around returns versions near the release that b starts with.
func around(eco domain.Ecosystem, b string) []string {
	m := leadingNumbers.FindStringSubmatch(b)
	if m == nil {
		return nil
	}
	var n [3]uint64
	for i, p := range strings.Split(m[1], ".") {
		if i == len(n) {
			break
		}
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil
		}
		n[i] = v
	}
	release := func(a, b, c uint64) string { return fmt.Sprintf("%d.%d.%d", a, b, c) }
	a, minor, c := n[0], n[1], n[2]
	base := release(a, minor, c)
	out := []string{"0.0.1", base, release(a, minor, c+1), release(a, minor, c+7),
		release(a, minor+1, 0), release(a, minor+3, 2), release(a+1, 0, 0), release(a+4, 1, 0)}
	if c > 0 {
		out = append(out, release(a, minor, c-1), release(a, minor, 0))
	}
	if minor > 0 {
		out = append(out, release(a, minor-1, 0), release(a, minor-1, 9))
	}
	if a > 0 {
		out = append(out, release(a-1, 0, 0), release(a-1, 99, 0))
	}
	switch eco {
	case domain.EcosystemPyPI:
		return append(out, base+"a1", base+"rc1", base+".post1", base+"+cu124", base+".1")
	case domain.EcosystemGo:
		out = append(out, "0.0.0-20210226181244-39e0b9a8e88d")
	}
	return append(out, base+"-alpha.1", base+"-rc.1", base+"-rc.9")
}

// key identifies what the API is asked; several advisories share one answer.
func (q question) key() string { return string(q.eco) + "\x00" + q.pkg + "\x00" + q.version }

type apiQuery struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

// ask returns the advisories that the API names for each key.
func ask(ctx context.Context, questions []question, log io.Writer) (map[string]map[string]bool, error) {
	type pending struct {
		key   string
		query apiQuery
	}
	var todo []pending
	out := map[string]map[string]bool{}
	for _, q := range questions {
		if out[q.key()] != nil {
			continue
		}
		out[q.key()] = map[string]bool{}
		p := pending{key: q.key()}
		p.query.Package.Ecosystem, p.query.Package.Name, p.query.Version = string(q.eco), q.pkg, q.version
		todo = append(todo, p)
	}
	fmt.Fprintf(log, "asking api.osv.dev about %d package versions\n", len(todo))
	client := &http.Client{Timeout: time.Minute}
	requests := 0
	for len(todo) > 0 {
		batch := todo[:min(batchSize, len(todo))]
		todo = todo[len(batch):]
		var body struct {
			Queries []apiQuery `json:"queries"`
		}
		for _, p := range batch {
			body.Queries = append(body.Queries, p.query)
		}
		var answer struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				NextPageToken string `json:"next_page_token"`
			} `json:"results"`
		}
		if err := post(ctx, client, body, &answer); err != nil {
			return nil, err
		}
		requests++
		if len(answer.Results) != len(batch) {
			return nil, fmt.Errorf("%d results for %d queries", len(answer.Results), len(batch))
		}
		for i, r := range answer.Results {
			for _, v := range r.Vulns {
				out[batch[i].key][v.ID] = true
			}
			if r.NextPageToken != "" {
				next := batch[i]
				next.query.PageToken = r.NextPageToken
				todo = append(todo, next)
			}
		}
	}
	fmt.Fprintf(log, "%d requests\n", requests)
	return out, nil
}

// post sends one request and waits afterwards. It tries again, more slowly,
// when the server is busy.
func post(ctx context.Context, client *http.Client, body, answer any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	for try := 1; ; try++ {
		status, data, err := send(ctx, client, raw)
		time.Sleep(pause)
		switch {
		case err == nil && status == http.StatusOK:
			return json.Unmarshal(data, answer)
		case err == nil && status != http.StatusTooManyRequests && status < http.StatusInternalServerError:
			return fmt.Errorf("api.osv.dev: status %d: %.200s", status, data)
		case try == attempts:
			return fmt.Errorf("api.osv.dev: no answer after %d attempts: status %d, %w", attempts, status, err)
		}
		time.Sleep(time.Duration(try*try) * 5 * time.Second)
	}
}

func send(ctx context.Context, client *http.Client, raw []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, data, err
}
