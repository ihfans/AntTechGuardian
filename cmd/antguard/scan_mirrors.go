// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"maps"
	"slices"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/engine/lockintegrity"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// scanMirror is one entry of public_mirrors. The report lists them all,
// because each one changes what the scan takes for a public package.
type scanMirror struct {
	Ecosystem string `json:"ecosystem"`
	URL       string `json:"url"`
	// Packages counts the package versions that a file obtains from it.
	Packages int `json:"packages"`
}

// packageSources judges where the packages of a scan come from. Only the
// configuration of antguard can declare a mirror.
func (a *app) packageSources(res *scanner.Result) (*lockintegrity.Sources, error) {
	mirrors, err := a.cfg.PublicMirrors.ByEcosystem()
	if err != nil {
		return nil, exitcode.New(domain.ReasonConfigInvalid, err)
	}
	return lockintegrity.NewSources(mirrors, res.Registries), nil
}

// newMirrorReport returns the declared mirrors, sorted by ecosystem.
func (a *app) newMirrorReport(res *scanner.Result, sources *lockintegrity.Sources) ([]scanMirror, error) {
	mirrors, err := a.cfg.PublicMirrors.ByEcosystem()
	if err != nil {
		return nil, exitcode.New(domain.ReasonConfigInvalid, err)
	}
	if len(mirrors) == 0 {
		return nil, nil
	}
	type key struct{ eco, url string }
	used := map[key]int{}
	for _, n := range res.Graph.Nodes() {
		seen := map[string]bool{}
		for i := range n.Package.Origins {
			if m := sources.Of(&n.Package, &n.Package.Origins[i]).Mirror; m != "" && !seen[m] {
				seen[m] = true
				used[key{string(n.Package.Ecosystem), m}]++
			}
		}
	}
	var out []scanMirror
	for _, eco := range slices.Sorted(maps.Keys(mirrors)) {
		for _, u := range mirrors[eco] {
			out = append(out, scanMirror{
				Ecosystem: string(eco), URL: u.String(), Packages: used[key{string(eco), u.String()}],
			})
		}
	}
	return out, nil
}

// mirrorFields are the lines about declared mirrors in the head of the text
// report.
func (a *app) mirrorFields(mirrors []scanMirror) []textField {
	var out []textField
	for _, m := range mirrors {
		key := "scan_mirror_value"
		if m.Packages == 0 {
			key = "scan_mirror_unused"
		}
		out = append(out, textField{a.loc.T("scan_label_mirror"), a.loc.T(key, map[string]any{
			"Ecosystem": m.Ecosystem, "URL": quoteASCII(m.URL), "Packages": m.Packages,
		})})
	}
	return out
}
