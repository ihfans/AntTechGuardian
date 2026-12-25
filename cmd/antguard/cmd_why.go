// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"
	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/i18n"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// whyMaxPaths bounds the dependency paths listed per package.
const whyMaxPaths = 10

// maxPackageQuery bounds the length of the package argument.
const maxPackageQuery = 4096

// Answers of "antguard why".
const (
	// whyFound: the package is in the dependency graph.
	whyFound = "found"
	// whyOtherVersions: the package is there, but not in the version asked
	// for.
	whyOtherVersions = "other_versions"
	// whyDeclaredOnly: the package is declared without a version that the
	// files determine.
	whyDeclaredOnly = "declared_only"
	// whyNotFound: no scanned file names the package.
	whyNotFound = "not_found"
)

func registerWhyCmd(a *app, root *cobra.Command) {
	var output string
	cmd := &cobra.Command{
		Use:   "why <package> [path]",
		Short: a.loc.T("why_short"),
		Long:  a.loc.T("why_long"),
		Example: "  antguard why lodash\n  antguard why @babel/core@7.24.0 ./project\n" +
			"  antguard why pkg:pypi/requests --output json",
		Args: a.lookupArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.checkOutput(cmd.CommandPath(), output); err != nil {
				return err
			}
			q, err := parsePackageQuery(args[0])
			if err != nil {
				return newUsageError(cmd.CommandPath(), a.loc.T("why_err_package", map[string]any{
					"Value": prose(args[0]), "Error": prose(a.loc.Err(err)),
				}))
			}
			return a.runWhy(cmd.Context(), cmd.OutOrStdout(), cmd.CommandPath(), q, lookupTarget(args), output)
		},
	}
	a.addOutputFlag(cmd, &output)
	root.AddCommand(cmd)
}

// packageQuery is the package argument of "antguard why".
type packageQuery struct {
	Input string `json:"input"`
	// Ecosystem is set when the argument is a Package URL.
	Ecosystem string `json:"ecosystem,omitempty"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
}

// parsePackageQuery reads a name, name@version or a Package URL. The
// qualifiers and subpath of a Package URL are ignored.
func parsePackageQuery(s string) (packageQuery, error) {
	s = strings.TrimSpace(s)
	q := packageQuery{Input: s, Name: s}
	if len(s) > maxPackageQuery {
		return q, i18n.NewError("why_err_package_long", map[string]any{"Max": maxPackageQuery})
	}
	if len(s) >= 4 && strings.EqualFold(s[:4], "pkg:") {
		p, err := domain.ParsePURL(s)
		if err != nil {
			return q, i18n.NewError("why_err_package_purl")
		}
		eco, ok := domain.EcosystemForPURLType(p.Type)
		if !ok {
			return q, i18n.NewError("why_err_package_type", map[string]any{"Type": fmt.Sprintf("%q", p.Type)})
		}
		q.Ecosystem, q.Name, q.Version = string(eco), purlName(&p), p.Version
		return q, nil
	}
	// An "@" at the start belongs to an npm scope.
	if i := strings.LastIndexByte(s, '@'); i > 0 {
		q.Name, q.Version = s[:i], s[i+1:]
		if q.Version == "" {
			return q, i18n.NewError("why_err_package_version")
		}
	}
	if q.Name == "" || q.Name == "@" {
		return q, i18n.NewError("why_err_package_name")
	}
	return q, nil
}

// purlName is the package name as a Package URL spells it.
func purlName(p *packageurl.PackageURL) string {
	if p.Namespace == "" {
		return p.Name
	}
	return p.Namespace + "/" + p.Name
}

// matches reports whether the query names p, whatever its version. A name
// is compared as the ecosystem of p compares names. A Package URL is
// compared with the Package URL of p, because its normalization can change
// the spelling of a name.
func (q packageQuery) matches(p *domain.Package) bool {
	name := p.Name
	if q.Ecosystem != "" {
		if q.Ecosystem != string(p.Ecosystem) {
			return false
		}
		name = purlName(&p.PURL)
	}
	return domain.PackageNameKey(p.Ecosystem, name) == domain.PackageNameKey(p.Ecosystem, q.Name)
}

func (q packageQuery) matchesRequirement(r *domain.Requirement) bool {
	if q.Ecosystem != "" && q.Ecosystem != string(r.Ecosystem) {
		return false
	}
	return r.Name != "" && domain.PackageNameKey(r.Ecosystem, r.Name) == domain.PackageNameKey(r.Ecosystem, q.Name)
}

// whyReport is the JSON form of "antguard why". The
// published schema in api/ describes every field; a change here needs the
// same change there.
type whyReport struct {
	Tool   scanTool     `json:"tool"`
	Target string       `json:"target"`
	Query  packageQuery `json:"query"`
	// ConfigWarnings are as in the scan report.
	ConfigWarnings []configWarning `json:"config_warnings,omitempty"`
	// Status is found, other_versions, declared_only or not_found.
	Status string `json:"status"`
	// Packages are the versions that match the query.
	Packages []whyPackage `json:"packages"`
	// OtherVersions are the package URLs of the versions present when the
	// query asks for another one.
	OtherVersions []string `json:"other_versions"`
	// Declared lists declarations of the package that determine no version.
	Declared []scanUnresolved `json:"declared"`
	// Unnamed counts declared dependencies without a name (for example a
	// bare local path or URL), any of which could be the package.
	Unnamed     int                  `json:"unnamed_dependencies"`
	Coverage    lookupCoverage       `json:"coverage"`
	Exit        exitcode.Summary     `json:"exit"`
	Attribution attribution.Metadata `json:"attribution"`
}

type whyPackage struct {
	scanPackage
	// Depth is the length of the shortest path, 0 when none is recorded.
	Depth int `json:"depth"`
	// Unresolved is true when Version is a declaration, not an installed
	// version.
	Unresolved bool          `json:"unresolved"`
	Locations  []whyLocation `json:"locations"`
	lookupPaths
	key string
}

// whyLocation is a file that contains a package.
type whyLocation struct {
	scanLocation
	// Relationship is that of the package in this file; the one of the
	// package is for the whole project. Absent when the file does not say.
	Relationship string `json:"relationship,omitempty"`
}

func (a *app) runWhy(ctx context.Context, w io.Writer, cmdPath string, q packageQuery, target, output string) error {
	progress := a.startProgress(ctx)
	defer a.status.Stop() // Before any error is printed.
	res, err := a.scanTarget(ctx, cmdPath, target, scanner.Options{Progress: &progress.files})
	if err != nil {
		return err
	}
	now := time.Now()
	reasons := res.ExitReasons(now)
	var exit exitcode.Result
	exit.AddExitReasons(reasons)
	base := newScanReport(target, res, &exit, nil, now)
	rep := whyReport{
		Tool: base.Tool, Target: target, ConfigWarnings: a.configWarnings(), Query: q,
		Packages: []whyPackage{}, OtherVersions: []string{}, Declared: []scanUnresolved{},
		Coverage: newLookupCoverage(&base), Exit: base.Exit, Attribution: base.Attribution,
	}
	for _, n := range res.Graph.Nodes() {
		if !q.matches(&n.Package) {
			continue
		}
		if q.Version != "" && n.Package.Version != q.Version {
			rep.OtherVersions = append(rep.OtherVersions, n.Key)
			continue
		}
		p := whyPackage{
			scanPackage: packageJSON(&n.Package), Depth: n.Depth, Unresolved: n.Package.Unresolved,
			Locations: []whyLocation{}, lookupPaths: newLookupPaths(res.Graph, n.Key, whyMaxPaths), key: n.Key,
		}
		for _, l := range n.Package.Locations {
			p.Locations = append(p.Locations, whyLocation{
				scanLocation: scanLocation{Path: l.Path, Line: l.Line}, Relationship: string(res.Graph.FileRelationship(n.Key, l.Path)),
			})
		}
		rep.Packages = append(rep.Packages, p)
	}
	// base.Unresolved has one entry per unresolved requirement, in order.
	for i, r := range res.Unresolved() {
		switch {
		case q.matchesRequirement(&r):
			rep.Declared = append(rep.Declared, base.Unresolved[i])
		case r.Name == "" && (q.Ecosystem == "" || q.Ecosystem == string(r.Ecosystem)):
			rep.Unnamed++
		}
	}
	switch {
	case len(rep.Packages) > 0:
		rep.Status = whyFound
	case len(rep.OtherVersions) > 0:
		rep.Status = whyOtherVersions
	case len(rep.Declared) > 0:
		rep.Status = whyDeclaredOnly
	default:
		rep.Status = whyNotFound
	}

	a.status.Stop() // The report may go to the same terminal.
	if output == outputJSON {
		rep.Target = a.reportTarget(target)
		err = writeSafeJSON(w, rep)
	} else {
		err = a.writeWhyText(w, &rep, res)
	}
	if err != nil {
		return err
	}
	return a.lookupError(reasons)
}

func (a *app) writeWhyText(w io.Writer, rep *whyReport, res *scanner.Result) error {
	var b strings.Builder
	name := prose(rep.Query.Input)
	b.WriteString(a.loc.T("why_title", map[string]any{"Package": name}) + "\n\n")
	writeFields(&b, "", []textField{
		{a.loc.T("scan_label_target"), quote(rep.Target)},
		a.coverageField(rep.Coverage),
	})

	n := a.listLimit(len(rep.Packages))
	for i := range rep.Packages[:n] {
		p := &rep.Packages[i]
		fmt.Fprintf(&b, "\n%s %s (%s)\n", quote(p.Name), quote(p.Version), p.Ecosystem)
		if p.Unresolved {
			b.WriteString("  " + a.warn(a.loc.T("why_unresolved")) + "\n")
		}
		files := make([]string, 0, len(p.Locations))
		perFile := slices.ContainsFunc(p.Locations, func(l whyLocation) bool { return l.Relationship != p.Relationship })
		for _, l := range p.Locations {
			text := location(l.Path, l.Line)
			if perFile {
				text += " (" + a.loc.T(relationshipKeys[domain.Relationship(l.Relationship)]) + ")"
			}
			files = append(files, text)
		}
		shown := a.listLimit(len(files))
		text := strings.Join(files[:shown], ", ")
		if rest := len(files) - shown; rest > 0 {
			text += " " + a.loc.T("scan_gaps_more", map[string]any{"Count": rest})
		}
		writeFields(&b, "  ", []textField{
			{a.loc.T("lookup_label_purl"), quote(p.PURL)},
			{a.loc.T("lookup_label_relationship"), a.relationshipText(domain.Relationship(p.Relationship), domain.Scope(p.Scope), p.Depth)},
			{a.loc.T("lookup_label_files"), text},
		})
		a.writePaths(&b, "  ", res.Graph, rep.Target, p.lookupPaths)
	}
	a.writeMore(&b, "", len(rep.Packages)-n)

	if len(rep.OtherVersions) > 0 {
		b.WriteString("\n" + a.loc.T("why_other_versions_heading") + "\n")
		n := a.listLimit(len(rep.OtherVersions))
		for _, p := range rep.OtherVersions[:n] {
			b.WriteString("  " + quote(p) + "\n")
		}
		a.writeMore(&b, "  ", len(rep.OtherVersions)-n)
	}
	if len(rep.Declared) > 0 {
		b.WriteString("\n" + a.loc.T("why_declared_heading") + "\n")
		n := a.listLimit(len(rep.Declared))
		for _, d := range rep.Declared[:n] {
			what := strings.Join(slices.DeleteFunc([]string{d.Name, d.Specifier, d.Source}, func(s string) bool { return s == "" }), " ")
			fmt.Fprintf(&b, "  %s (%s) %s\n", quote(what), d.Ecosystem, location(d.Path, d.Line))
		}
		a.writeMore(&b, "  ", len(rep.Declared)-n)
	}
	a.writeGaps(&b, rep.Coverage)

	b.WriteString("\n")
	data := map[string]any{"Package": name, "Count": len(rep.Packages)}
	switch {
	case rep.Coverage.Files == 0:
		b.WriteString(a.warn(a.loc.T("lookup_nothing_scanned")) + "\n")
	case rep.Status == whyFound:
		b.WriteString(a.loc.T("why_result_found", data) + "\n")
	case rep.Status == whyOtherVersions:
		b.WriteString(a.loc.T("why_result_other_versions", data) + "\n")
	case rep.Status == whyDeclaredOnly:
		b.WriteString(a.loc.T("why_result_declared", data) + "\n")
	default:
		b.WriteString(a.loc.T("why_result_not_found", data) + "\n")
	}
	if rep.Unnamed > 0 && rep.Status != whyFound {
		b.WriteString(a.warn(a.loc.T("lookup_unnamed", map[string]any{"Count": rep.Unnamed})) + "\n")
	}
	a.writeExcludedNote(&b, rep.Coverage)
	if len(rep.Exit.Reasons) > 0 {
		b.WriteString(a.warn(a.loc.T("lookup_incomplete_coverage")) + "\n")
	}
	return a.finishText(w, &b)
}
