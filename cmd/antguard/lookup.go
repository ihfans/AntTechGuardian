// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/ihfans/AntTechGuardian/internal/config"
	"github.com/ihfans/AntTechGuardian/internal/console"
	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/exitcode"
	"github.com/ihfans/AntTechGuardian/internal/reporting/attribution"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

// This file holds what "antguard explain" and "antguard why" share: both
// scan the project and answer a question about it.

const (
	// maxProse bounds advisory prose, such as a summary, in text output.
	maxProse = 400
	// pathCountBudget bounds the graph steps spent on counting dependency
	// paths, whose number can be exponential in the size of the graph.
	pathCountBudget = 200_000
)

// lookupArgs accepts one required argument, the subject of the question,
// and an optional project path.
func (a *app) lookupArgs(cmd *cobra.Command, args []string) error {
	switch {
	case len(args) == 0 || strings.TrimSpace(args[0]) == "":
		return newUsageError(cmd.CommandPath(), a.loc.T("lookup_err_missing_arg", map[string]any{"Command": cmd.UseLine()}))
	case len(args) > 2:
		return newUsageError(cmd.CommandPath(), a.loc.T("lookup_err_too_many_args", map[string]any{
			"Command": cmd.CommandPath(), "Args": quote(strings.Join(args[2:], " ")),
		}))
	}
	return nil
}

// addOutputFlag adds --output with its completion.
func (a *app) addOutputFlag(cmd *cobra.Command, output *string) {
	cmd.Flags().StringVarP(output, "output", "o", outputText, a.loc.T("scan_flag_output"))
	_ = cmd.RegisterFlagCompletionFunc("output", cobra.FixedCompletions(
		[]cobra.Completion{outputText, outputJSON}, cobra.ShellCompDirectiveNoFileComp))
}

// lookupTarget returns the project path argument, by default the current
// directory.
func lookupTarget(args []string) string {
	if len(args) == 2 {
		return args[1]
	}
	return "."
}

// lookupCoverage is the coverage part of an explain or why report: only
// the gaps, since the question is about one advisory or package.
type lookupCoverage struct {
	Complete bool          `json:"complete"`
	Files    int           `json:"files"`
	Scanned  int           `json:"scanned"`
	Gaps     []scanFile    `json:"gaps"`
	Skipped  []scanSkipped `json:"skipped"`
	// Exclusions are as in the scan report.
	Exclusions []scanExclusion `json:"exclusions,omitempty"`
}

func newLookupCoverage(rep *scanReport) lookupCoverage {
	c := lookupCoverage{
		Complete: rep.Coverage.Complete, Files: rep.Summary.Files, Scanned: rep.Summary.Scanned,
		Gaps: []scanFile{}, Skipped: []scanSkipped{}, Exclusions: rep.Exclusions,
	}
	for _, f := range rep.Coverage.Files {
		if f.Status != string(domain.FileScanned) {
			c.Gaps = append(c.Gaps, f)
		}
	}
	for _, s := range rep.Skipped {
		if s.Incomplete {
			c.Skipped = append(c.Skipped, s)
		}
	}
	return c
}

// coverageField is the "Coverage" line of the text header.
func (a *app) coverageField(c lookupCoverage) textField {
	value := a.loc.T("scan_coverage_complete")
	switch {
	case c.Files == 0:
		value = a.loc.T("lookup_coverage_nothing")
	case !c.Complete:
		value = a.loc.T("scan_coverage_incomplete", map[string]any{"Gaps": len(c.Gaps) + len(c.Skipped)})
	}
	gaps := len(c.Gaps) + len(c.Skipped)
	value = a.exclusionCoverage(value, c.Exclusions, countExcluded(c.Exclusions), gaps > 0 || c.Files == 0)
	return textField{a.loc.T("scan_label_coverage"), value}
}

// writeExcludedNote qualifies the closing line of an explain or why report.
func (a *app) writeExcludedNote(b *strings.Builder, c lookupCoverage) {
	if exclusionsApplied(c.Exclusions) {
		b.WriteString(a.warn(a.loc.T("exclude_result", map[string]any{"Count": countExcluded(c.Exclusions)})) + "\n")
	}
}

// writeGaps lists the files that were not read, which may hold more of the
// answer.
func (a *app) writeGaps(b *strings.Builder, c lookupCoverage) {
	a.writeExclusionsText(b, c.Exclusions)
	var lines []string
	for _, f := range c.Gaps {
		status := a.loc.T("scan_status_parse_error")
		if f.Status == string(domain.FileUnsupported) {
			status = a.loc.T("scan_status_unsupported")
		}
		lines = append(lines, fmt.Sprintf("  %-13s %s", status, quote(f.Path)))
	}
	for _, s := range c.Skipped {
		lines = append(lines, fmt.Sprintf("  %-13s %s", a.loc.T("scan_status_skipped"), quote(s.Path)))
	}
	if len(lines) == 0 {
		return
	}
	b.WriteString("\n" + a.loc.T("lookup_gaps_heading") + "\n")
	n := a.listLimit(len(lines))
	b.WriteString(strings.Join(lines[:n], "\n") + "\n")
	a.writeMore(b, "  ", len(lines)-n)
}

// listLimit is how many of n items the text output lists.
func (a *app) listLimit(n int) int {
	if a.cfg.LogLevel == config.LogInfo || a.cfg.LogLevel == config.LogDebug {
		return n
	}
	return min(n, maxListedGaps)
}

func (a *app) writeMore(b *strings.Builder, indent string, rest int) {
	if rest > 0 {
		b.WriteString(indent + a.loc.T("scan_gaps_more", map[string]any{"Count": rest}) + "\n")
	}
}

type textField struct{ label, value string }

// writeFields writes aligned "label : value" lines.
func writeFields(b *strings.Builder, indent string, fields []textField) {
	width := 0
	for _, f := range fields {
		width = max(width, utf8.RuneCountInString(f.label))
	}
	for _, f := range fields {
		b.WriteString(indent + f.label + strings.Repeat(" ", width-utf8.RuneCountInString(f.label)) + " : " + f.value + "\n")
	}
}

// lookupPaths is a bounded view of the dependency paths of a package.
type lookupPaths struct {
	// Paths lists package URLs from a direct dependency to the package.
	Paths [][]string `json:"paths"`
	// PathsTotal is the number of paths. When PathsTotalExact is false
	// there are too many to count and it is a lower bound.
	PathsTotal      int  `json:"paths_total"`
	PathsTotalExact bool `json:"paths_total_exact"`
}

func newLookupPaths(g *graph.Graph, key string, limit int) lookupPaths {
	lp := lookupPaths{Paths: g.Paths(key, limit)}
	if lp.Paths == nil {
		lp.Paths = [][]string{}
	}
	lp.PathsTotal, lp.PathsTotalExact = countPaths(g, key, pathCountBudget)
	lp.PathsTotal = max(lp.PathsTotal, len(lp.Paths))
	return lp
}

// countPaths counts the paths without repeated packages from a direct
// dependency to key. It walks at most budget steps; exact is false when
// that was not enough and the count is a lower bound.
func countPaths(g *graph.Graph, key string, budget int) (count int, exact bool) {
	roots := map[string]bool{}
	for _, r := range g.Roots() {
		roots[r] = true
	}
	parents := map[string][]string{}
	onPath := map[string]bool{}
	exact = true
	var walk func(k string)
	walk = func(k string) {
		if budget <= 0 {
			exact = false
			return
		}
		budget--
		if roots[k] {
			count++
		}
		ps, ok := parents[k]
		if !ok {
			for _, p := range g.Dependents(k) {
				// A package that no root reaches is on no path.
				if _, reachable := g.Depth(p); reachable {
					ps = append(ps, p)
				}
			}
			parents[k] = ps
		}
		onPath[k] = true
		for _, p := range ps {
			if !onPath[p] {
				walk(p)
			}
		}
		delete(onPath, k)
	}
	walk(key)
	return count, exact
}

// pathNode is one package in the tree that merges several paths.
type pathNode struct {
	key      string
	children []*pathNode
}

func mergePaths(paths [][]string) *pathNode {
	root := &pathNode{}
	for _, p := range paths {
		cur := root
		for _, key := range p {
			var next *pathNode
			for _, c := range cur.children {
				if c.key == key {
					next = c
				}
			}
			if next == nil {
				next = &pathNode{key: key}
				cur.children = append(cur.children, next)
			}
			cur = next
		}
	}
	return root
}

// writePaths prints the dependency paths as a tree below the project.
func (a *app) writePaths(b *strings.Builder, indent string, g *graph.Graph, target string, lp lookupPaths) {
	if len(lp.Paths) == 0 {
		b.WriteString(indent + a.loc.T("lookup_paths_heading_none") + "\n")
		b.WriteString(indent + "  " + a.loc.T("lookup_paths_none") + "\n")
		return
	}
	data := map[string]any{"Shown": len(lp.Paths), "Total": lp.PathsTotal, "Left": lp.PathsTotal - len(lp.Paths)}
	if lp.PathsTotalExact {
		b.WriteString(indent + a.loc.T("lookup_paths_heading", data) + "\n")
	} else {
		b.WriteString(indent + a.loc.T("lookup_paths_heading_min", data) + "\n")
	}
	b.WriteString(indent + "  " + a.loc.T("lookup_tree_root", map[string]any{"Target": quote(target)}) + "\n")
	var walk func(n *pathNode, prefix string, depth int)
	walk = func(n *pathNode, prefix string, depth int) {
		for i, c := range n.children {
			branch, next := "├─ ", "│  "
			if i == len(n.children)-1 {
				branch, next = "└─ ", "   "
			}
			b.WriteString(prefix + branch + a.pathNodeText(g, c.key, depth) + "\n")
			walk(c, prefix+next, depth+1)
		}
	}
	walk(mergePaths(lp.Paths), indent+"  ", 1)
	if left := lp.PathsTotal - len(lp.Paths); left > 0 {
		key := a.loc.T("lookup_paths_left", data)
		if !lp.PathsTotalExact {
			key = a.loc.T("lookup_paths_left_min", data)
		}
		b.WriteString(indent + "  " + key + "\n")
	}
}

// pathNodeText describes a package at a depth of a path. The first package
// of a path is a direct dependency, every other one is transitive there.
func (a *app) pathNodeText(g *graph.Graph, key string, depth int) string {
	n, ok := g.Node(key)
	if !ok {
		return quote(key)
	}
	data := map[string]any{
		"Package": quote(n.Package.Name + "@" + n.Package.Version),
		"Scope":   a.scopeText(n.Package.Scope), "Depth": depth,
	}
	if depth == 1 {
		return a.loc.T("lookup_tree_direct", data)
	}
	return a.loc.T("lookup_tree_transitive", data)
}

var (
	scopeKeys = map[domain.Scope]string{
		domain.ScopeProd: "lookup_scope_prod", domain.ScopeDev: "lookup_scope_dev",
		domain.ScopeOptional: "lookup_scope_optional", domain.ScopePeer: "lookup_scope_peer",
		domain.ScopeUnknown: "lookup_scope_unknown",
	}
	relationshipKeys = map[domain.Relationship]string{
		domain.RelationshipDirect:     "lookup_rel_direct",
		domain.RelationshipTransitive: "lookup_rel_transitive",
		domain.RelationshipUnknown:    "lookup_rel_unknown",
	}
)

func (a *app) scopeText(s domain.Scope) string { return a.loc.T(scopeKeys[s]) }

// relationshipText says how the project uses a package.
func (a *app) relationshipText(rel domain.Relationship, scope domain.Scope, depth int) string {
	text := a.loc.T(relationshipKeys[rel]) + ", " + a.loc.T("lookup_scope", map[string]any{"Scope": a.scopeText(scope)})
	if depth > 0 {
		text += ", " + a.loc.T("lookup_depth", map[string]any{"Depth": depth})
	}
	return text
}

// inFileText says how the file of a finding uses its package, for the end of
// the line that names the file; empty when the file does not say.
func (a *app) inFileText(f *scanFinding) string {
	if f.Relationship == "" {
		return ""
	}
	return " (" + a.loc.T(relationshipKeys[domain.Relationship(f.Relationship)]) + ")"
}

// finishText appends the attribution and writes the report.
func (a *app) finishText(w io.Writer, b *strings.Builder) error {
	if a.cfg.LogLevel != config.LogError {
		b.WriteString("\n" + attribution.Terminal() + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// lookupError returns the error that carries the exit code of an answer
// that is not complete, or nil. The reasons must be sorted.
func (a *app) lookupError(reasons []domain.ExitReason) error {
	if len(reasons) == 0 {
		return nil
	}
	var codes []string
	for _, r := range reasons {
		if c := string(r.Code); len(codes) == 0 || codes[len(codes)-1] != c {
			codes = append(codes, c)
		}
	}
	return exitcode.New(reasons[0].Code, fmt.Errorf("%s", a.loc.T("lookup_err_incomplete", map[string]any{
		"Code": int(reasons[0].Code.ExitCode()), "Reasons": strings.Join(codes, ", "),
	})))
}

// warn colors a line that qualifies the answer.
func (a *app) warn(s string) string {
	if a.colorOut {
		return console.Yellow(s)
	}
	return s
}

func location(path string, line int) string {
	if line > 0 {
		path += ":" + strconv.Itoa(line)
	}
	return quote(path)
}

// prose prepares untrusted running text, such as an advisory summary, for
// the terminal: it becomes one line of bounded length, and every character
// that is not printable (control characters, ANSI escapes, bidirectional
// controls, zero-width characters) is shown as an escape such as \u202e
// instead of being interpreted. Unlike [quote] it keeps ordinary text
// readable when a single character is unusual.
func prose(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); n++ {
		if n == maxProse {
			b.WriteString("...")
			break
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			b.WriteString(escapeRune(r))
		}
		i += size
	}
	return b.String()
}

// escapeRune returns the JSON escape of r.
func escapeRune(r rune) string {
	if r > 0xffff {
		r -= 0x10000
		return fmt.Sprintf(`\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
	}
	return fmt.Sprintf(`\u%04x`, r)
}

// writeSafeJSON writes v as indented JSON. Characters that are not
// printable are written as \u escapes: the data is unchanged for a parser,
// and a report shown on a terminal cannot change how it is displayed.
func writeSafeJSON(w io.Writer, v any) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return err
	}
	var b strings.Builder
	b.Grow(buf.Len())
	// Outside of strings JSON only has printable ASCII and newlines, and
	// the encoder already escapes newlines inside strings.
	for _, r := range buf.String() {
		if r == '\n' || unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(escapeRune(r))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
