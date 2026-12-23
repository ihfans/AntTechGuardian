// SPDX-License-Identifier: AGPL-3.0-or-later

package pnpm

import (
	"fmt"
	"strings"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner"
)

// dumpParse renders the raw parse result of one file: every package with
// its declared scope, origin and location, the roots and the scoped edges.
func dumpParse(g *domain.DependencyGraph) string {
	var b strings.Builder
	b.WriteString("packages:\n")
	for _, k := range g.Keys() {
		p, _ := g.Package(k)
		fmt.Fprintf(&b, "  %s name=%q scope=%s", k, p.Name, scopeName(p.Scope))
		if g.IsRoot(k) {
			b.WriteString(" root")
		}
		if p.Unresolved {
			b.WriteString(" unresolved")
		}
		if p.Bundled {
			b.WriteString(" bundled")
		}
		if p.Resolved != "" {
			fmt.Fprintf(&b, " resolved=%s", p.Resolved)
		}
		if p.Integrity != "" {
			b.WriteString(" integrity=" + shorten(p.Integrity))
		}
		for _, l := range p.Locations {
			fmt.Fprintf(&b, " at=%s:%d", l.Path, l.Line)
		}
		b.WriteString("\n")
	}
	b.WriteString("edges:\n")
	for _, from := range g.Keys() {
		for _, to := range g.Dependencies(from) {
			fmt.Fprintf(&b, "  %s -> %s [%s]\n", from, to, scopeName(g.EdgeScope(from, to)))
		}
	}
	return b.String()
}

// dumpGraph renders the classified graph the scanner builds.
func dumpGraph(res *scanner.Result) string {
	g := res.Graph
	var b strings.Builder
	for _, n := range g.Nodes() {
		fmt.Fprintf(&b, "  %s %s %s depth=%d\n", n.Key, n.Package.Relationship, scopeName(n.Package.Scope), n.Depth)
	}
	return b.String()
}

func scopeName(s domain.Scope) string {
	if s == domain.ScopeUnknown {
		return "unknown"
	}
	return string(s)
}

// shorten keeps the algorithm and the first characters of an integrity
// value, which is enough to tell values apart in a golden file.
func shorten(s string) string {
	if len(s) > 16 {
		return s[:16] + "..."
	}
	return s
}
