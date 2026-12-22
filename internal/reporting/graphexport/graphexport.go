// SPDX-License-Identifier: AGPL-3.0-or-later

// Package graphexport writes a classified dependency graph in the JSON, DOT
// (Graphviz) and GraphML formats. The formats are documented in
// docs/graph-export.md.
//
// The exporters live under internal/reporting rather than next to the graph
// builder because they are presentation: the builder (internal/scanner/graph)
// stays free of output formats, and report writers can depend on both
// without creating an import cycle.
//
// Every exporter is deterministic: nodes are written in ascending key order
// and edges ordered by source, then target. Package names and versions come
// from untrusted manifests, so every string is escaped for the target
// format and invalid UTF-8 is replaced with U+FFFD.
package graphexport

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ihfans/AntTechGuardian/internal/domain"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
)

// SchemaVersion is the version of the JSON export format. It changes only
// when a field is removed or changes meaning.
const SchemaVersion = 1

// Unknown is written for an unknown scope or relationship.
const Unknown = "unknown"

// Document is the JSON export format.
type Document struct {
	SchemaVersion int      `json:"schema_version"`
	Roots         []string `json:"roots"`
	Nodes         []Node   `json:"nodes"`
	Edges         []Edge   `json:"edges"`
}

// Node is a package in the JSON export format.
type Node struct {
	// ID is the canonical Package URL, unique within the document.
	ID           string `json:"id"`
	Name         string `json:"name"`
	Version      string `json:"version"`
	Ecosystem    string `json:"ecosystem"`
	Scope        string `json:"scope"`
	Relationship string `json:"relationship"`
	// Depth is 1 for a direct dependency, 2 for its dependencies and so
	// on; 0 means the package is not reachable from any root.
	Depth     int        `json:"depth"`
	Locations []Location `json:"locations"`
	License   string     `json:"license,omitempty"`
}

// Location is a file a package was found in.
type Location struct {
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
}

// Edge is a dependency relation in the JSON export format: From depends on
// To.
type Edge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Scope string `json:"scope"`
}

func orUnknown[T ~string](s T) string {
	if s == "" {
		return Unknown
	}
	return string(s)
}

// NewDocument converts g to the JSON export format. Slices are never nil.
func NewDocument(g *graph.Graph) Document {
	doc := Document{
		SchemaVersion: SchemaVersion,
		Roots:         g.Roots(),
		Nodes:         []Node{},
		Edges:         []Edge{},
	}
	if doc.Roots == nil {
		doc.Roots = []string{}
	}
	for _, n := range g.Nodes() {
		p := n.Package
		locs := make([]Location, 0, len(p.Locations))
		for _, l := range p.Locations {
			locs = append(locs, Location{Path: l.Path, Line: l.Line})
		}
		doc.Nodes = append(doc.Nodes, Node{
			ID:           n.Key,
			Name:         p.Name,
			Version:      p.Version,
			Ecosystem:    string(p.Ecosystem),
			Scope:        orUnknown(p.Scope),
			Relationship: orUnknown(p.Relationship),
			Depth:        n.Depth,
			Locations:    locs,
			License:      p.License,
		})
	}
	for _, e := range g.Edges() {
		doc.Edges = append(doc.Edges, Edge{From: e.From, To: e.To, Scope: orUnknown(e.Scope)})
	}
	return doc
}

// WriteJSON writes g as an indented JSON [Document].
func WriteJSON(w io.Writer, g *graph.Graph) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(NewDocument(g))
}

// dotStyle returns the Graphviz line style used for a scope.
func dotStyle(s domain.Scope) string {
	switch s {
	case domain.ScopeDev:
		return "dashed"
	case domain.ScopeOptional, domain.ScopePeer:
		return "dotted"
	}
	return "solid"
}

// DOTQuote returns s as a double-quoted DOT string. Quotes and backslashes
// are escaped, line breaks become the DOT escape \n, other control
// characters and invalid UTF-8 become U+FFFD, so the result can never end
// the string early or inject DOT statements.
func DOTQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range strings.ToValidUTF8(s, "\uFFFD") {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case unicode.IsControl(r) || r == utf8.RuneError:
			b.WriteRune(utf8.RuneError)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// WriteDOT writes g as a Graphviz digraph. Nodes carry the attributes
// label, scope, relationship and depth; edges carry scope. Direct
// dependencies are drawn bold, dev nodes and edges dashed, optional and peer
// ones dotted.
func WriteDOT(w io.Writer, g *graph.Graph) error {
	bw := bufio.NewWriter(w)
	fmt.Fprintln(bw, `digraph "dependencies" {`)
	fmt.Fprintln(bw, `  graph [rankdir="LR"];`)
	fmt.Fprintln(bw, `  node [shape="box"];`)
	for _, n := range g.Nodes() {
		p := n.Package
		style := dotStyle(p.Scope)
		if p.Relationship == domain.RelationshipDirect {
			style += ",bold"
		}
		fmt.Fprintf(bw, "  %s [label=%s, ecosystem=%s, scope=%s, relationship=%s, depth=%d, style=%s];\n",
			DOTQuote(n.Key), DOTQuote(p.Name+"@"+p.Version), DOTQuote(string(p.Ecosystem)),
			DOTQuote(orUnknown(p.Scope)), DOTQuote(orUnknown(p.Relationship)), n.Depth, DOTQuote(style))
	}
	for _, e := range g.Edges() {
		fmt.Fprintf(bw, "  %s -> %s [scope=%s, style=%s];\n",
			DOTQuote(e.From), DOTQuote(e.To), DOTQuote(orUnknown(e.Scope)), DOTQuote(dotStyle(e.Scope)))
	}
	fmt.Fprintln(bw, "}")
	return bw.Flush()
}

// xmlEscape escapes s for use in XML text and attribute values. Characters
// not allowed in XML 1.0 become U+FFFD.
func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // a strings.Builder never fails
	return b.String()
}

// graphMLKeys are the GraphML attribute declarations, in output order.
var graphMLKeys = []struct{ id, target, name, typ string }{
	{"purl", "node", "purl", "string"},
	{"name", "node", "name", "string"},
	{"version", "node", "version", "string"},
	{"ecosystem", "node", "ecosystem", "string"},
	{"scope", "node", "scope", "string"},
	{"relationship", "node", "relationship", "string"},
	{"depth", "node", "depth", "int"},
	{"locations", "node", "locations", "string"},
	{"license", "node", "license", "string"},
	{"edge_scope", "edge", "scope", "string"},
}

// WriteGraphML writes g as a GraphML document. Nodes get the ids n0, n1, ...
// in key order and carry their Package URL in the "purl" attribute;
// locations are written as a JSON array of paths, which stays unambiguous
// for any file name.
func WriteGraphML(w io.Writer, g *graph.Graph) error {
	bw := bufio.NewWriter(w)
	fmt.Fprintln(bw, `<?xml version="1.0" encoding="UTF-8"?>`)
	fmt.Fprintln(bw, `<graphml xmlns="http://graphml.graphdrawing.org/xmlns" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd">`)
	for _, k := range graphMLKeys {
		fmt.Fprintf(bw, "  <key id=%q for=%q attr.name=%q attr.type=%q/>\n", k.id, k.target, k.name, k.typ)
	}
	fmt.Fprintln(bw, `  <graph id="dependencies" edgedefault="directed">`)
	data := func(key, val string) {
		fmt.Fprintf(bw, "      <data key=\"%s\">%s</data>\n", key, xmlEscape(val))
	}
	ids := map[string]string{}
	for i, n := range g.Nodes() {
		id := "n" + strconv.Itoa(i)
		ids[n.Key] = id
		p := n.Package
		paths := make([]string, 0, len(p.Locations))
		for _, l := range p.Locations {
			paths = append(paths, l.Path)
		}
		locs, err := json.Marshal(paths)
		if err != nil {
			return err
		}
		fmt.Fprintf(bw, "    <node id=\"%s\">\n", id)
		data("purl", n.Key)
		data("name", p.Name)
		data("version", p.Version)
		data("ecosystem", string(p.Ecosystem))
		data("scope", orUnknown(p.Scope))
		data("relationship", orUnknown(p.Relationship))
		data("depth", strconv.Itoa(n.Depth))
		data("locations", string(locs))
		if p.License != "" {
			data("license", p.License)
		}
		fmt.Fprintln(bw, "    </node>")
	}
	for i, e := range g.Edges() {
		fmt.Fprintf(bw, "    <edge id=\"e%d\" source=\"%s\" target=\"%s\">\n", i, ids[e.From], ids[e.To])
		data("edge_scope", orUnknown(e.Scope))
		fmt.Fprintln(bw, "    </edge>")
	}
	fmt.Fprintln(bw, "  </graph>")
	fmt.Fprintln(bw, "</graphml>")
	return bw.Flush()
}
