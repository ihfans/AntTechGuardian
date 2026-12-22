// SPDX-License-Identifier: AGPL-3.0-or-later

package graphexport

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/ihfans/AntTechGuardian/internal/scanner/graph"
	"github.com/ihfans/AntTechGuardian/internal/scanner/graph/graphtest"
	"github.com/ihfans/AntTechGuardian/internal/testutil/golden"
)

func fixture(t *testing.T) *graph.Graph {
	t.Helper()
	g, err := graph.Build(graphtest.Results()...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestGolden(t *testing.T) {
	g := fixture(t)
	for _, tt := range []struct {
		name  string
		write func(io.Writer, *graph.Graph) error
	}{
		{"graph.json", WriteJSON},
		{"graph.dot", WriteDOT},
		{"graph.graphml", WriteGraphML},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var a, b bytes.Buffer
			if err := tt.write(&a, g); err != nil {
				t.Fatal(err)
			}
			if err := tt.write(&b, g); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(a.Bytes(), b.Bytes()) {
				t.Fatal("output is not deterministic")
			}
			golden.Assert(t, tt.name, a.Bytes())
		})
	}
}

func TestJSONRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, fixture(t)); err != nil {
		t.Fatal(err)
	}
	var doc Document
	dec := json.NewDecoder(&buf)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != SchemaVersion || len(doc.Nodes) != 17 || len(doc.Edges) != 15 || len(doc.Roots) != 5 {
		t.Fatalf("unexpected document: version %d, %d nodes, %d edges, %d roots",
			doc.SchemaVersion, len(doc.Nodes), len(doc.Edges), len(doc.Roots))
	}
	found := false
	for _, n := range doc.Nodes {
		found = found || n.Name == graphtest.EvilName
	}
	if !found {
		t.Error("tricky name did not survive the round trip")
	}
}

func TestEmptyGraph(t *testing.T) {
	g, err := graph.Build()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, g); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); got != "{\n  \"schema_version\": 1,\n  \"roots\": [],\n  \"nodes\": [],\n  \"edges\": []\n}\n" {
		t.Errorf("empty JSON = %q", got)
	}
	buf.Reset()
	if err := WriteDOT(&buf, g); err != nil || !strings.HasSuffix(buf.String(), "}\n") {
		t.Errorf("empty DOT = %q, %v", buf.String(), err)
	}
	buf.Reset()
	if err := WriteGraphML(&buf, g); err != nil {
		t.Fatal(err)
	}
	wellFormed(t, buf.Bytes())
}

func wellFormed(t *testing.T, b []byte) {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(b))
	for {
		if _, err := dec.Token(); err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			t.Fatalf("not well-formed XML: %v", err)
		}
	}
}

func TestGraphMLEscaping(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteGraphML(&buf, fixture(t)); err != nil {
		t.Fatal(err)
	}
	wellFormed(t, buf.Bytes())
	// Decode the tricky name back and compare.
	var doc struct {
		Nodes []struct {
			Data []struct {
				Key   string `xml:"key,attr"`
				Value string `xml:",chardata"`
			} `xml:"data"`
		} `xml:"graph>node"`
	}
	if err := xml.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range doc.Nodes {
		for _, d := range n.Data {
			found = found || (d.Key == "name" && d.Value == graphtest.EvilName)
		}
	}
	if !found {
		t.Error("tricky name not preserved in GraphML")
	}
}

func TestDOTQuote(t *testing.T) {
	tests := map[string]string{
		"":                `""`,
		"plain":           `"plain"`,
		`a"b`:             `"a\"b"`,
		`trailing\`:       `"trailing\\"`,
		"line\nbreak":     `"line\nbreak"`,
		"cr\rtab\t":       "\"cr\uFFFDtab\uFFFD\"",
		"bad\xffutf8":     "\"bad\uFFFDutf8\"",
		"x\"];evil[y=\"z": `"x\"];evil[y=\"z"`,
		"unicode ünï":     `"unicode ünï"`,
	}
	for in, want := range tests {
		if got := DOTQuote(in); got != want {
			t.Errorf("DOTQuote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestDOTNoInjection(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteDOT(&buf, fixture(t)); err != nil {
		t.Fatal(err)
	}
	// Every line of the body is one statement: a quoted id, an edge, or
	// the fixed header and footer. The tricky name must not add lines.
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if want := 3 + 17 + 15 + 1; len(lines) != want {
		t.Errorf("DOT has %d lines, want %d", len(lines), want)
	}
	for _, l := range lines[3 : len(lines)-1] {
		if !strings.HasPrefix(l, `  "`) || !strings.HasSuffix(l, "];") {
			t.Errorf("unexpected DOT line %q", l)
		}
	}
}
