// SPDX-License-Identifier: AGPL-3.0-or-later

package githubactions

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// matrixImages returns the images of a workflow, those that stay unresolved
// with a "?" before the text.
func matrixImages(t *testing.T, data string) []string {
	t.Helper()
	f, err := parseWorkflow(t.Context(), []byte(data))
	if err != nil {
		t.Fatalf("%v\n%s", err, data)
	}
	var out []string
	for _, img := range f.images {
		s := img.ref
		if img.masked != img.ref {
			s = "?" + s
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// TestMatrixImages checks the combinations that the documentation of GitHub
// describes and the comparisons its runner makes.
func TestMatrixImages(t *testing.T) {
	const image = "${{ matrix.image }}"
	for name, tt := range map[string]struct{ matrix, container, want string }{
		"list":            {"{image: [a:1, b:2]}", image, "a:1 b:2"},
		"same twice":      {"{image: [a:1, a:1]}", image, "a:1"},
		"tag":             {"{v: ['1', '2']}", "a:${{ matrix.v }}", "a:1 a:2"},
		"two values":      {"{n: [a, b], v: ['1', '2']}", "${{matrix.n}}:${{ matrix.v }}", "a:1 a:2 b:1 b:2"},
		"docker prefix":   {"{image: ['docker://a:1']}", image, "a:1"},
		"key by index":    {"{image: [a:1]}", "${{ matrix['image'] }}", "a:1"},
		"letter case":     {"{Image: [a:1]}", "${{ Matrix.IMAGE }}", "a:1"},
		"nested value":    {"{os: [{image: a:1, x: y}, {image: b:2}]}", "${{ matrix.os.image }}", "a:1 b:2"},
		"whole container": {"{c: [{image: a:1, env: {b: c}}, b:2]}", "${{ matrix.c }}", "a:1 b:2"},
		"empty is none":   {"{image: [a:1, '', null]}", image, "a:1"},
		"flow alias":      {"{x: [&i a:1], image: [*i]}", image, "a:1"},

		"numbers":      {"{v: [3.10, 20.04, 8]}", "a:${{ matrix.v }}", "a:20.04 a:3.1 a:8"},
		"quoted":       {"{v: ['3.10', \"012\"]}", "a:${{ matrix.v }}", "a:012 a:3.10"},
		"booleans":     {"{v: [true, False]}", "a:${{ matrix.v }}", "a:false a:true"},
		"open numbers": {"{v: [0x10, 1e3, 012, 1_0, x]}", "a:${{ matrix.v }}", "?a:${{ matrix.v }} a:x"},
		"a date":       {"{v: [2024-01-02, 1.2.3]}", "a:${{ matrix.v }}", "a:1.2.3 a:2024-01-02"},

		"exclude":              {"{image: [a:1, b:2], os: [x, y], exclude: [{image: a:1}]}", image, "b:2"},
		"exclude needs all":    {"{image: [a:1, b:2], os: [x, y], exclude: [{image: a:1, os: x}]}", image, "a:1 b:2"},
		"exclude letter case":  {"{image: [a:1, b:2], os: [X], exclude: [{os: x, image: A:1}]}", image, "b:2"},
		"exclude by number":    {"{v: [1, 2], exclude: [{v: '1.0'}]}", "a:${{ matrix.v }}", "a:2"},
		"exclude part of one":  {"{o: [{i: a:1, k: 1}, {i: b:2, k: 2}], exclude: [{o: {k: 1}}]}", "${{ matrix.o.i }}", "b:2"},
		"exclude all":          {"{image: [a:1], exclude: [{image: a:1}]}", image, "?" + image},
		"exclude, include":     {"{image: [a:1, b:2], exclude: [{image: a:1}], include: [{image: a:1}]}", image, "a:1 b:2"},
		"exclude other key":    {"{image: [a:1], exclude: [{os: x}]}", image, "?" + image},
		"include new":          {"{image: [a:1], include: [{image: b:2}]}", image, "a:1 b:2"},
		"include only":         {"{include: [{image: a:1}, {image: b:2}]}", image, "a:1 b:2"},
		"include extra":        {"{os: [x, y], include: [{os: x, image: a:1}, {os: y, image: b:2}]}", image, "a:1 b:2"},
		"include for all":      {"{os: [x, y], include: [{image: a:1}]}", image, "a:1"},
		"include overwrites":   {"{os: [x], include: [{image: a:1}, {os: x, image: b:2}]}", image, "b:2"},
		"include not extended": {"{os: [x], include: [{os: z, image: a:1}, {tag: t}]}", image, "a:1"},
		// The example of the documentation: fruit and animal.
		"documentation": {"{fruit: [apple, pear], animal: [cat, dog], include: [{color: green}, {color: pink, animal: cat}, {fruit: apple, shape: circle}, " +
			"{fruit: banana}, {fruit: banana, animal: cat}]}", "${{ matrix.fruit }}-${{ matrix.animal }}:${{ matrix.color }}-${{ matrix.shape }}",
			"?${{ matrix.fruit }}-${{ matrix.animal }}:${{ matrix.color }}-${{ matrix.shape }} apple-cat:pink-circle apple-dog:green-circle pear-cat:pink- pear-dog:green-"},

		"computed matrix":         {"\"${{ fromJSON(needs.a.outputs.m) }}\"", image, "?" + image},
		"computed list":           {"{image: \"${{ fromJSON(inputs.i) }}\"}", image, "?" + image},
		"computed list, include":  {"{image: \"${{ fromJSON(inputs.i) }}\", include: [{image: b:2}]}", image, "?" + image + " b:2"},
		"computed entry":          {"{image: [a:1, \"${{ inputs.i }}\"]}", image, "?" + image + " a:1"},
		"computed other list":     {"{image: [a:1], v: \"${{ fromJSON(inputs.i) }}\"}", image, "a:1"},
		"computed include":        {"{image: [a:1], include: \"${{ fromJSON(inputs.i) }}\"}", image, "?" + image + " a:1"},
		"computed include entry":  {"{image: [a:1], include: [\"${{ inputs.i }}\", {image: b:2}]}", image, "?" + image + " a:1 b:2"},
		"computed exclude":        {"{image: [a:1], exclude: \"${{ fromJSON(inputs.i) }}\"}", image, "?" + image + " a:1"},
		"computed exclude value":  {"{image: [a:1, b:2], exclude: [{image: \"${{ inputs.i }}\"}]}", image, "?" + image + " a:1 b:2"},
		"computed include filter": {"{os: [x], include: [{os: \"${{ inputs.i }}\", image: a:1}]}", image, "?" + image + " a:1"},
		"computed key":            {"{image: [a:1], \"${{ insert }}\": \"${{ inputs.i }}\"}", image, "?" + image + " a:1"},
		"computed nested":         {"{o: [{i: a:1}, {i: \"${{ inputs.i }}\"}]}", "${{ matrix.o.i }}", "?${{ matrix.o.i }} a:1"},

		"other expression":  {"{image: [a:1]}", "${{ matrix.image || 'b:2' }}", "?${{ matrix.image || 'b:2' }}"},
		"other context":     {"{v: ['1']}", "${{ inputs.a }}:${{ matrix.v }}", "?${{ inputs.a }}:${{ matrix.v }}"},
		"no such key":       {"{os: [x]}", image, "?" + image},
		"tag missing":       {"{v: ['1'], include: [{w: x}, {v: '2', t: y}]}", "a:${{ matrix.t }}", "?a:${{ matrix.t }} a:y"},
		"a list as value":   {"{image: [[a:1], b:2]}", image, "?" + image + " b:2"},
		"a mapping as text": {"{image: [{image: a:1}, b]}", "x/${{ matrix.image }}", "?x/${{ matrix.image }} x/b"},
		"invalid image":     {"{image: [A:1, b:2]}", image, "?" + image + " b:2"},
		"ambiguous key":     {"{image: [a:1], IMAGE: [b:1]}", image, "?" + image},
		"empty list":        {"{image: []}", image, "?" + image},
		"not a list":        {"{image: a:1}", image, "?" + image},
		"empty include":     {"{image: [a:1], include: [{}]}", image, "?" + image},
		"no matrix":         {"", image, "?" + image},
		"tagged number":     {"{v: [!!str 3.10, !!float 3]}", "a:${{ matrix.v }}", "?a:${{ matrix.v }} a:3.10"},
	} {
		t.Run(name, func(t *testing.T) {
			data := fmt.Sprintf("jobs:\n  j:\n    strategy:\n      matrix: %s\n    container: \"%s\"\n", tt.matrix, tt.container)
			if got := strings.Join(matrixImages(t, data), " "); got != tt.want {
				t.Errorf("images %q, want %q", got, tt.want)
			}
		})
	}
}

// TestMatrixPlaces: every place of an image, and containers that jobs with
// different matrices share.
func TestMatrixPlaces(t *testing.T) {
	const data = `jobs:
  a:
    strategy: {matrix: {v: ['1', '2'], s: [{db: {image: x:1}}]}}
    container: &c {image: "a:${{ matrix.v }}"}
    services:
      db: "b:${{ matrix.v }}"
      cache: {image: "c:${{ matrix.v }}"}
  b:
    strategy: {matrix: {v: ['2', '3']}}
    container: *c
  c:
    container: *c
  d:
    strategy: "${{ fromJSON(inputs.s) }}"
    container: *c
  e:
    strategy: {matrix: {s: [{db: {image: x:1}}]}}
    services: "${{ matrix.s }}"
`
	want := []string{"?${{ matrix.s }}", "?a:${{ matrix.v }}", "a:1", "a:2", "a:3", "b:1", "b:2", "c:1", "c:2"}
	if got := matrixImages(t, data); !slices.Equal(got, want) {
		t.Errorf("images %q, want %q", got, want)
	}
}

// TestMatrixLimits: a hostile matrix ends in an unresolved image, soon.
func TestMatrixLimits(t *testing.T) {
	list := func(n int, format string) string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf(format, i))
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	job := func(matrix string) string {
		return "jobs:\n  j:\n    strategy:\n      matrix: " + matrix + "\n    container: \"${{ matrix.i }}\"\n"
	}
	var product strings.Builder
	product.WriteString("{i: [a:1]")
	for i := range 40 {
		fmt.Fprintf(&product, ", k%d: %s", i, list(10, "%d"))
	}
	product.WriteString("}")
	var keys strings.Builder
	fmt.Fprintf(&keys, "{i: %s", list(4000, "a:%d"))
	for i := range 5000 {
		fmt.Fprintf(&keys, ", k%d: [x]", i)
	}
	keys.WriteString("}")
	var shared strings.Builder
	fmt.Fprintf(&shared, "x: &m {i: %s}\njobs:\n", list(4000, "a:%d"))
	for i := range 500 {
		fmt.Fprintf(&shared, "  j%d: {strategy: {matrix: *m}, container: \"b%d${{ matrix.i }}\"}\n", i, i)
	}
	long := strings.Repeat("x", 1<<20)
	for name, data := range map[string]string{
		"product":  job(product.String()),
		"one list": job("{i: " + list(maxCombinations+1, "a:%d") + "}"),
		"keys":     job(keys.String()),
		"exclude":  job("{i: " + list(4000, "a:%d") + ", exclude: " + list(4000, "{i: b:%d}") + "}"),
		"include":  job("{i: [a:1], include: " + list(3*maxCombinations, "{i: b:%d}") + "}"),
		"long":     job("{l: [" + long + "], i: " + list(2000, "a:%d") + ", exclude: " + list(200, "{l: "+"&x%d y}") + "}"),
		"nesting":  job("{i: [a:1], o: [&a [*a, *a]], exclude: [{o: &b [*b, *b]}]}"),
		"shared":   shared.String(),
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			got := matrixImages(t, data)
			if len(got) == 0 || len(got) > maxMatrixImages+2000 {
				t.Errorf("%d images", len(got))
			}
			if name != "long" && !strings.HasPrefix(got[0], "?") {
				t.Errorf("nothing says that the list is not complete: %q", got[0])
			}
			if d := time.Since(start); d > 20*time.Second {
				t.Errorf("took %s", d)
			}
		})
	}
}

func FuzzMatrix(f *testing.F) {
	for _, s := range []string{
		"{image: [a:1, b:2], os: [x], exclude: [{image: a:1}], include: [{image: c:3, os: y}, {t: 1}]}",
		"{image: [&a a:1, *a], o: [{p: {q: 1}}, [1, 2]], exclude: [{o: {p: {q: '1'}}}]}",
		"{image: '${{ x }}', include: [{image: 3.10}]}",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		var doc yaml.Node
		if yaml.Unmarshal(data, &doc) != nil || len(doc.Content) != 1 || checkNode(doc.Content[0], 0) != nil {
			return
		}
		var x, again matrixExpander
		n := deref(doc.Content[0])
		refs, complete := x.imagesOf("${{ matrix.image }}", n, true)
		if complete && len(refs) == 0 {
			t.Fatal("no images, and nothing says so")
		}
		if x.work > maxMatrixWork {
			t.Fatalf("work %d", x.work)
		}
		if refs2, complete2 := again.imagesOf("${{ matrix.image }}", n, true); complete2 != complete || !slices.Equal(refs, refs2) {
			t.Fatalf("not repeatable: %q, %q", refs, refs2)
		}
	})
}
