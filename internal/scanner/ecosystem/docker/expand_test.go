// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"strings"
	"testing"
)

func TestExpand(t *testing.T) {
	vars := map[string]variable{
		"SET":   {state: varSet, value: "v"},
		"EMPTY": {state: varSet, value: ""},
		"UNK":   {state: varUnknown},
		"PART":  {state: varSet, value: unknownMark},
		"DECL":  {state: varUnset},
	}
	lookup := func(n string) variable { return vars[n] }
	const u = unknownMark
	docker := []struct{ in, want string }{
		{"a", "a"}, {"$SET", "v"}, {"${SET}x", "vx"}, {"$SET-x", "v-x"}, {"$", "$"}, {"a$-", "a$-"},
		{"$DECL", u}, {"$NOPE", u}, {"$UNK", u}, {"${EMPTY}", ""},
		{"${DECL:-d}", "d"}, {"${DECL-d}", "d"}, {"${EMPTY:-d}", "d"}, {"${EMPTY-d}", ""}, {"${SET:-d}", "v"},
		{"${UNK:-d}", u}, {"${PART:-d}", u}, {"${PART-d}", u},
		{"${SET:+a}", "a"}, {"${EMPTY:+a}", ""}, {"${EMPTY+a}", "a"}, {"${DECL:+a}", ""}, {"${UNK:+a}", u}, {"${PART:+a}", u},
		{"${SET:?e}", "v"}, {"${DECL:?e}", u}, {"${EMPTY:?e}", u}, {"${EMPTY?e}", ""},
		{"${SET#v}", u}, {"${DECL:-${SET:-x}}", "v"}, {"${DECL:-${DECL:-x}y}", "xy"},
		{`\$SET`, "$SET"}, {`"$SET"`, "v"}, {`'$SET'`, "$SET"}, {`"a\"b"`, `a"b`}, {`a\`, `a\`},
	}
	e := &expander{lookup: lookup, dockerfile: true, escape: '\\'}
	for _, tt := range docker {
		got, err := e.expand(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("dockerfile expand(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
	compose := []struct{ in, want string }{
		{"$$", "$"}, {"a$${X}", "a${X}"}, {"${X:-1}", "1"}, {"${X}", u}, {"$X", u}, {`"q"`, `"q"`}, {`a\b`, `a\b`},
		{"${X:-${Y:-2}}", "2"}, {"${X:+a}", ""},
	}
	c := &expander{lookup: noLookup}
	for _, tt := range compose {
		got, err := c.expand(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("compose expand(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
	for _, in := range []string{"$", "$1", "${", "${}", "${1}", "${X", "${X^^}", strings.Repeat("${X:-", 20) + strings.Repeat("}", 20)} {
		if got, err := c.expand(in); err == nil {
			t.Errorf("compose expand(%q) = %q, want error", in, got)
		}
	}
	for _, in := range []string{"${", "${}", `"a`, `'a`, strings.Repeat("${X:-", 20) + strings.Repeat("}", 20)} {
		if got, err := e.expand(in); err == nil {
			t.Errorf("dockerfile expand(%q) = %q, want error", in, got)
		}
	}
	long := &expander{lookup: func(string) variable { return variable{state: varSet, value: strings.Repeat("x", 1<<10)} }, dockerfile: true, escape: '\\'}
	if _, err := long.expand(strings.Repeat("$A", 100)); err == nil {
		t.Error("expansion longer than the limit accepted")
	}
}
