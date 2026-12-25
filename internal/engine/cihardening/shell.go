// SPDX-License-Identifier: AGPL-3.0-or-later

package cihardening

import "strings"

// command is a simple command of a script, such as "git fetch origin".
type command struct {
	// words are without quotes. An expression "${{ }}" is a part of a word,
	// also with spaces in it.
	words []string
	// start and end are byte offsets in the script.
	start, end int
	// maybe is true when the command may not run: it follows "||" or stands
	// in a condition or a loop.
	maybe bool
}

// commands splits a script into its simple commands. It follows quotes,
// comments, line continuations and here-documents, whose text is left out.
// Expansions and control structures are not followed: "$(git fetch)" is a
// command of its own, and "if" is the first word of one.
func commands(script string) []command {
	var (
		out    []command
		cur    command
		word   strings.Builder
		inWord bool
		quote  byte
		ends   []string // of the here-documents that start after this line
		depth  int      // of conditions and loops
		or     bool     // the last separator is "||"
		open   = true   // a "}}" may follow
	)
	endWord := func() {
		if inWord {
			cur.words = append(cur.words, word.String())
			word.Reset()
			inWord = false
		}
	}
	endCommand := func(at int) {
		endWord()
		if len(cur.words) > 0 {
			cur.end = at
			switch cur.words[0] {
			case "if", "for", "while", "until", "case":
				depth++
			case "fi", "done", "esac":
				depth = max(0, depth-1)
			}
			cur.maybe = or || depth > 0
			out = append(out, cur)
			or = false
		}
		cur = command{}
	}
	add := func(at int, text string) {
		if len(cur.words) == 0 && !inWord {
			cur.start = at
		}
		inWord = true
		word.WriteString(text)
	}
	for i := 0; i < len(script); {
		c := script[i]
		if open && strings.HasPrefix(script[i:], "${{") {
			n := strings.Index(script[i:], "}}")
			if open = n >= 0; open {
				add(i, script[i:i+n+2])
				i += n + 2
				continue
			}
		}
		switch {
		case quote != 0:
			switch {
			case c == quote:
				quote = 0
			case c == '\\' && quote == '"' && i+1 < len(script):
				i++
				if script[i] != '\n' {
					add(i, script[i:i+1])
				}
			default:
				add(i, script[i:i+1])
			}
		case c == '"' || c == '\'':
			quote = c
			add(i, "")
		case c == '\\' && i+1 < len(script):
			i++
			if script[i] != '\n' {
				add(i, script[i:i+1])
			}
		case c == '#' && !inWord:
			for i+1 < len(script) && script[i+1] != '\n' {
				i++
			}
		case c == '<' && !inWord && strings.HasPrefix(script[i:], "<<") && !strings.HasPrefix(script[i:], "<<<"):
			rest := strings.TrimLeft(strings.TrimPrefix(script[i+2:], "-"), " \t")
			end := rest
			if n := strings.IndexAny(rest, " \t\r\n;&|)<>"); n >= 0 {
				end = rest[:n]
			}
			if name := strings.Trim(end, `"'\`); name != "" {
				ends = append(ends, name)
			}
			i = len(script) - len(rest) + len(end) - 1
		case c == '\n':
			endCommand(i)
			for _, name := range ends {
				i = skipHereDocument(script, i+1, name)
			}
			ends = nil
			if i >= len(script) {
				return out
			}
		case strings.IndexByte(";&|()`", c) >= 0:
			endCommand(i)
			or = or || strings.HasPrefix(script[i:], "||")
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
		default:
			add(i, script[i:i+1])
		}
		i++
	}
	endCommand(len(script))
	return out
}

// skipHereDocument returns the offset of the end of the line that holds only
// name, or the end of the script.
func skipHereDocument(script string, i int, name string) int {
	for i < len(script) {
		n := strings.IndexByte(script[i:], '\n')
		if n < 0 {
			break
		}
		if strings.TrimSpace(script[i:i+n]) == name {
			return i + n
		}
		i += n + 1
	}
	return len(script)
}
