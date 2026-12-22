// SPDX-License-Identifier: AGPL-3.0-or-later

// Command spdxheader prepends the project license header to generated Go
// files that lack one. It is run by go generate after sqlc.
//
// Usage: go run ./internal/spdxheader DIR
package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
)

const header = "// SPDX-License-Identifier: AGPL-3.0-or-later\n\n"

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: spdxheader DIR")
		os.Exit(2)
	}
	if err := run(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "spdxheader:", err)
		os.Exit(1)
	}
}

func run(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	files, err := fs.Glob(root.FS(), "*.go")
	if err != nil {
		return err
	}
	for _, f := range files {
		data, err := root.ReadFile(f)
		if err != nil {
			return err
		}
		if bytes.Contains(firstLines(data, 3), []byte("SPDX-License-Identifier:")) {
			continue
		}
		if err := root.WriteFile(f, append([]byte(header), data...), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func firstLines(data []byte, n int) []byte {
	end := 0
	for range n {
		i := bytes.IndexByte(data[end:], '\n')
		if i < 0 {
			return data
		}
		end += i + 1
	}
	return data[:end]
}
