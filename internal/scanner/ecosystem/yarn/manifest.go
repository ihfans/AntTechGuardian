// SPDX-License-Identifier: AGPL-3.0-or-later

package yarn

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
)

// readManifest reads and parses the package.json at p, or returns nil
// when there is none.
func readManifest(fsys fs.FS, p string) (*npm.Manifest, error) {
	data, err := fs.ReadFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	m, err := npm.ParseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return m, nil
}
