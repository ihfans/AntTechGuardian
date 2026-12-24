// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// The ecosystem adapters register themselves with the default scanner
// registry when imported. Keep one line per adapter, sorted by path.
import (
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/bun"
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/cargo"
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/docker"
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/githubactions"
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/golang"
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/npm"
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/pnpm"
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/pypi"
	_ "github.com/ihfans/AntTechGuardian/internal/scanner/ecosystem/yarn"
)
