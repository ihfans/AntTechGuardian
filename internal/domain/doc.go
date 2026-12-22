// SPDX-License-Identifier: AGPL-3.0-or-later

// Package domain defines the core data model of AntTechGuardian and the
// interfaces that connect its engines.
//
// The types in this package are shared by every other component: ecosystem
// adapters produce [Package] values and a [DependencyGraph], intelligence
// providers produce [Advisory] values, the matcher turns both into [Finding]
// values with an [Evidence] chain and [Confidence], the risk engine attaches a
// [Risk], the policy engine produces a [PolicyResult], and reporters render a
// [ScanResult]. Exit codes and their machine-readable reasons are modelled by
// [ExitCode] and [ExitReason].
//
// Design rules that hold across the package:
//
//   - Missing data is never represented as a "safe" value. Zero values of
//     enumerations mean "unknown" or "not available", and CVSS scores that are
//     absent are nil rather than 0.
//   - Upstream data is kept as published. Normalization is explicit and never
//     silently replaces the original value.
//   - Everything that does IO accepts a [context.Context].
//
// This package has no dependencies on storage, CLI or presentation code.
package domain
