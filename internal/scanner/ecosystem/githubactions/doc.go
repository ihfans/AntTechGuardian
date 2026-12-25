// SPDX-License-Identifier: AGPL-3.0-or-later

// Package githubactions identifies the third-party code that GitHub Actions
// workflows (.github/workflows/*.yml, *.yaml) and composite actions
// (action.yml, action.yaml) run: the actions of steps and the reusable
// workflows of jobs, both named by a "uses" key, and the container images of
// jobs, their services and Docker actions.
//
// A reference "owner/repo/path@ref" is a package of
// [domain.EcosystemGitHubActions] with the Package URL
// "pkg:github/owner/repo@ref": GitHub fetches the whole repository at that
// ref, whatever the path. Every place that uses it is an origin of the
// package with the line, the reference as written (including the path) and
// the version named by a comment next to a commit SHA.
//
// The kind of a ref is not guessed (see [domain.ClassifyGitRef]) and nothing
// is looked up in the network. "docker://" references are container images,
// like the images of "container", "services" and "runs.image". One that an
// expression decides about is reported as an unresolved requirement, except
// that the values a "strategy.matrix" lists are filled in.
// Credentials for a registry are never reported.
// References to the repository itself ("./path", "$/path") are first-party.
//
// Files are read like GitHub reads them, and fail closed: a reference
// GitHub would reject, duplicate or merge keys, and a "uses" key in a place
// this parser does not know are parse errors, never skipped.
package githubactions
