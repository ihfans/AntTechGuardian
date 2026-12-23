// SPDX-License-Identifier: AGPL-3.0-or-later

// Package docker identifies the container images a project refers to in
// Dockerfiles, Containerfiles and Compose files: base images (FROM),
// images files are copied from (COPY --from) or mounted from during a
// build (RUN --mount=from=), the Dockerfile frontend named by a
// "# syntax=" directive, and the images of Compose services.
//
// Each image is reported as a package of [domain.EcosystemContainerImage]
// with a "docker" Package URL. The registry, repository, tag and digest
// come from the reference as written, normalized the way Docker does;
// the content of the images is not inspected and nothing is pulled.
//
// Variables are substituted only from values the file itself declares
// (ARG defaults before the first FROM, "${VAR:-default}" fallbacks). A
// reference that depends on a value from outside the file (a build
// argument without a default, an environment variable) is reported as an
// unresolved requirement and never given an invented tag.
//
// Files are parsed like BuildKit and Compose parse them, and fail closed:
// a file the builder would reject, or that this parser cannot interpret
// with certainty (an unknown instruction or flag, a custom frontend,
// a reference to a stage that is defined later, an invalid reference,
// duplicate YAML keys), is a parse error.
package docker
