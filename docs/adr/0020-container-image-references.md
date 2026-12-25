<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# ADR-0020: Container image references

- Status: Accepted
- Date: 2026-12-23

## Context

Projects pull third-party code through container images: the base images
of their Dockerfiles, images they copy files from during a build, the
Dockerfile frontend BuildKit runs, and the images of Compose services.
Before scanning image contents (operating system packages, layers), a scan
should at least know which images a project refers to and how precisely:
by digest, by tag, or by nothing at all. Hardening rules about unpinned
images need the same information.

Several choices are not dictated by the file formats:

- Images are not an OSV ecosystem. OSV has no advisories keyed by image
  name, so an image has no advisory source.
- A reference has several parts that are optional (registry, namespace,
  tag, digest) and Docker fills some of them in (`nginx` is
  `docker.io/library/nginx:latest`).
- Dockerfiles substitute build arguments in `FROM`, and Compose files
  substitute environment variables, whose values often come from outside
  the files.
- Multi-stage builds name earlier stages in `FROM` and `COPY --from`, and
  only the last stage is what ships by default.
- Compose files legitimately use YAML anchors, aliases and merge keys to
  share settings between services, unlike lockfiles.

## Decision

**Identity.** A new ecosystem `container-image` (not an OSV name) holds
images, with the Package URL type `docker` as the purl-spec defines it
(`types/docker-definition.json`): the default repository is Docker Hub;
Docker Hub official images have no namespace (`pkg:docker/nginx@1.27`);
other namespaces are kept (`pkg:docker/bitnami/redis@7.2`); images of
other registries carry the registry, as written, in the `repository_url`
qualifier (`pkg:docker/owner/app@1.0?repository_url=ghcr.io`). The
package name is the fully qualified repository
(`docker.io/library/nginx`), normalized as Docker does
(`index.docker.io` is `docker.io`, a first path element is a registry only
when it contains `.` or `:`, is `localhost` or has upper-case letters).
References are validated against the grammar Docker and Compose use;
anything else is a parse error.

**Version, digest and floating tags.** The purl-spec prefers the digest
as version because tags move. When a reference has a digest, the digest is
the version and is also recorded as the package's integrity value; the
tag, if any, is kept in the recorded origin (`Resolved`, the normalized
reference as written). Without a digest the tag is the version. A
reference without tag and digest means `latest`: the version is `latest`
and the package is marked **unresolved**, as is an explicit `:latest`
without digest, because `latest` names no particular release (like an npm
dist-tag in a manifest, ADR-0009). Other tags are treated as the version
the author chose; that they are mutable is visible from the missing
integrity value, which is what a rule about unpinned images needs.

**Variables.** Values come only from the files: `ARG` defaults before the
first `FROM` (expanded in order, quotes removed like BuildKit does) and
`${VAR:-default}` / `${VAR-default}` fallbacks. The scan assumes no build
arguments and no environment, so `${VAR:+alt}` of an unset variable is
empty. A plain reference to a variable without a value in the file (a
build argument without default, an undeclared name, any Compose
environment variable), `${VAR:?err}` on such a variable, pattern
operations such as `${VAR#v}`, and the platform arguments BuildKit sets
automatically (`TARGETOS`, `BUILDPLATFORM`, ...) cannot be determined.
A reference with such a part is reported as an unresolved requirement
(ADR-0011): the name is the normalized image name when only the tag or
digest is unknown, otherwise the reference as written. No tag is ever
invented. `.env` files are not read, so their values (and possible
secrets) never enter the result.

**File names.** `Dockerfile`, `Containerfile`, `Dockerfile.<variant>`,
`<name>.Dockerfile` (any letter case, also for Containerfile),
`docker-compose*.yml`/`.yaml`, `compose.yml`/`.yaml` and
`compose.<variant>.yml`/`.yaml`. The BuildKit ignore files
(`Dockerfile.dockerignore`) and names with a source code or documentation
extension (`dockerfile.go`, `Dockerfile.md`) are not Dockerfiles. Other
variants, including templates such as `Dockerfile.j2`, are read and fail
to parse when they are not valid Dockerfiles, so they are never skipped
silently.

**Dockerfile parsing.** The file is read like the BuildKit parser reads
it: `escape`, `syntax` and `check` parser directives at the top only,
comment lines removed (also inside continuations), continuation lines
joined (a continuation at the end of the file is accepted), and the
bodies of here-documents of `RUN`, `COPY` and `ADD` skipped, so text in
them is never taken for an instruction. A `# syntax=` directive must name
the official frontend (`docker/dockerfile` or
`docker/dockerfile-upstream`), which is reported as a dev image; another
frontend may implement a different language, so the file fails to parse.
Unknown instructions, unknown flags on `FROM`, `COPY`, `ADD` and `RUN`
(a future flag could name another image), instructions other than `ARG`
before the first `FROM`, a file without `FROM`, invalid references,
invalid or duplicate stage names, a `FROM` that names a stage defined
later, a `COPY --from` or mount `from=` that names the current or a later
stage or an invalid stage index, and variables in `--from` or `from=`
(BuildKit rejects them) are parse errors.

**Stages.** `FROM <stage>` (matched like BuildKit, on earlier stages only;
a stage may be named like its own base image), `COPY --from=<stage or
index>`, `RUN --mount=from=<stage>` and `scratch` are first-party and are
not images. A `FROM` whose value has unknown parts and some known text
(`FROM binaries-$TARGETOS`) refers to every earlier stage whose name fits
it, if any; otherwise it is an unresolved image reference.

**Relationship and scope.** Every image is a direct dependency of the
project (the files name it). The last stage is what `docker build`
produces by default:

- images of the stages it is built on (its `FROM` chain), and images those
  stages copy files from, ship and are **production**;
- images of other stages it copies or mounts from, directly or not, are
  build-time and **dev**: their files do not ship, only what is copied;
- images mounted during `RUN` and the frontend never ship and are **dev**;
- stages it does not use may be built with `--target`; their images have
  an **unknown** scope, which counts as production.

Compose images are production. A service that has `build:` builds its own
image; its `image:` names the result and is first-party, and its
Dockerfile is scanned on its own when it is inside the target.

**Compose parsing.** One YAML document holding a mapping. Anchors,
aliases and merge keys (`<<: *base`, `<<: [*a, *b]`) are supported because
Compose files use them, but nothing is expanded wholesale: only the keys
needed (`services`, then `image` and `build` of each service) are looked
up, explicit keys win over merged ones and earlier merges over later
ones, each lookup visits a mapping at most once, merge chains are limited
to 16 levels, one mapping to 4,096 merged keys and one file to 65,536
merged mappings, so alias bombs stay cheap. The whole document is checked without following aliases: duplicate
keys (whose meaning differs between YAML libraries) and tags other than
the core YAML tags and Compose's `!reset` and `!override` are parse
errors. `!reset` removes a value. `$$` is a literal dollar sign.

**Bounds.** Files up to 8 MiB, physical Dockerfile lines up to 64 KiB (the
BuildKit limit), instructions up to 1 MiB, 1,024 stages, 4,096 image
references, 4,096 services, YAML nesting up to 64 levels, expanded values
up to 64 KiB and 16 nested substitutions. Input with NUL bytes is not a
text file and fails to parse.

**Other files.** Images that GitHub Actions workflows and actions name are
read by the adapter for those files (ADR-0030), with the same grammar and
identity. An expression there is an unknown part like a variable here.

## Consequences

- Image references appear in scan results with their exact pinning
  status, ready for rules about unpinned images (a digest present or not)
  and for the planned scanning of image contents.
- Because no advisory source covers container images, matching has
  nothing to compare them with; how a scan reports an ecosystem without
  advisory source is decided by the matching layer, not by this adapter.
- A Dockerfile that the official builder accepts can still fail to parse
  here when it uses a custom frontend or a future flag; such a file is
  reported as a gap (exit code 3) instead of being skipped. Templates
  named like Dockerfiles (`Dockerfile.j2`, `Dockerfile.tmpl`) fail to
  parse for the same reason and can be acknowledged per path.
- Scopes follow the default build target. Builds that select another
  target with `--target`, and base images whose environment changes the
  meaning of later instructions, are not modelled. `ONBUILD` triggers,
  Compose `extends` and `include`, and the merging of several Compose
  files are not evaluated: each file is read on its own.
- References that differ only in the tag next to a digest are one
  package; the first recorded tag is kept in `Resolved`.
