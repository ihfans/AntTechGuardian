# syntax=docker/dockerfile:1.10
# escape=\
ARG REGISTRY=registry.example
ARG BASE_VERSION=1.0.0
ARG TOOLS_TAG
ARG VARIANT="slim"
ARG FULL=${BASE_VERSION}-${VARIANT}

# Build stage on a pinned digest.
FROM --platform=$BUILDPLATFORM ${REGISTRY}/antguard-fixture/builder:${BASE_VERSION}@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS build
RUN --mount=type=cache,target=/root/.cache \
    --mount=type=bind,from=registry.example/antguard-fixture/cache-seed:2.0,target=/seed \
    make build
RUN <<EOF
FROM registry.example/antguard-fixture/not-an-image:1
EOF

# A stage nothing uses: it may be built with --target.
FROM registry.example/antguard-fixture/debug:${FULL} AS debug

# Tag only from a build argument: unresolved.
FROM registry.example/antguard-fixture/tools:${TOOLS_TAG} AS tools

FROM ${REGISTRY}/antguard-fixture/runtime:${BASE_VERSION} \
  # comments inside a continuation are skipped
  AS runtime
COPY --from=build /out /app
COPY --from=registry.example/antguard-fixture/certs:3 /etc/ssl /etc/ssl
COPY --from=0 /licenses /licenses

FROM runtime
