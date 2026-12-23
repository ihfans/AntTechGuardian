# BuildKit Dockerfile

`Dockerfile` is copied unchanged from
[github.com/moby/buildkit](https://github.com/moby/buildkit), commit
`6cb726f20eda9d3afb13a33d62cad0175aba21d9`.

It exercises a large multi-stage build: global `ARG` defaults used in
`FROM`, a digest carried in an `ARG` default, platform arguments,
`--platform` flags, stages selected through `$TARGETOS`, `COPY --from`
and `RUN --mount=from=` on stages and images, here-documents and the
`docker/dockerfile-upstream` frontend.

License: Apache License 2.0, Copyright The BuildKit Authors. See
<https://github.com/moby/buildkit/blob/6cb726f20eda9d3afb13a33d62cad0175aba21d9/LICENSE>.
