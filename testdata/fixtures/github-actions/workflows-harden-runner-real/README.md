# harden-runner workflows

The files in `.github/workflows` are copied unchanged from
[github.com/step-security/harden-runner](https://github.com/step-security/harden-runner),
commit `2729a7c62761011636927c1fdd6ae297c79cf96c`.

They use actions by full commit SHA with and without a version comment, by
tag and by a moving name (`rc`), actions in a subdirectory of a repository,
and container images (`docker://`). The comments show why a version comment
is only a claim: the same commit of `actions/checkout` is called `v2`,
`v3.0.0` and `v4.1.1`.

License: Apache License 2.0. See
<https://github.com/step-security/harden-runner/blob/2729a7c62761011636927c1fdd6ae297c79cf96c/LICENSE>.
