# Contributing to AntTechGuardian

Thank you for your interest in AntTechGuardian. The project is in
**pre-alpha**: the code base, interfaces and processes are still taking shape,
so expect rough edges and breaking changes.

Bahasa Indonesia contributions and discussions are welcome too. Silakan
berdiskusi dalam Bahasa Indonesia jika lebih nyaman.

## Ways to contribute

- Report bugs and request features with
  [GitHub Issues](https://github.com/ihfans/AntTechGuardian/issues).
- Ask questions and share ideas in
  [GitHub Discussions](https://github.com/ihfans/AntTechGuardian/discussions).
- Improve documentation and translations.
- Send pull requests. Issues labelled `good first issue` are a good start.

**Security vulnerabilities must not be reported in public issues.** Follow
[SECURITY.md](SECURITY.md).

## Before you start

- For anything larger than a small fix, open an issue or discussion first so
  the approach can be agreed before you invest time.
- Read the [Code of Conduct](CODE_OF_CONDUCT.md). By participating you agree
  to follow it.

## Development setup

Requirements:

- Go (the version declared in `go.mod`).
- `make`.

The project prefers **pure Go with no CGO** (`CGO_ENABLED=0`), so that builds
stay static, reproducible and cross-platform. Please do not add dependencies
that require CGO without discussing it in an issue first.

Before opening a pull request, run:

```sh
make test lint
```

Both must pass. Pull requests that change behaviour should include tests.

## Coding guidelines

- Idiomatic, readable Go; prefer simple designs over premature abstraction.
- No placeholder or fake implementations: features must actually work.
- Never hardcode vulnerability data; use authoritative sources and keep
  provenance.
- Secure coding: never log secrets, never execute code from scanned projects.
- Every new source file starts with an SPDX header:

  ```go
  // SPDX-License-Identifier: AGPL-3.0-or-later
  ```

- New dependencies must use a license compatible with AGPL-3.0.
- Do not remove or hide the `by:sumberdev` attribution (see
  [LICENSE-ADDITIONAL-TERMS.md](LICENSE-ADDITIONAL-TERMS.md)).

## Internationalisation (i18n)

AntTechGuardian ships in **English** and **Bahasa Indonesia**.

- All user-facing strings go through the i18n message catalogue under
  `locales/`; do not hardcode user-facing text.
- When you add or change a message, update both `en` and `id`. If you cannot
  write the Indonesian text, say so in the pull request and a maintainer or
  community member will help.
- User documentation is maintained in both languages where possible.

## Commit messages

We use [Conventional Commits](https://www.conventionalcommits.org/):

```text
<type>(<optional scope>): <short summary>
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`,
`ci`, `chore`. Mark breaking changes with `!` (for example `feat(cli)!: ...`)
or a `BREAKING CHANGE:` footer. The changelog is generated from these
messages.

## Pull requests

- Keep pull requests focused on one change.
- Describe what changed and why, and link the related issue.
- Make sure `make test lint` passes and CI is green.
- Sign off your commits (see DCO below) and sign the CLA.
- A maintainer reviews every pull request before it is merged.

## Developer Certificate of Origin (DCO)

Every commit must be signed off, certifying that you wrote the change or
otherwise have the right to submit it under the project license, as described
in the [Developer Certificate of Origin 1.1](https://developercertificate.org/).
Add the sign-off with:

```sh
git commit -s
```

This adds a line like `Signed-off-by: Your Name <you@example.com>` using your
git identity.

## Contributor License Agreement (CLA)

> **DRAFT: pending legal review. Not legally binding until reviewed.**
>
> The CLA text has not been published yet. The process below describes the
> plan.

AntTechGuardian is dual licensed: AGPL-3.0-or-later with additional terms,
and a commercial license from sumberdev (see
[LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md)). To be able to offer both,
sumberdev needs permission to distribute contributions under both licenses.
For that reason all contributors will be asked to sign a CLA before their
first pull request can be merged.

Planned process:

1. The CLA is handled by [CLA Assistant](https://cla-assistant.io/), a GitHub
   integration.
2. When you open your first pull request, a bot comments with a link to the
   CLA. You sign it once with your GitHub account; it then covers your future
   contributions.
3. If you contribute on behalf of an employer, make sure you are authorised to
   do so; a corporate CLA may be required.

Key points the CLA is intended to cover (subject to legal review):

- You keep the copyright of your contribution.
- You grant sumberdev a license to use, modify and relicense your
  contribution, including under the commercial license.
- Your contribution will always remain available under the open source
  license of the project.
- You confirm you have the right to submit the contribution.

Until CLA Assistant is set up, maintainers may hold pull requests that are
not trivial (typo fixes and similar). Thank you for your patience.

## License

By contributing, you agree that your contributions are licensed under the
project license, [AGPL-3.0-or-later](LICENSE) with the
[additional terms](LICENSE-ADDITIONAL-TERMS.md), and, once signed, under the
terms of the CLA.
