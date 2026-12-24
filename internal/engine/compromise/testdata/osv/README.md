<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Real malicious package records used as test fixtures

Each file is an unmodified OSV record from the ecosystem exports of
https://osv.dev, downloaded on 2026-12-23. The records are metadata only:
names, versions, descriptions, hashes and references. No malicious file or
package is stored here, and the tests never download anything.

| File | Incident | Why it was chosen |
| --- | --- | --- |
| `MAL-2025-47141.json` | `@ctrl/tinycolor`, the npm worm of September 2025 | names a campaign, but no kind of secret, only "all secrets" |
| `MAL-2026-17319.json` | `bfox-build-utils` on PyPI | the text describes a planted GitHub Actions workflow and stolen GitHub credentials |
| `MAL-2026-22022.json` | `create-shopnex-app` on npm | hashes of files, stolen npm token |
| `MAL-2025-731.json` | `abha` on npm | the text gives no details |

Source: OpenSSF Malicious Packages
(https://github.com/ossf/malicious-packages), Apache-2.0. The records are
reproduced without changes; copyright remains with their authors.
