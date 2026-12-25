# ADR-0069: Provenance of the registries is shown, not trusted

- **Status:** Accepted
- **Date:** 2026-12-26

## Context

A release that repairs an exploited or critical vulnerability is exempt from the release cooldown only when its provenance is verified ([ADR-0022](0022-release-cooldown.md)). The exemption exists for the moment when an attacker has the most to gain: somebody who takes over a maintainer account can publish a "security fix". No source of provenance existed, so it was never granted.

PyPI ([PEP 740](https://peps.python.org/pep-0740/)) and npm publish attestations. Each is a Sigstore bundle: a signed statement that names a file by hash, a short-lived certificate that names the source repository and workflow, and an entry of a transparency log. Checked on 2026-12-26 with a few requests:

| Registry | Request | Without attestation |
| --- | --- | --- |
| PyPI | `GET /integrity/<project>/<version>/<file>/provenance`, one per file | 404 |
| npm | `GET /-/npm/v1/attestations/<name>@<version>`, one per version | 404 |

That a registry shows an attestation is a statement of the registry. It becomes evidence only when the signature, the certificate chain up to the Sigstore root and the log entry are verified. Until then whoever controls the answer can write any repository into it, with a certificate made at home; the tests of this project do that.

## Decision

1. **Nothing unverified grants the exemption.** "Verified" keeps its meaning: an attestation links the version to its source repository and build, and its signature was verified. antguard does not verify signatures yet, so no source answers "verified" and an emergency patch still fails the scan.
2. **A new status `claimed`.** With registry lookups turned on, antguard reads the attestations of a version that is too new and fixes an exploited or critical vulnerability, and shows the repository, workflow and commit as information. The blocker is `provenance_claimed`, and every text says that the signature is not verified.
3. **What can be checked is checked, and finds only contradictions.** The statement must be about exactly one file and name the recorded hash (SHA-256 for PyPI, SHA-512 for npm) and name. The repository in the certificate must equal the one of the publisher (PyPI) or of the build statement (npm). For PyPI every file that the lockfile records needs a fitting attestation, all from one repository, because any of them may be installed. A contradiction or a missing attestation gives `unverified`. No answer gives `unknown`. Each has a `provenance_reason`.
4. **A version without usable hashes is not asked about.** `requirements.txt` and `Pipfile.lock` record hashes without file names, and Yarn 2 and later has its own checksum. There is nothing to bind an attestation to, so the reason is `hash_not_recorded`.
5. **The opt-in and the privacy rules of [ADR-0068](0068-npm-release-dates.md) hold.** They now also judge PyPI names: every index and file URL that is recorded must be `pypi.org` or `files.pythonhosted.org`, and the files must have the name of the project. A file that records no index, such as `poetry.lock`, needs `registries.pypi` with only the public index, and no scanned file may name another index.
6. **Bounds.** 100 files per version, 300 requests and 2 minutes per scan, 4 MiB per answer, no redirect to another host, a stop after 5 failures in a row. Answers are not stored.

## Consequences

- Positive: a person who decides about an [exception](../release-cooldown.md#exceptions) sees which repository the release claims to come from, bound to the hash in the lockfile, and sees when there is no attestation.
- Negative: the exemption is still never granted. This is open until one of the ways below is chosen.
- The requests reveal more than those for release dates: the version too, and for PyPI file names. They are only made for the few versions that are too new and fix such a vulnerability.

## Ways to verified provenance

Numbers are from the module files published on 2026-12-26. Nothing of it was added.

| Way | Cost |
| --- | --- |
| `github.com/sigstore/sigstore-go` v1.4.2 in the client | 9 direct and 60 indirect requirements, where antguard has 16 in total, and Go 1.27.3 instead of 1.26 ([ADR-0001](0001-package-extraction-osv-scalibr.md) shows the reasons against heavy dependencies). The Sigstore root changes, so it needs either a connection to its TUF repository or a copy that is updated with releases |
| Own verification with the standard library | No dependency, but an estimated 600 to 900 lines of security-critical code: certificate chain, certificate timestamps, signature, log entry. The same work for the root. Needs an independent review |
| Verification while the official database is built, results in the signed database | No dependency and no request in the client, and it works offline. Needs the official pipeline and its signature first ([ADR-0002](0002-tuf-and-db-distribution.md)). Users then trust that pipeline |

A verified signature alone would also not be enough: it proves which repository built a file, not that this is the right repository for the package. A comparison with the repository of earlier versions, or a repository that the user names, has to be part of it.

## Alternatives considered

- **Count an attestation shown by the registry as verified.** Rejected: a registry can check attestations at upload, but antguard would then trust the registry's word, over HTTPS, for the one decision that is meant to survive a compromised publication.
- **Show nothing until signatures are verified.** Rejected: the claim, bound to the recorded hash and labelled as a claim, helps the manual check that is needed anyway.
- **Ask PyPI for all files of a version instead of the recorded ones.** Rejected: only the hashes in the lockfile say what will be installed.

## Sources

- PyPI integrity API: https://docs.pypi.org/api/integrity/
- npm provenance: https://docs.npmjs.com/generating-provenance-statements
- Certificate extensions: https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md
