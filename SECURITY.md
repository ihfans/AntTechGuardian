# Security Policy

AntTechGuardian is a security tool, so we take vulnerabilities in it
seriously. Thank you for helping keep the project and its users safe.

## Supported versions

The project is in **pre-alpha**. No release is supported yet, and there is no
security support guarantee for snapshot or development builds.

| Version | Supported |
| --- | --- |
| Pre-alpha (no release yet) | No |

This table will be updated when the first release is published.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
pull requests or discussions.**

Report privately using GitHub Private Vulnerability Reporting:

1. Go to the repository's
   [Security tab](https://github.com/ihfans/AntTechGuardian/security).
2. Click **Report a vulnerability**
   (direct link: <https://github.com/ihfans/AntTechGuardian/security/advisories/new>).
3. Fill in the form.

Helpful information to include:

- the affected component, version or commit;
- a description of the issue and its impact;
- steps to reproduce or a proof of concept;
- any suggested fix or mitigation.

Examples of issues we are especially interested in:

- a scan executing code from the project being scanned;
- secrets leaking into reports or logs;
- findings being dropped or hidden silently, or a CI check that fails open;
- tampering with vulnerability data, its signatures or update channel;
- vulnerabilities in the release and build pipeline.

## What to expect

These are targets, not guarantees, while the project is maintained by a small
team:

- **Initial response:** within 72 hours.
- **Coordinated disclosure:** we aim to release a fix and publish an advisory
  within 90 days of the report. We will agree on the disclosure date with you.
- We will keep you informed about progress and credit you in the advisory
  unless you prefer to remain anonymous.

Please give us a reasonable chance to fix the issue before disclosing it
publicly, and do not access or modify data that does not belong to you while
researching.

## Out of scope

- Vulnerabilities in third-party dependencies that are already publicly
  known; please report those upstream (an issue telling us to upgrade is
  welcome).
- Vulnerability data quality issues in upstream advisory databases; please
  report those to the source database.
