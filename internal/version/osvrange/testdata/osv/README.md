<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Real OSV records used as test fixtures

Each file is an unmodified OSV record. Those of GitHub Actions are described
below; the others were returned by
`https://api.osv.dev/v1/vulns/<ID>` on 2026-12-23, the last seven in the table on
2027-01-02. The tests in
`osvrange_test.go` evaluate chosen versions against them; the expected
results are taken from each advisory's own text (summary, details and
fixed versions), not from this package.

| File | Source (OSV API, upstream) | `modified` | Data license |
| --- | --- | --- | --- |
| `GO-2021-0113.json` | https://api.osv.dev/v1/vulns/GO-2021-0113, https://vuln.go.dev/ID/GO-2021-0113.json | 2026-02-04T02:31:07Z | CC-BY-4.0 (Go vulnerability database) |
| `GO-2023-2185.json` | https://api.osv.dev/v1/vulns/GO-2023-2185, https://vuln.go.dev/ID/GO-2023-2185.json | 2026-02-04T02:59:25Z | CC-BY-4.0 (Go vulnerability database) |
| `GHSA-c2qf-rxjj-qqgw.json` | https://api.osv.dev/v1/vulns/GHSA-c2qf-rxjj-qqgw, GitHub Advisory Database | 2026-09-10T03:50:02Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-j8r2-6x86-q33q.json` | https://api.osv.dev/v1/vulns/GHSA-j8r2-6x86-q33q, GitHub Advisory Database | 2026-09-10T03:50:01Z | CC-BY-4.0 (GitHub Advisory Database) |
| `PYSEC-2023-74.json` | https://api.osv.dev/v1/vulns/PYSEC-2023-74, https://github.com/pypa/advisory-database/blob/main/vulns/requests/PYSEC-2023-74.yaml | 2023-11-08T04:12:35Z | CC-BY-4.0 (PyPA Advisory Database) |
| `RUSTSEC-2021-0003.json` | https://api.osv.dev/v1/vulns/RUSTSEC-2021-0003, https://github.com/rustsec/advisory-db/blob/osv/crates/RUSTSEC-2021-0003.json | 2026-07-17T16:00:03Z | CC0-1.0 (RustSec Advisory Database) |
| `GHSA-mrrh-fwg8-r2c3.json` | GitHub Actions export of OSV, GitHub Advisory Database | 2025-10-22T19:29:00Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-mcph-m25j-8j63.json` | GitHub Actions export of OSV, GitHub Advisory Database | 2026-09-10T03:50:09Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-p756-rfxh-x63h.json` | GitHub Actions export of OSV, GitHub Advisory Database | 2026-09-10T03:49:52Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-r79c-pqj3-577x.json` | GitHub Actions export of OSV, GitHub Advisory Database | 2026-02-22T23:25:26Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-hw6r-g8gj-2987.json` | GitHub Actions export of OSV, GitHub Advisory Database | 2023-08-30T20:47:13Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-qmg3-hpqr-gqvc.json` | GitHub Actions export of OSV, GitHub Advisory Database | 2025-10-22T19:29:23Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-5xjx-3w67-w9x9.json` | GitHub Actions export of OSV, GitHub Advisory Database | 2026-10-30T20:30:05Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-vqf5-2xx6-9wfm.json` | GitHub Actions export of OSV, GitHub Advisory Database | 2026-04-01T17:41:21Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-92cp-5422-2mw7.json` | https://api.osv.dev/v1/vulns/GHSA-92cp-5422-2mw7, GitHub Advisory Database | 2026-09-10T03:50:23Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-p845-629j-rcj6.json` | https://api.osv.dev/v1/vulns/GHSA-p845-629j-rcj6, GitHub Advisory Database | 2026-08-18T15:11:02Z | CC-BY-4.0 (GitHub Advisory Database) |
| `GHSA-rp8m-h266-53jh.json` | https://api.osv.dev/v1/vulns/GHSA-rp8m-h266-53jh, GitHub Advisory Database | 2023-11-08T04:01:15Z | CC-BY-4.0 (GitHub Advisory Database) |
| `PYSEC-2024-264.json` | https://api.osv.dev/v1/vulns/PYSEC-2024-264, https://github.com/pypa/advisory-database/blob/main/vulns/apache-airflow/PYSEC-2024-264.yaml | 2026-06-10T17:00:31Z | CC-BY-4.0 (PyPA Advisory Database) |
| `PYSEC-2025-189.json` | https://api.osv.dev/v1/vulns/PYSEC-2025-189, https://github.com/pypa/advisory-database/blob/main/vulns/torch/PYSEC-2025-189.yaml | 2026-06-10T17:02:43Z | CC-BY-4.0 (PyPA Advisory Database) |
| `PYSEC-2025-196.json` | https://api.osv.dev/v1/vulns/PYSEC-2025-196, https://github.com/pypa/advisory-database/blob/main/vulns/torch/PYSEC-2025-196.yaml | 2026-05-21T15:00:29Z | CC-BY-4.0 (PyPA Advisory Database) |
| `GHSA-f4hp-rmr7-r7v8.json` | https://api.osv.dev/v1/vulns/GHSA-f4hp-rmr7-r7v8, GitHub Advisory Database | 2026-06-09T22:11:09Z | CC-BY-4.0 (GitHub Advisory Database) |

Licenses as stated by the upstream databases:

- Go vulnerability database: entries under CC-BY-4.0
  (https://github.com/golang/vulndb#license).
- GitHub Advisory Database: CC-BY-4.0
  (https://github.com/github/advisory-database/blob/main/LICENSE.md).
- PyPA Advisory Database: CC-BY-4.0
  (https://github.com/pypa/advisory-database/blob/main/LICENSE).
- RustSec Advisory Database: CC0-1.0
  (https://github.com/rustsec/advisory-db/blob/main/LICENSE.txt), also
  recorded in the record's `database_specific.license`.

CC-BY-4.0 license text: https://creativecommons.org/licenses/by/4.0/.
The records are reproduced without changes; copyright remains with their
authors and the publishing databases.

The records were chosen to cover: a Go module (`golang.org/x/text`) and the
Go standard library (`stdlib`, two affected entries with interleaved
ranges), npm with three separate SEMVER entries including a pre-release
`introduced`, PyPI with an ECOSYSTEM range plus a `versions` list, PyPI with
a GIT range next to an ECOSYSTEM range in the same entry, and crates.io with
two intervals in one SEMVER range. The last six have bounds that are not
versions of the ecosystem: `2.6.0-NA`, `2.6.0-cu124`, `1.6.5ubuntu0.1`,
`0.9.1.3` and `9.6.0b1`.

The records of GitHub Actions were taken on 2026-12-25 from
`https://osv-vulnerabilities.storage.googleapis.com/GitHub%20Actions/all.zip`.
They cover: versions without the `v` of the tags, short versions (`41`,
`3`), a name in mixed case, a name with a path, a name that is a URL, a
listed version that is a moving tag (`1`), a GIT range next to an
ECOSYSTEM range, and a range without an end whose upper bound is only in
`last_known_affected_version_range`.
