# KEV test data

`catalog-subset.json` holds five entries of the real CISA Known Exploited Vulnerabilities catalog:

- Source: <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>, catalog version `2026.12.22` (`dateReleased` `2026-12-22T17:44:22.387Z`), downloaded 2026-12-23.
- License: CC0 1.0, as stated by CISA at <https://www.cisa.gov/sites/default/files/licenses/kev/license.txt>. Use of the data does not authorize use of the CISA logo or the DHS seal and does not imply an endorsement by CISA or DHS.
- Changes: only entries CVE-2026-138442, CVE-2023-46604, CVE-2022-22965, CVE-2021-44228 and CVE-2015-3246 were kept, in catalog order, and `count` was set to 5 to match. Every kept value is unchanged; the file was re-serialized, so whitespace and string escaping differ from the original.

All other catalogs in the tests are synthetic and built in the test code. They use the identifiers `CVE-0000-NNNN`, which match the schema pattern but can never be assigned.
