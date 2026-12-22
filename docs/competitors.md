# Competitor and Adjacent Tool Research

Status: research snapshot as of 2026-12-22. This document should be refreshed at least once per quarter.

## How to read this document

- Every factual claim carries a source reference like `[S1]`. The full URL list is in [Sources](#sources). All sources were accessed on **2026-12-22**.
- Release versions, licenses and "last activity" dates were read from the GitHub REST API (`/repos/{owner}/{repo}` and `/repos/{owner}/{repo}/releases/latest`) on 2026-12-22, unless stated otherwise. "Last activity" means the repository `pushed_at` timestamp.
- Claims that could not be confirmed from a primary source are marked **Unverified**.
- Opinions about strengths and weaknesses are our assessment relative to the goals of AntTechGuardian, and are labelled as such ("Assessment"). They are not benchmark results.
- Vendor numbers (noise reduction, detection rates) are vendor claims and have not been independently reproduced by us.

## Scope

Tools covered, grouped by category:

| Category | Tools |
|---|---|
| SCA scanners and SBOM | Trivy, Grype, Syft, OSV-Scanner, OSV-SCALIBR |
| Dependency update bots | GitHub Dependabot, Renovate |
| Commercial SCA and supply chain platforms | Snyk Open Source, Socket, Endor Labs |
| SBOM portfolio platform | OWASP Dependency-Track |
| External exposure and active scanning (import sources, not direct competitors) | OWASP Amass, Nikto, nuclei |
| CI/CD security | zizmor, StepSecurity Harden-Runner |
| Malicious package analysis | GuardDog, OpenSSF Package Analysis, OpenSSF Malicious Packages |
| Package install firewalls | Datadog Supply-Chain Firewall, Aikido Safe Chain, Socket Firewall |

## Snapshot: releases and activity

All values from the GitHub API, read on 2026-12-22 [S1] (per-repo URLs are listed in Sources).

| Tool | Repository | License (repo) | Latest GitHub release | Release date | Last push |
|---|---|---|---|---|---|
| Trivy | aquasecurity/trivy | Apache-2.0 | v0.77.0 | 2026-12-01 | 2026-12-22 |
| Grype | anchore/grype | Apache-2.0 | v0.124.0 | 2026-12-17 | 2026-12-21 |
| Syft | anchore/syft | Apache-2.0 | v1.58.0 | 2026-12-16 | 2026-12-20 |
| OSV-Scanner | google/osv-scanner | Apache-2.0 | v2.8.1 | 2026-12-22 | 2026-12-22 |
| OSV-SCALIBR | google/osv-scalibr | Apache-2.0 | v0.5.4 | 2026-11-26 | 2026-12-22 |
| Dependabot (core) | dependabot/dependabot-core | MIT | v0.409.0 | 2026-12-14 | 2026-12-22 |
| Renovate | renovatebot/renovate | AGPL-3.0 | 45.49.0 | 2026-12-22 | 2026-12-22 |
| Snyk CLI | snyk/cli | Apache-2.0 (LICENSE file) | v1.1310.0 | 2026-12-18 | 2026-12-22 |
| Socket CLI | SocketDev/socket-cli | MIT (LICENSE file) | v1.1.146 (latest GitHub release object) | 2026-07-24 | 2026-12-22 |
| Socket Firewall Free | SocketDev/sfw-free | PolyForm Shield 1.0.0 based (LICENSE.md) | v1.16.1 | 2026-12-01 | 2026-12-01 |
| Dependency-Track | DependencyTrack/dependency-track | Apache-2.0 | 5.2.3 | 2026-12-09 | 2026-12-22 |
| OWASP Amass | owasp-amass/amass | Apache-2.0 (LICENSE file) | v5.1.3 | 2026-10-25 | 2026-12-22 |
| Nikto | sullo/nikto | GPL-3.0 for code; database files under separate terms (COPYING) | 2.6.1 | 2026-07-31 | 2026-12-15 |
| nuclei | projectdiscovery/nuclei | MIT | v3.11.1 | 2026-08-08 | 2026-12-22 |
| zizmor | zizmorcore/zizmor | MIT | v1.33.1 | 2026-11-22 | 2026-12-22 |
| Harden-Runner | step-security/harden-runner | Apache-2.0 | v2.24.1 | 2026-12-18 | 2026-12-18 |
| GuardDog | DataDog/guarddog | Apache-2.0 | v3.2.0 | 2026-08-12 | 2026-12-04 |
| Supply-Chain Firewall | DataDog/supply-chain-firewall | Apache-2.0 | v4.2.2 | 2026-12-11 | 2026-12-16 |
| Aikido Safe Chain | AikidoSec/safe-chain | AGPL or commercial (dual, LICENSE file) | 1.5.32 | 2026-12-21 | 2026-12-21 |
| OpenSSF Package Analysis | ossf/package-analysis | Apache-2.0 | rel-39 | 2026-12-14 | 2026-12-18 |
| OpenSSF Malicious Packages | ossf/malicious-packages | Apache-2.0 | no GitHub releases (data repo) | n/a | 2026-12-22 |

Notes:

- The Socket CLI is distributed through npm; the GitHub "latest release" object may lag the npm package version. The current npm version is **Unverified**.
- Endor Labs and Snyk platform backends are closed source, so no repository data applies to them. The Endor Labs CLI (`endorctl`) has no public GitHub repository under `endorlabs/endorctl` (API returned 404).

---

## 1. SCA scanners and SBOM generators

### Trivy (Aqua Security)

- **What it is:** a single-binary scanner. Targets listed in the README: container image, filesystem, remote git repository, virtual machine image, Kubernetes. Scanners: OS packages and dependencies (SBOM), known vulnerabilities, IaC misconfiguration, secrets, licenses [S2].
- **License:** Apache-2.0 [S1].
- **Data sources:** per-ecosystem advisories, for example Alpine secdb, Debian Security Bug Tracker/OVAL, Ubuntu CVE Tracker, and GitHub Advisory Database for many language ecosystems. The docs state Trivy "only consumes security advisories from the sources listed" [S3].
- **Offline/air-gap:** "Trivy's Vulnerability, Java, and Checks Bundle are packaged as OCI images and stored in public container registries", and can be self-hosted in an internal registry; a VEX Hub copy can also be hosted internally [S4].
- **VEX:** supported, but documented as "EXPERIMENTAL. This feature might change without preserving backwards compatibility" [S5].
- **Prioritisation:** the vulnerability scanner docs do not mention EPSS, CISA KEV or reachability [S3]. Whether Trivy uses EPSS/KEV anywhere else is **Unverified**.
- **March 2026 supply chain incident** (per Aqua's own advisory blog [S6]):
  - Late February 2026: attackers exploited a GitHub Actions misconfiguration and obtained a privileged token. A credential rotation on 2026-03-01 was incomplete.
  - 2026-03-19: `trivy-action` and `setup-trivy` version tags were force-pushed to malicious commits, and a malicious Trivy binary v0.69.4 was published via a compromised service account. The malicious entrypoint harvested CI secrets (cloud, SSH, Kubernetes, Docker, Git credentials).
  - 2026-03-22: malicious Docker Hub images tagged 0.69.5 and 0.69.6 were published.
  - Aqua's advisory gives both "76 of 77" and "75" for the number of affected `trivy-action` tags; v0.35.0 was not affected.
  - Aqua's recommended mitigation includes pinning actions to full commit SHAs: "Pinning to full commit SHAs remains the only truly immutable protection."
- **Assessment (strengths):** very broad target coverage in one binary; OCI-distributed database that is easy to mirror; large adoption (about 41k GitHub stars [S1]).
- **Assessment (weaknesses relative to AntTechGuardian):** no documented EPSS/KEV prioritisation or reachability in the vulnerability scanner docs; VEX still experimental; the 2026 incident shows release and CI action integrity is a product feature for a security tool.
- **Pricing:** open source; Aqua sells a separate commercial platform (pricing not researched, **Unverified**).

### Grype (Anchore)

- **What it is:** vulnerability scanner for container images, filesystems and SBOMs ("Scan an SBOM for even faster vulnerability detection") [S7].
- **License:** Apache-2.0 [S1].
- **Ecosystems:** major OS package ecosystems (Alpine, Debian, RHEL, ...) and language packages (Python, Java, Go, ...) [S7].
- **Prioritisation and VEX:** README lists "Threat & risk prioritization with EPSS, KEV, and risk scoring" and "OpenVEX support for filtering and augmenting scan results" [S7].
- **Offline database:** not described on the pages we read; offline DB workflow is **Unverified** in this snapshot.
- **Assessment:** fast, SBOM-first, already combines EPSS and KEV. Weaknesses for our goals: separate tool from Syft; no remediation engine, reachability or history in the open source tool (dashboard and history are part of Anchore's commercial offering, **Unverified** in this snapshot).

### Syft (Anchore)

- **What it is:** SBOM generator for container images, filesystems and archives; OCI, Docker and Singularity images; "dozens of packaging ecosystems" including apk, dpkg, RPM, Go, Python, Java, JavaScript, Ruby, Rust, PHP and .NET [S8].
- **Formats:** CycloneDX, SPDX and Syft JSON, with format conversion; can "Create signed SBOM attestations using the in-toto specification" [S8]. Exact supported spec versions were not listed on the README (**Unverified** here).
- **License:** Apache-2.0 [S1].
- **Assessment:** one of the strongest open SBOM generators; AntTechGuardian should interoperate with its output rather than compete on breadth of binary cataloguing in early phases.

### OSV-Scanner (Google)

- **What it is:** CLI front end to OSV.dev data; uses OSV-SCALIBR "under the hood" [S9].
- **License:** Apache-2.0 [S1].
- **Guided remediation (Experimental):** npm (`package-lock.json` in-place, `package.json` relock) and Maven (`pom.xml` override). The README warns it "can be risky when run on untrusted projects" because it may trigger package manager scripts [S9].
- **Container scanning:** "layer-aware scanning for container images"; OS packages on Alpine, Debian, Ubuntu; language dependencies for Go, Java, Node and Python [S9].
- **Call analysis:** can check whether a vulnerable function is actually used, to reduce false positives [S9]. The README page we read did not name govulncheck; its use for Go call analysis is **Unverified** in this snapshot.
- **Offline mode:** "No network connection is required after the initial database download" [S9].
- **License scanning:** via deps.dev data, with an SPDX allow-list flag [S9].
- **Prioritisation:** EPSS/KEV risk scoring is not described on the README (**Unverified** whether present elsewhere).
- **Assessment:** precise per-ecosystem version ranges from OSV, offline mode and layer attribution are worth matching. Remediation is limited to two ecosystems and experimental; no server, history or rich policy engine is described.

### OSV-SCALIBR (Google)

- **What it is:** "Software Composition Analysis Library", an extensible Go library (plus a `scalibr` binary) for inventory extraction, vulnerability detection, container layer analysis and guided remediation for transitive vulnerabilities [S10].
- **Formats:** SPDX v2.3 (JSON, YAML, tag-value) and CycloneDX JSON; `--sbom-timestamp` and `--deterministic-ids` flags for reproducible output [S10].
- **Platform:** Linux-focused; Windows and Mac support experimental [S10].
- **License:** Apache-2.0 [S1].
- **Assessment:** relevant as a potential Go dependency or reference design for extractors (licence-compatible with AGPL-3.0 projects). "Not all OSV-SCALIBR functionality is available via OSV-Scanner yet" [S10].

## 2. Dependency update bots

### GitHub Dependabot

- **What it is:** GitHub-native alerts and automated update pull requests. Security updates open a PR to the minimum fixed version; grouped security updates are supported per ecosystem ("Dependabot will not group dependencies from different package ecosystems together") [S11].
- **Transitive dependencies:** "Dependabot can't update an indirect or transitive dependency if doing so would also require updating the parent dependency" for most ecosystems; npm and NuGet have special handling [S11].
- **Data source:** alerts come from the GitHub Advisory Database; "Only advisories reviewed by GitHub trigger alerts" [S12]. The alerts docs mention EPSS scores as a prioritisation factor [S12].
- **Ecosystems:** a long list including Bundler, Cargo, Composer, Conda, Docker, GitHub Actions, Go modules, Gradle, Maven, npm, NuGet, pip, pnpm, poetry and more [S13].
- **License:** dependabot-core is MIT [S1]; the hosted service is part of GitHub.
- **Pricing:** the docs pages read do not state pricing; assigning alerts "requires a license for GitHub Code Security or GitHub Advanced Security" [S12]. Free availability of alerts on all repositories is **Unverified** in this snapshot.
- **Assessment:** zero setup on GitHub, but tied to GitHub; cannot run as a local or cross-platform CLI; limited transitive fixes.

### Renovate (Mend)

- **What it is:** dependency update automation. Platforms: Azure DevOps, AWS CodeCommit, Bitbucket Cloud and Server, Forgejo, Gerrit (experimental), Gitea, GitHub, GitLab. Features include scheduling, monorepo detection, shareable presets and replacement PRs [S14].
- **License:** "Renovate is licensed under the GNU Affero General Public License" [S14]; repository reports AGPL-3.0 [S1]. Self-hosted via npm or container images, or as the Mend-hosted app [S14].
- **Security-relevant options:** `automerge`, `schedule`, `groupName`, `minimumReleaseAge`, `vulnerabilityAlerts` and `osvVulnerabilityAlerts` exist in the configuration reference; `osvVulnerabilityAlerts` has a "Malicious package detection and protection" subsection [S15]. `minimumReleaseAge` exists to give "security researchers and automated tools time" to catch malicious packages [S16].
- **Assessment:** best-in-class update orchestration and proof that an AGPL project can be widely adopted. Its focus is updating, not explaining risk. AntTechGuardian should export recommendations that Renovate can consume rather than reimplement its scheduling engine.

## 3. Commercial SCA and supply chain platforms

### Snyk Open Source

- **What it is:** commercial SCA with CLI, IDE and SCM integrations. CLI source is public under Apache-2.0 [S1].
- **Data flow:** `snyk test` has a `--print-deps` option to print the dependency tree "before sending it for analysis", which indicates the dependency tree is sent to Snyk for analysis [S17]. The exact payload and retention policy are **Unverified** in this snapshot.
- **Reachability:** GA for Java (Maven, Gradle), JavaScript/TypeScript (npm, Yarn, pnpm), Python (pip, poetry, pipenv); C# (NuGet, paket) Early Access [S18].
- **Pricing (from the plans page [S19]):** Free $0 with test limits listed as Open Source 200, Code 100, IaC 300, Container 100 and 5 projects (the page does not clearly state whether the Open Source limit is monthly); Team "starts at $25/month" covering "up to 10 developers"; Enterprise uses prepaid credits (1 credit = $1), with Open Source at 1.0 credit per Active Contributor per day.
- **Assessment:** strong developer UX and fix PRs; weaknesses for our target users are cloud dependency, quotas, cost at scale and vendor lock-in.

### Socket

- **What it is:** supply chain security focused on package behaviour. PR checks flag install scripts, privileged API usage ("shell, network, filesystem, and environment variables"), obfuscated code, known malware, telemetry, native code, typosquats, protestware and more [S20].
- **CLI:** `socket npm`/`socket npx` wrappers, `socket fix`, `socket patch`, `socket scan create`, `socket ci`, `socket cdxgen` for SBOMs. Ecosystems: npm/pnpm/yarn, pip/uv, cargo; Go, Ruby and .NET in Enterprise. Scanning commands need an API token [S21].
- **Reachability:** three tiers: full application reachability (`--reach`), precomputed reachability, and dependency reachability. Full analysis downloads an engine each run and needs access to `api.socket.dev` [S21].
- **Socket Firewall:** Free edition is a command prefix (`sfw npm install`) for npm, yarn, pnpm, pip, uv and cargo on public registries, "Free for all users"; Enterprise adds policies, private registries and a "registry mode" persistent service, plus Go, Maven, Gradle, Ruby and NuGet [S22]. The free binary's licence is based on PolyForm Shield 1.0.0, which is source-available rather than OSI open source [S23].
- **Pricing:** socket.dev/pricing returned HTTP 403 to our fetcher. Third-party aggregators report Free, Team ($25 per seat per month), Business ($50) and Enterprise (custom) tiers, but these figures are **Unverified**.
- **Assessment:** leader in behavioural malicious-package detection. Relies on Socket's cloud API for most features.

### Endor Labs

- **What it is:** closed-source commercial platform. Reachability documentation describes three levels: function-level (requires "Successful project build and client call graph generation"), dependency-level, and pre-computed (manifest-based fallback) [S24].
- **Languages:** the language-scanning page marks reachability "Yes" for Java, Python, JavaScript, Go, .NET (C#), Kotlin, Gosu, Scala, Ruby and "No" for C/C++, Rust, Swift/Objective-C, PHP [S25]. Other Endor Labs doc pages surfaced in search give a different list (for example JavaScript limited to package level), so the exact per-language coverage is **Unverified**.
- **Claims:** the homepage cites customer case studies with "97% fewer findings" and "99.1% fewer findings" [S26]. These are vendor-reported; we found no independent benchmark (**Unverified**).
- **Other features:** malicious package detection and a package firewall are listed as use cases; "Upgrades & Remediation" is listed [S26]. Detailed upgrade impact analysis was not described on the pages read (**Unverified**).
- **Pricing:** not published on the homepage; trial and demo offered [S26].
- **Assessment:** the reachability depth benchmark in this market. AntTechGuardian's differentiation is open, auditable reachability evidence and local-first operation.

## 4. SBOM portfolio platform

### OWASP Dependency-Track

- **What it is:** "intelligent Component Analysis platform" that ingests SBOMs to track risk across a portfolio [S27].
- **Version line:** v5 is the main branch; the repository states "v4 reached end-of-life in December 2026" [S27]. Latest release 5.2.3 (2026-12-09) [S1].
- **Features (v4.14 docs [S28]):** reads and writes CycloneDX; "Consumes and produces CycloneDX Vulnerability Exploitability Exchange (VEX)"; global and per-project policy engine; notifications (Slack, Teams, Mattermost, webhooks, email, Jira); EPSS; API-first with OpenAPI.
- **Data sources [S28]:** NVD, GitHub Advisories, OSV, Sonatype OSS Index, Snyk, Trivy, VulnDB.
- **KEV:** not mentioned in the v4.14 docs; the v5 repository contains a `kev-data-source` directory [S27], so KEV support in v5 is likely but **Unverified**.
- **SPDX ingestion:** not listed in the v4.14 docs [S28] (**Unverified** for v5).
- **Stack:** Java/Maven, separate frontend repository, Docker Compose quickstart [S27].
- **Assessment:** trusted OWASP flagship-style portfolio server. Needs other tools to generate SBOMs. Our assessment is that it is heavier to operate than a single Go binary; resource usage was not measured by us.

## 5. External exposure and active scanning (import sources)

AntTechGuardian does not perform active scanning. These tools are treated as input producers whose results are imported and correlated with KEV/EPSS.

### OWASP Amass

- **What it is:** "In-depth attack surface mapping and asset discovery" using "open source information gathering and active reconnaissance techniques" [S29]. Written in Go, Apache-2.0 [S29].
- **Data model:** an Asset Database (PostgreSQL documented; "Triples" page) and the Open Asset Model with 21 asset types (e.g. FQDN, IPAddress, Netblock, TLSCertificate), 5 relation types and 4 property types [S30].
- **Latest release:** v5.1.3 (2026-10-25) [S1].
- **Assessment:** output is an asset inventory, not prioritised risk. Exact output formats for import were not documented on the pages read (**Unverified**); an importer should be built against pinned versions and golden files.

### Nikto

- **What it is:** web server scanner (Perl) with tuning, evasion and mutation options [S31].
- **Output formats:** csv, json, htm, sql, sqld, txt, xml [S31].
- **License:** code under GPL-3.0; database files "are NOT licensed under the GPL and may only be distributed as part of the official Nikto package" [S31]. This matters: AntTechGuardian must not bundle Nikto's database.
- **Latest release:** 2.6.1 (2026-07-31) [S1].
- **Assessment:** signature-based findings should be labelled as third-party scanner suspicions until version evidence is strong. False-positive rates were not measured by us (**Unverified**).

### nuclei (ProjectDiscovery)

- **What it is:** "a modern, high-performance vulnerability scanner that leverages simple YAML-based templates"; protocols include TCP, DNS, HTTP, SSL, WHOIS, JavaScript, Code, headless, websocket and file [S32].
- **Output:** JSON, JSONL, SARIF, Markdown (plus CSV and PDF in the flag reference) [S32].
- **License:** MIT [S32].
- **Assessment:** JSONL/SARIF output makes it the easiest active-scan source to import.

## 6. CI/CD security

### zizmor

- **What it is:** static analysis for CI/CD, covering "GitHub Actions, Dependabot, and pre-commit" [S33]. MIT [S1].
- **Audits:** 43 audit rules listed, including `template-injection`, `dangerous-triggers`, `cache-poisoning`, `artipacked`, `impostor-commit`, `ref-confusion`, `unpinned-uses`, `known-vulnerable-actions`, `excessive-permissions`, `secrets-inherit`, `typosquat-uses`, `dependabot-cooldown`, `use-trusted-publishing` [S34].
- **Output formats:** SARIF output was not stated on the README page we read (**Unverified** in this snapshot).
- **Assessment:** the reference rule set for workflow analysis. Our CI rules should be tested against shared fixtures for any category where we claim parity.

### StepSecurity Harden-Runner

- **What it is:** runtime agent that "works like an EDR for GitHub Actions runners": egress monitoring with per-step attribution, baselines and anomaly detection, domain-allowlist blocking [S35].
- **Tiers [S35]:** Community (free) covers public repositories on GitHub-hosted runners. Enterprise (paid) adds private repositories, self-hosted runners, file and process visibility, policy store and SIEM integration. On self-hosted runners without Enterprise "the action does nothing". Windows and macOS hosted runners: audit mode only.
- **Track record:** the README states Harden-Runner detected the tj-actions/changed-files compromise (CVE-2025-30066), and lists the Trivy compromise among other incidents [S35].
- **Assessment:** shows that runtime egress control catches compromised actions that static analysis cannot. Free tier limits make a self-hostable alternative or documented integration valuable.

## 7. Malicious package analysis

### GuardDog (Datadog)

- **What it is:** CLI that "identifies malicious PyPI and npm packages, Go modules, Rust crates, RubyGems, GitHub actions, or VSCode extensions" [S36].
- **Techniques:** YARA rules on source code, registry metadata heuristics, capability-plus-indicator risk correlation; extraction runs in a kernel-level sandbox (Landlock on Linux, Seatbelt on macOS). JSON output for all commands; SARIF for `verify` [S36].
- **License:** Apache-2.0 [S1].
- **Assessment:** good reference for heuristic categories. Whether Semgrep is still used for detection is **Unverified** (the README we read describes YARA).

### OpenSSF Package Analysis

- **What it is:** dynamic analysis of packages "inside a sandbox" (gVisor), observing file access, network connections and commands; results stored in a public BigQuery dataset [S37].
- **Ecosystems:** not listed on the README read; examples are PyPI (**Unverified** for the full list) [S37].
- **License:** Apache-2.0 [S1].

### OpenSSF Malicious Packages

- **What it is:** repository of malicious package reports "consumable via the Open Source Vulnerability (OSV) format", for any OSV-supported ecosystem; "closely related to the OpenSSF Package Analysis project" [S38].
- **Note:** the README did not describe the `MAL-` identifier scheme or how OSV.dev ingests the reports; OSV.dev does serve `MAL-` records (example: MAL-2026-11770 surfaced in search results [S39]), but the ingestion pipeline is **Unverified** in this snapshot.
- **Assessment:** the primary public, licence-friendly malware feed for AntTechGuardian.

## 8. Package install firewalls

### Datadog Supply-Chain Firewall (scfw)

- **What it is:** Go CLI that blocks installation of known-malicious npm and PyPI packages, "primarily for use by engineers to protect their development workstations" [S40].
- **Package managers:** npm, pip, Poetry; uv, Yarn, pnpm and Bun in proxy mode only [S40].
- **Modes:** `scfw run --` wrapper or shell aliases via `scfw configure`; an "invocation-scoped proxy" mode [S40].
- **Data:** local mode uses Datadog's open malicious-software-packages dataset plus the OSV.dev API; the Datadog Code Security backend adds Datadog threat intelligence and central policy. "no package source code is ever reported to Datadog" [S40].
- **License:** Apache-2.0 [S1].

### Aikido Safe Chain

- **What it is:** local proxy that intercepts npm and PyPI package downloads, wired in through shell aliases or, with `--ci`, PATH shims [S41].
- **Package managers:** npm, npx, yarn, pnpm, pnpx, rush, bun, pip, uv, poetry, pipx, pdm and others [S41].
- **Data:** checks against "Aikido Intel - Open Sources Threat Intelligence"; "Free to use, no tokens required" [S41].
- **Minimum package age:** blocks versions newer than 48 hours by default, configurable [S41].
- **License:** dual AGPL and commercial: "This program is offered under a commercial and under the AGPL license" (LICENSE file) [S1].

### Socket Firewall

See [Socket](#socket). Free edition is a per-command wrapper; Enterprise adds a persistent registry mode suited to Docker, Kubernetes or on-premise deployment [S22].

- **Assessment for all firewalls:** per-machine wrappers are easy to forget or bypass; organisation-wide enforcement is either commercial (Socket Enterprise registry mode, Datadog backend) or absent. A self-hosted, offline-capable registry proxy is a real gap in open source.

---

## Industry context relevant to the comparison

- **NVD enrichment change:** starting 2026-04-15, NIST prioritises enrichment for CVEs in CISA KEV (goal: "within one business day of receipt"), software used by the US federal government, and EO 14028 critical software. Other CVEs are labelled "Lowest Priority - not scheduled for immediate enrichment"; backlogged CVEs with an NVD publish date before 2026-03-01 move to "Not Scheduled". NIST "will no longer routinely provide a separate severity score" for CVEs already scored by a CNA [S42]. Secondary reports put the reclassified backlog at about 29,000 CVEs (**Unverified** against NIST).
- **EU Cyber Resilience Act:** "As of 11 September 2026, manufacturers are required to report actively exploited vulnerabilities and severe incidents"; reporting obligations for open-source software stewards under Article 24(3) apply from 11 December 2027 [S43]. Main CRA obligations from 11 December 2027 per secondary sources (**Unverified** against the Commission page we read).
- **Security tools as targets:** the Trivy incident [S6] and the tj-actions/changed-files compromise referenced by StepSecurity [S35].

## Comparison matrix

Legend: **Yes** = documented; **Partial** = limited, experimental or only some ecosystems; **No** = not documented on the sources read; **Paid** = only in a paid tier; **?** = Unverified. Cells summarise documentation, not benchmarks; re-verify before any marketing use.

### SCA and platforms

| Capability | Trivy | Grype + Syft | OSV-Scanner | Dependabot | Renovate | Snyk | Socket | Endor Labs | Dependency-Track | AntTechGuardian (target) |
|---|---|---|---|---|---|---|---|---|---|---|
| Open source (OSI) | Yes | Yes | Yes | Partial (core MIT, service closed) | Yes (AGPL) | Partial (CLI only) | Partial (CLI MIT) | No | Yes | Yes (AGPL-3.0) |
| Local / offline scanning | Yes [S4] | ? | Yes [S9] | No | Partial (self-host) | No (cloud analysis) [S17] | No | No | Yes (self-hosted) | Yes |
| Generate SBOM | Yes [S2] | Yes [S8] | Partial (via SCALIBR) [S10] | ? | No | ? | Partial (`cdxgen`) [S21] | ? | No | Yes |
| Scan SBOM input | ? | Yes [S7] | ? | No | No | ? | ? | ? | Yes [S27] | Yes |
| EPSS / KEV prioritisation | No (not in docs) [S3] | Yes [S7] | ? | Partial (EPSS) [S12] | No | ? | ? | ? | Partial (EPSS) [S28] | Yes |
| Reachability | No (not in docs) [S3] | No | Partial [S9] | ? | No | Partial (4 languages) [S18] | Yes [S21] | Yes [S24] | No | Partial, then expanded |
| Malicious package detection | ? | ? | ? | ? | Partial (OSV) [S15] | ? | Yes [S20] | Yes [S26] | ? | Yes (public data + heuristics) |
| Transitive remediation | No | No | Partial (npm, Maven, experimental) [S9] | Partial [S11] | Partial (updates) | ? | Yes (`fix`) [S21] | ? | No | Yes |
| Policy engine | ? | ? | ? | No | Partial (config rules) | ? | Paid [S22] | ? | Yes [S28] | Yes |
| VEX | Partial (experimental) [S5] | Yes (OpenVEX) [S7] | ? | No | No | ? | ? | ? | Yes (CycloneDX VEX) [S28] | Yes |
| Self-hosted dashboard | No | Paid (?) | No | No | Paid (Mend app) | No | No | No | Yes | Yes |

### Adjacent tools

| Capability | Amass | Nikto | nuclei | zizmor | Harden-Runner | Firewalls (scfw, Safe Chain, sfw Free) | Socket Firewall Enterprise | AntTechGuardian (target) |
|---|---|---|---|---|---|---|---|---|
| External asset enumeration | Yes [S29] | No | No | No | No | No | No | No (import only) |
| Active web probing | Partial (active recon) [S29] | Yes [S31] | Yes [S32] | No | No | No | No | No (import only) |
| KEV/EPSS prioritisation of external assets | No | No | No | No | No | No | No | Yes |
| Static CI workflow analysis | No | No | No | Yes [S34] | No | No | No | Yes |
| Runtime CI egress control | No | No | No | No | Yes (Linux hosted; self-hosted Paid) [S35] | No | No | Partial, then expanded |
| Block package before install | No | No | No | No | Partial (Secure Registry) [S35] | Yes [S40][S41][S22] | Yes [S22] | Yes |
| Self-hosted organisation registry proxy | No | No | No | No | No | No (per-invocation proxies) | Paid [S22] | Yes |
| Machine-readable output for import | ? | Yes (json, xml, csv) [S31] | Yes (JSONL, SARIF) [S32] | ? | n/a | n/a | n/a | Yes |

## Implications for AntTechGuardian

1. **Release integrity is a feature.** The Trivy incident [S6] shows mutable tags and incompletely rotated credentials can turn a security tool into an attack vector. Our releases must be immutable and signed, and our CI action documentation must tell users to pin by full commit SHA.
2. **Do not depend on NVD scores.** With NIST no longer routinely scoring CNA-scored CVEs [S42], severity should come from CNA, GHSA and OSV first, with NVD as a supplement and an explicit "score unavailable" state.
3. **OSV data and OSV-SCALIBR are natural building blocks.** Both are Apache-2.0 [S1] and therefore compatible with an AGPL-3.0 project; reusing them avoids rebuilding extractors.
4. **Malware detection from public data is feasible today.** OpenSSF Malicious Packages publishes OSV-format reports [S38], and GuardDog [S36] gives a heuristic catalogue to learn from without copying code blindly.
5. **Open, auditable reachability is the differentiator against commercial tools.** Snyk, Socket and Endor Labs all offer reachability [S18][S21][S24], but backed by closed engines and vendor-reported noise claims [S26]. Our evidence chain must be inspectable, and we must publish benchmarks before claiming superiority.
6. **The open source gap is the organisation-level firewall.** Free firewalls are per-command wrappers or invocation-scoped proxies [S22][S40][S41]; persistent registry mode is commercial [S22]. A self-hosted, offline-capable registry proxy fills a real gap.
7. **Treat CI as a dependency.** zizmor's 43 audits [S34] are the static baseline; Harden-Runner [S35] shows runtime egress control catches what static analysis misses.
8. **Interoperate, do not replace, where others are strong.** Import Syft SBOMs [S8], Dependency-Track-compatible uploads [S28], nuclei/Nikto/Amass results [S29][S31][S32], zizmor SARIF; export recommendations consumable by Renovate [S14].
9. **Licence hygiene for imports.** Nikto's database is not GPL and cannot be redistributed outside the official package [S31]; Socket Firewall Free is source-available, not OSI open source [S23]. We only parse user-supplied outputs and never bundle third-party rule databases.
10. **CRA timelines create demand for SBOM, VEX and vulnerability reporting evidence** from 11 September 2026 onward [S43].

## Sources

All accessed 2026-12-22.

| ID | Source |
|---|---|
| S1 | GitHub REST API, repository and latest-release endpoints for: https://github.com/aquasecurity/trivy, https://github.com/anchore/grype, https://github.com/anchore/syft, https://github.com/google/osv-scanner, https://github.com/google/osv-scalibr, https://github.com/dependabot/dependabot-core, https://github.com/renovatebot/renovate, https://github.com/snyk/cli, https://github.com/SocketDev/socket-cli, https://github.com/SocketDev/sfw-free, https://github.com/DependencyTrack/dependency-track, https://github.com/owasp-amass/amass, https://github.com/sullo/nikto, https://github.com/projectdiscovery/nuclei, https://github.com/zizmorcore/zizmor, https://github.com/step-security/harden-runner, https://github.com/DataDog/guarddog, https://github.com/DataDog/supply-chain-firewall, https://github.com/AikidoSec/safe-chain, https://github.com/ossf/package-analysis, https://github.com/ossf/malicious-packages (including LICENSE files) |
| S2 | https://github.com/aquasecurity/trivy (README) |
| S3 | https://trivy.dev/docs/latest/scanner/vulnerability/ |
| S4 | https://trivy.dev/docs/latest/advanced/air-gap/ |
| S5 | https://trivy.dev/docs/latest/supply-chain/vex/ |
| S6 | https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know |
| S7 | https://github.com/anchore/grype (README) |
| S8 | https://github.com/anchore/syft (README) |
| S9 | https://github.com/google/osv-scanner (README) |
| S10 | https://github.com/google/osv-scalibr (README) |
| S11 | https://docs.github.com/en/code-security/dependabot/dependabot-security-updates/about-dependabot-security-updates |
| S12 | https://docs.github.com/en/code-security/dependabot/dependabot-alerts/about-dependabot-alerts |
| S13 | https://docs.github.com/en/code-security/dependabot/ecosystems-supported-by-dependabot/supported-ecosystems-and-repositories |
| S14 | https://docs.renovatebot.com/ |
| S15 | https://docs.renovatebot.com/configuration-options/ |
| S16 | https://docs.renovatebot.com/key-concepts/minimum-release-age/ |
| S17 | https://docs.snyk.io/developer-tools/snyk-cli/commands/test (via search result excerpt) |
| S18 | https://docs.snyk.io/manage-risk/prioritize-issues-for-fixing/reachability-analysis |
| S19 | https://snyk.io/plans/ |
| S20 | https://docs.socket.dev/docs/socket-for-github |
| S21 | https://github.com/SocketDev/socket-cli (README) |
| S22 | https://docs.socket.dev/docs/socket-firewall-overview |
| S23 | https://github.com/SocketDev/sfw-free (LICENSE.md) |
| S24 | https://docs.endorlabs.com/scan/sca/reachability-analysis |
| S25 | https://docs.endorlabs.com/scan-with-endorlabs/language-scanning/ |
| S26 | https://www.endorlabs.com/ |
| S27 | https://github.com/DependencyTrack/dependency-track (README) |
| S28 | https://docs.dependencytrack.org/ (v4.14 documentation) |
| S29 | https://github.com/owasp-amass/amass (README) |
| S30 | https://owasp-amass.github.io/docs |
| S31 | https://github.com/sullo/nikto (README and COPYING) |
| S32 | https://github.com/projectdiscovery/nuclei (README) |
| S33 | https://github.com/zizmorcore/zizmor (README) |
| S34 | https://docs.zizmor.sh/audits/ |
| S35 | https://github.com/step-security/harden-runner (README) |
| S36 | https://github.com/DataDog/guarddog (README) |
| S37 | https://github.com/ossf/package-analysis (README) |
| S38 | https://github.com/ossf/malicious-packages (README) |
| S39 | https://osv.dev/vulnerability/MAL-2026-11770 (surfaced in search results, not opened) |
| S40 | https://github.com/DataDog/supply-chain-firewall (README) |
| S41 | https://github.com/AikidoSec/safe-chain (README) |
| S42 | https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth |
| S43 | https://digital-strategy.ec.europa.eu/en/policies/cra-reporting |
