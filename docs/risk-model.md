# Risk model (`risk-model/v1`, draft)

> **Not implemented yet.** This document describes the planned risk model so it can be reviewed before code is written. No version of `antguard` computes risk levels today. When the model is implemented, this file becomes the normative, versioned specification and every finding will reference the model version used.

## Goals

Severity alone is not enough to prioritise work. AntTechGuardian will assign each finding a **risk level** using transparent, documented **decision rules** (similar in spirit to CISA's SSVC), not a weighted average of scores. Anyone must be able to see why a finding got its level.

## Risk levels

`Critical`, `High`, `Medium`, `Low`, `Informational`, `Unknown`.

`Unknown` is a real outcome: it means the inputs needed to decide are missing.

## Input signals (planned)

- CVSS base score and vector (v3.1 and v4.0)
- EPSS probability and percentile
- CISA Known Exploited Vulnerabilities (KEV) membership, including the `knownRansomwareCampaignUse` flag
- Availability of a public exploit, with its source
- SSVC decision points from CISA Vulnrichment, when available
- Malicious package flag
- End-of-life status of the component
- Certainty that the installed version is affected
- Direct vs transitive dependency, and dependency depth
- Reachability evidence
- Exposure context (development vs production, declared by the user; internet-facing assets from exposure data)
- Availability of a fixed version
- Confidence of package identification
- Age of the vulnerability

## Draft rules

The base level is derived from the advisory severity, then adjusted by the rules below. Rules are applied in a fixed, documented order.

1. A **malicious package** is always `Critical`.
2. A vulnerability in **KEV** is at least `High`.
3. A KEV entry with `knownRansomwareCampaignUse = Known` is `Critical`.
4. A **public exploit** (not yet in KEV) raises the level by one, and the exploit source is shown.
5. **Reachability** changes priority only when the evidence is strong enough. "Not demonstrated" never lowers a KEV or malware finding below `High`, and a `Critical` finding with that status is still shown.
6. An **internet-facing** asset (from exposure data) raises the level by one.
7. **Missing data is never treated as zero risk**: if the inputs needed by a rule are missing, the result is `Unknown`, not `Low`.
8. Findings from CI hardening, IDE extension and MCP checks use levels from their own rules, documented in this same model.

The model never claims a vulnerability is exploitable just because the dependency is installed.

## Explanation output (planned)

Each finding will record:

- model version (for example `risk-model/v1`)
- input signals and their sources
- rules that fired, in order
- a human-readable explanation
- timestamp of evaluation

## Customisation (planned)

Organisations will be able to adjust rules through policy. The output will always record which model and which overrides were used.

## Open questions

- Exact mapping from CVSS v3.1 / v4.0 and missing CVSS to the base level.
- Thresholds for EPSS-based adjustments, if any.
- What counts as "sufficient" reachability evidence per ecosystem.
