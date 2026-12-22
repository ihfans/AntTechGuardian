# ADR-0004: Plugin system direction

- **Status:** Proposed
- **Date:** 2026-12-22

## Context

Third parties should eventually be able to add intelligence providers and ecosystem adapters without forking AntTechGuardian. A plugin runs inside the scanning workflow and sees dependency data, so a malicious or buggy plugin is a direct threat (see [threat model](../threat-model.md)). The CLI must stay a single, pure Go, CGO-free binary.

Candidate mechanisms:

| Mechanism | Isolation | Notes |
| --- | --- | --- |
| Stable internal Go interfaces, compiled in | None (same process) | Simplest and fastest; requires contributing upstream or building a custom binary. |
| Go `plugin` package (`.so`) | None | Requires CGO, matching toolchain and dependency versions, not supported on Windows. Not viable. |
| Separate process over gRPC (`hashicorp/go-plugin`, MPL-2.0) | OS process boundary only; plugin runs with the full rights of the user | Any language; mature; versioned protocol. |
| WebAssembly via `tetratelabs/wazero` (Apache-2.0, pure Go, no CGO) | Sandbox: no filesystem or network unless explicitly granted | Strongest isolation; plugin authors must target WASM/WASI; performance and host API design need work. |

## Decision (proposed, not final)

- Now: keep **stable internal Go interfaces** for extractors, intelligence providers and reporters, so built-in components already follow the shape a plugin would have.
- Later: prefer a **WebAssembly sandbox (wazero)** for third-party plugins, with explicit capability grants. Out-of-process native plugins (`go-plugin`) may be offered only with a clear warning at install time that they run with full user rights.
- Plugins must be **signed**, and by default only plugins from trusted publishers are allowed.

The final decision is deferred to a later phase, after the core scanner and the internal interfaces have stabilised. This ADR will then be updated to Accepted or replaced.

## Consequences

- No plugin loading code is written yet; nothing in the current CLI loads external code.
- Internal interfaces must be designed with serialisable inputs and outputs so they can later be exposed across a process or WASM boundary.

## Alternatives considered

See the table above. The Go `plugin` package is rejected outright because it requires CGO and does not work on Windows.

## Sources

- wazero: https://github.com/tetratelabs/wazero (accessed 2026-12-22)
- hashicorp/go-plugin: https://github.com/hashicorp/go-plugin (accessed 2026-12-22)
- Go `plugin` package documentation: https://pkg.go.dev/plugin (accessed 2026-12-22)
