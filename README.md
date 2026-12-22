<div align="center">
  <img src="assets/logo/AntTechGuardian-512.webp" alt="AntTechGuardian logo" width="180">
  <h1>AntTechGuardian</h1>
  <p><strong>Discover. Understand. Secure.</strong></p>
</div>

AntTechGuardian is an open-source software supply chain security tool: software composition analysis (SCA), vulnerability scanner and vulnerability intelligence with explainable findings, CISA KEV and EPSS risk context, malicious package detection, GitHub Actions and CI/CD hardening, and SBOM/VEX support. It is local-first and ships as a single Go binary (`antguard`).

> **Status: pre-alpha.** There is no usable release yet. The repository currently contains the project skeleton only; nothing here should be relied on for security decisions.

## Building from source

Requires Go 1.26 or newer.

```bash
make build          # builds ./bin/antguard
./bin/antguard version
make test lint      # tests (with -race) and golangci-lint
```

## License

AntTechGuardian is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE).

[by:sumberdev](https://sumberdev.com)
