# Changelog

## 1.0.0 — 2026-12-29
- Initial release of **PCI-DSS 6.4.3 Payment Script SRI & CSP Gate** (`M54`).
- Added 14 deterministic rules (`PCI-001`..`PCI-014`) aligned with PCI-DSS v4.0.1 Req. 6.4.3 and 11.6.1 covering SRI integrity, crossorigin, weak/malformed hashes, mutable/HTTP script URLs, inline scripts & event handlers, CSP hardening, HTTP security headers (HSTS, nosniff, Referrer-Policy, Permissions-Policy), dynamic script injection, and script justification/reporting.
- Added deterministic PCI 6.4.3 Script Inventory JSON exporter (`formatInventory`, `inventory-file`) with `baselineSha256`, SARIF 2.1.0, RFC 4180 CSV, SHA-256 JSON integrity envelope, and Markdown summary.
- Zero runtime/dev dependencies and zero outbound network egress on Node 24.
- Privacy policy: `https://datadock-labs.github.io/privacy/github-pci-dss-script-sri-gate.html`.
