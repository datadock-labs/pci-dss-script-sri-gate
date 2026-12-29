# PCI-DSS 6.4.3 Payment Script SRI & CSP Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) that audits **PCI-DSS v4.0.1 Req. 6.4.3 & 11.6.1** payment script authorization, Subresource Integrity (SRI), Content-Security-Policy (CSP), HTTP security headers, and dynamic script injection — exporting a deterministic **PCI 6.4.3 Script Inventory JSON** with a SHA-256 baseline digest.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero outbound network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`PCI-001`..`PCI-014`)** across HTML, EJS, Handlebars, Twig, Nunjucks, PHP, JSX, TSX, Vue, Svelte, Astro, JS/TS, Nginx/Apache `.conf`, `.htaccess`, Cloudflare `_headers`, Netlify `netlify.toml`, Vercel `vercel.json`, and Next/Nuxt/Astro configs
- **PCI 6.4.3 Script Inventory JSON** (`baselineSha256`, per-script `entrySha256`, SRI algorithm, pinning status, and justification metadata)
- **Deterministic outputs:** SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (CWE-1236 protected)

## GitHub Action Usage (`node24`)

```yaml
name: PCI-DSS 6.4.3 Script SRI & CSP Gate

on:
  pull_request:
  push:
    branches: [main]

jobs:
  pci-script-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/pci-dss-script-sri-gate@v1
        with:
          path: .
          fail-on: error
          inventory-file: pci-script-inventory.json
          sarif-file: pci-sri.sarif
          csv-file: pci-sri.csv
          json-file: pci-sri.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: pci-sri.sarif
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory to scan relative to workspace root (or absolute path). |
| `allow-script-hosts` | `""` | Comma-separated script hostnames exempted from unpinned CDN checks (still inventoried). |
| `fail-on` | `error` | Failure threshold: `error`, `warning`, or `none`. |
| `strict` | `false` | Fail on warnings as well as errors (`true`/`false`). |
| `config` | `""` | Optional path to `.datadock-policy.json`. |
| `disable-rules` | `""` | Comma-separated rule IDs to disable (e.g. `PCI-003,PCI-014`). |
| `inventory-file` | `""` | Output path for PCI-DSS 6.4.3 Script Inventory JSON + SHA-256 baseline. |
| `sarif-file` | `""` | Output path for SARIF 2.1.0 report. |
| `csv-file` | `""` | Output path for RFC 4180 CSV report. |
| `json-file` | `""` | Output path for deterministic SHA-256 JSON report envelope. |
| `write-summary` | `true` | Write Markdown summary table + SHA-256 digest to `GITHUB_STEP_SUMMARY`. |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `pass` or `fail`. |
| `external-scripts` | Count of external third-party/CDN scripts in the PCI 6.4.3 inventory. |
| `unverified-scripts` | Count of external scripts lacking valid SRI integrity attributes. |
| `baseline-sha256` | Deterministic SHA-256 integrity baseline digest of the script inventory. |
| `errors` | Total error-level findings. |
| `warnings` | Total warning-level findings. |
| `total` | Total findings across all severities. |
| `inventory-file` | Written PCI 6.4.3 Script Inventory JSON path, if requested. |
| `sarif-file` | Written SARIF 2.1.0 report path, if requested. |

## Standalone CLI Usage

```bash
# Scan repository and generate PCI 6.4.3 Script Inventory + SARIF
node bin/cli.mjs scan . --inventory-file pci-script-inventory.json --sarif pci-sri.sarif

# Enforce strict mode (fail on warnings) with JSON output
node bin/cli.mjs scan ./src --strict --json

# List all 14 deterministic rules as JSON
node bin/cli.mjs rules --json
```

Exit codes: `0` pass · `1` policy violation exceeded threshold · `2` usage/config/runtime error.

## Rules (`PCI-001`..`PCI-014`)

| Rule ID | Family | Severity | Standard | Description |
| --- | --- | --- | --- | --- |
| `PCI-001` | `sri-integrity` | `error` | PCI-DSS v4.0.1 Req. 6.4.3 | External script missing Subresource Integrity (`integrity`) attribute. |
| `PCI-002` | `sri-integrity` | `error` | PCI-DSS v4.0.1 Req. 6.4.3 | External SRI script missing `crossorigin` attribute. |
| `PCI-003` | `sri-integrity` | `warning` | PCI-DSS v4.0.1 Req. 6.4.3 | Weak SRI hash algorithm (`sha256`) or malformed integrity digest (`error`). |
| `PCI-004` | `script-pinning` | `error` | PCI-DSS v4.0.1 Req. 6.4.3 | Unpinned, mutable CDN script URL (`@latest`/unversioned) or plaintext `http://`. |
| `PCI-005` | `inline-script` | `error` | PCI-DSS v4.0.1 Req. 6.4.3 | Inline executable `<script>` block without CSP nonce or inline DOM event handler. |
| `PCI-006` | `csp-policy` | `error` | PCI-DSS v4.0.1 Req. 6.4.3 & 11.6.1 | Unsafe CSP `script-src` directive (`unsafe-inline`, `unsafe-eval`, `*`, `http:`, `data:`). |
| `PCI-007` | `csp-policy` | `warning` | PCI-DSS v4.0.1 Req. 6.4.3 | CSP missing `object-src 'none'` or `base-uri` restriction. |
| `PCI-008` | `csp-policy` | `error` | PCI-DSS v4.0.1 Req. 11.6.1 | CSP missing `frame-ancestors` or using wildcard `*`. |
| `PCI-009` | `security-headers` | `warning` | PCI-DSS v4.0.1 Req. 4.2.1 & 11.6.1 | Missing or weak `Strict-Transport-Security` (HSTS) header. |
| `PCI-010` | `security-headers` | `warning` | PCI-DSS v4.0.1 Req. 11.6.1 | Missing `X-Content-Type-Options: nosniff` header. |
| `PCI-011` | `security-headers` | `warning` | PCI-DSS v4.0.1 Req. 11.6.1 | Missing or unsafe `Referrer-Policy` header. |
| `PCI-012` | `security-headers` | `warning` | PCI-DSS v4.0.1 Req. 11.6.1 | Missing `Permissions-Policy` header. |
| `PCI-013` | `dynamic-injection` | `error` | PCI-DSS v4.0.1 Req. 6.4.3 & 11.6.1 | Dynamic script injection (`document.write`, `eval`, `new Function`, string `setTimeout`, unverified `createElement('script')`). |
| `PCI-014` | `script-inventory` | `warning` | PCI-DSS v4.0.1 Req. 6.4.3 & 11.6.1 | Missing PCI 6.4.3 `data-pci-justification` metadata or CSP `report-to`/`report-uri` telemetry. |

## Privacy & Security

This action runs 100% locally inside your GitHub Actions runner with zero outbound network calls, zero API keys, and zero telemetry. Read the privacy policy at [https://datadock-labs.github.io/privacy/github-pci-dss-script-sri-gate.html](https://datadock-labs.github.io/privacy/github-pci-dss-script-sri-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.
