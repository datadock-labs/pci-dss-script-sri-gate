export const RULES = Object.freeze([
  {
    id: 'PCI-001',
    family: 'sri-integrity',
    standard: 'PCI-DSS v4.0.1 Req. 6.4.3',
    title: 'External script missing Subresource Integrity (integrity) attribute',
    defaultSeverity: 'error',
    description:
      'External third-party or CDN script element lacks a cryptographic integrity attribute (sha384/sha512), failing PCI-DSS 6.4.3 script integrity assurance.',
    recommendation:
      'Add integrity="sha384-<base64-digest>" and crossorigin="anonymous" to every external script tag.',
  },
  {
    id: 'PCI-002',
    family: 'sri-integrity',
    standard: 'PCI-DSS v4.0.1 Req. 6.4.3',
    title: 'External SRI script missing crossorigin attribute',
    defaultSeverity: 'error',
    description:
      'External script defines an integrity hash without crossorigin="anonymous" (or "use-credentials"), causing browsers to skip or fail CORS SRI verification.',
    recommendation:
      'Add crossorigin="anonymous" alongside the integrity attribute on external script tags.',
  },
  {
    id: 'PCI-003',
    family: 'sri-integrity',
    standard: 'PCI-DSS v4.0.1 Req. 6.4.3',
    title: 'Weak SRI hash algorithm (sha256) or malformed integrity digest',
    defaultSeverity: 'warning',
    description:
      'Subresource Integrity attribute uses sha256 instead of stronger sha384/sha512 digests, or contains a malformed integrity hash value.',
    recommendation:
      'Regenerate the SRI hash using SHA-384 or SHA-512 (integrity="sha384-...").',
  },
  {
    id: 'PCI-004',
    family: 'script-pinning',
    standard: 'PCI-DSS v4.0.1 Req. 6.4.3',
    title: 'Unpinned, mutable CDN script URL or plaintext HTTP script source',
    defaultSeverity: 'error',
    description:
      'External script URL uses a mutable version tag (@latest, /latest/, unversioned CDN path) or insecure plaintext HTTP transport.',
    recommendation:
      'Serve external scripts exclusively over HTTPS and pin URLs to exact immutable semantic versions paired with SRI hashes.',
  },
  {
    id: 'PCI-005',
    family: 'inline-script',
    standard: 'PCI-DSS v4.0.1 Req. 6.4.3',
    title: 'Inline executable script block or event handler without CSP nonce',
    defaultSeverity: 'error',
    description:
      'Inline executable script element lacks a per-request CSP nonce attribute, or an inline DOM event handler attribute is embedded in markup.',
    recommendation:
      'Move inline scripts to external versioned files or attach a cryptographically random per-request CSP nonce attribute.',
  },
  {
    id: 'PCI-006',
    family: 'csp-policy',
    standard: 'PCI-DSS v4.0.1 Req. 6.4.3 & 11.6.1',
    title: 'Unsafe Content-Security-Policy script-src directive',
    defaultSeverity: 'error',
    description:
      'Content-Security-Policy allows unsafe-inline, unsafe-eval, wildcard (*), http:, or data: in script-src (or fallback default-src), defeating e-skimming script controls.',
    recommendation:
      'Remove unsafe-inline, unsafe-eval, wildcard *, http:, and data: from script-src; use strict nonce/hash-based CSP.',
  },
  {
    id: 'PCI-007',
    family: 'csp-policy',
    standard: 'PCI-DSS v4.0.1 Req. 6.4.3',
    title: 'CSP missing object-src none or base-uri restriction',
    defaultSeverity: 'warning',
    description:
      'Content-Security-Policy omits object-src none or base-uri self/none, leaving plugin and relative-URL script hijacking vectors open.',
    recommendation:
      "Add object-src 'none'; base-uri 'self' (or 'none') to your Content-Security-Policy header.",
  },
  {
    id: 'PCI-008',
    family: 'csp-policy',
    standard: 'PCI-DSS v4.0.1 Req. 11.6.1',
    title: 'CSP missing frame-ancestors clickjacking protection or using wildcard',
    defaultSeverity: 'error',
    description:
      'Content-Security-Policy omits frame-ancestors or permits wildcard framing (*), exposing payment pages to clickjacking and overlay skimming.',
    recommendation:
      "Set frame-ancestors 'none' (or restrict to explicit trusted payment-host origins) in Content-Security-Policy.",
  },
  {
    id: 'PCI-009',
    family: 'security-headers',
    standard: 'PCI-DSS v4.0.1 Req. 4.2.1 & 11.6.1',
    title: 'Missing or weak Strict-Transport-Security (HSTS) header',
    defaultSeverity: 'warning',
    description:
      'HTTP security header configuration omits Strict-Transport-Security or uses a weak max-age (< 31536000 seconds) or omits includeSubDomains.',
    recommendation:
      'Configure Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.',
  },
  {
    id: 'PCI-010',
    family: 'security-headers',
    standard: 'PCI-DSS v4.0.1 Req. 11.6.1',
    title: 'Missing X-Content-Type-Options: nosniff header',
    defaultSeverity: 'warning',
    description:
      'HTTP security header configuration lacks X-Content-Type-Options: nosniff, risking MIME-sniffing script execution.',
    recommendation:
      'Add X-Content-Type-Options: nosniff across all web server, CDN, and framework header configs.',
  },
  {
    id: 'PCI-011',
    family: 'security-headers',
    standard: 'PCI-DSS v4.0.1 Req. 11.6.1',
    title: 'Missing or unsafe Referrer-Policy header',
    defaultSeverity: 'warning',
    description:
      'HTTP security header configuration omits Referrer-Policy or sets an unsafe policy (unsafe-url / no-referrer-when-downgrade).',
    recommendation:
      'Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer on payment surfaces.',
  },
  {
    id: 'PCI-012',
    family: 'security-headers',
    standard: 'PCI-DSS v4.0.1 Req. 11.6.1',
    title: 'Missing Permissions-Policy header',
    defaultSeverity: 'warning',
    description:
      'HTTP security header configuration omits Permissions-Policy restricting powerful browser features on payment pages.',
    recommendation:
      'Add Permissions-Policy (e.g. camera=(), microphone=(), geolocation=(), payment=(self)).',
  },
  {
    id: 'PCI-013',
    family: 'dynamic-injection',
    standard: 'PCI-DSS v4.0.1 Req. 6.4.3 & 11.6.1',
    title: 'Dynamic script injection or runtime code evaluation on client/payment path',
    defaultSeverity: 'error',
    description:
      'Dynamic script injection (document.write, eval, new Function, string setTimeout, or dynamic script element creation without integrity) bypasses static SRI and PCI 6.4.3 authorization.',
    recommendation:
      'Eliminate document.write, eval, new Function, and unverified dynamic script creation; load static SRI-verified scripts with CSP nonces.',
  },
  {
    id: 'PCI-014',
    family: 'script-inventory',
    standard: 'PCI-DSS v4.0.1 Req. 6.4.3 & 11.6.1',
    title: 'Missing PCI 6.4.3 script justification metadata or CSP tamper-detection reporting',
    defaultSeverity: 'warning',
    description:
      'External script lacks PCI 6.4.3 written business-justification metadata (data-pci-justification) or CSP lacks report-to/report-uri tamper telemetry required by PCI 11.6.1.',
    recommendation:
      'Document script justification via data-pci-justification / committed script inventory and configure CSP report-to/report-uri violation alerting.',
  },
]);

export const ALL_RULES = RULES;
export const RULE_MAP = new Map(RULES.map((r) => [r.id, r]));
