import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  RULES,
  listRules,
  parseCspDirectives,
  runPolicyGate,
  scanContent,
} from '../src/index.js';

const VALID_SHA384 = 'sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC';
const VALID_SHA512 = 'sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==';
const VALID_SHA256 = 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';

function ruleIds(report) {
  return report.findings.map((f) => f.ruleId);
}

describe('M54 PCI-DSS 6.4.3 & 11.6.1 Rules Catalog', () => {
  it('exposes exactly 14 unique rules PCI-001..PCI-014', () => {
    assert.equal(RULES.length, 14);
    const ids = RULES.map((r) => r.id);
    assert.equal(new Set(ids).size, 14);
    for (let i = 1; i <= 14; i += 1) {
      assert.ok(ids.includes(`PCI-${String(i).padStart(3, '0')}`));
    }
  });

  it('listRules supports family filtering', () => {
    const all = listRules();
    assert.equal(all.total, 14);
    assert.equal(all.externalEgress, false);
    const csp = listRules({ family: 'csp-policy' });
    assert.deepEqual(csp.rules.map((r) => r.id), ['PCI-006', 'PCI-007', 'PCI-008']);
    const headers = listRules({ family: 'security-headers' });
    assert.deepEqual(headers.rules.map((r) => r.id), ['PCI-009', 'PCI-010', 'PCI-011', 'PCI-012']);
  });
});

describe('M54 Script SRI, Pinning & Inline Script Rules (PCI-001..PCI-005, PCI-013, PCI-014)', () => {
  it('PCI-001 flags external script missing integrity attribute', () => {
    const report = scanContent('index.html', '<script src="https://js.stripe.com/v3/"></script>');
    assert.ok(ruleIds(report).includes('PCI-001'));
    assert.equal(report.status, 'fail');
    assert.equal(report.counts.externalScripts, 1);
    assert.equal(report.counts.unverifiedSriScripts, 1);
  });

  it('PCI-001 allows compliant external script with sha384, crossorigin, and https', () => {
    const html = `<script src="https://cdn.example.com/sdk/1.2.3/sdk.js" integrity="${VALID_SHA384}" crossorigin="anonymous" data-pci-justification="Payment tokenization"></script>`;
    const report = scanContent('checkout.html', html);
    assert.equal(report.counts.total, 0);
    assert.equal(report.counts.verifiedSriScripts, 1);
    assert.equal(report.counts.unverifiedSriScripts, 0);
    assert.equal(report.status, 'pass');
  });

  it('PCI-002 flags external SRI script missing crossorigin attribute', () => {
    const html = `<script src="https://cdn.example.com/sdk/1.2.3/sdk.js" integrity="${VALID_SHA384}"></script>`;
    const report = scanContent('index.html', html);
    assert.ok(ruleIds(report).includes('PCI-002'));
    assert.ok(!ruleIds(report).includes('PCI-001'));
  });

  it('PCI-002 passes with boolean crossorigin attribute and sha512', () => {
    const html = `<script src="https://cdn.example.com/sdk/1.2.3/sdk.js" integrity="${VALID_SHA512}" crossorigin></script>`;
    const report = scanContent('index.html', html);
    assert.equal(report.counts.errors, 0);
    assert.equal(report.counts.warnings, 0);
  });

  it('PCI-003 warns on weak sha256 SRI hash', () => {
    const html = `<script src="https://cdn.example.com/sdk/1.2.3/sdk.js" integrity="${VALID_SHA256}" crossorigin="anonymous"></script>`;
    const report = scanContent('index.html', html);
    const finding = report.findings.find((f) => f.ruleId === 'PCI-003');
    assert.ok(finding);
    assert.equal(finding.severity, 'warning');
  });

  it('PCI-003 errors on malformed SRI integrity digest', () => {
    const html = '<script src="https://cdn.example.com/sdk/1.2.3/sdk.js" integrity="md5-badhash" crossorigin="anonymous"></script>';
    const report = scanContent('index.html', html);
    const finding = report.findings.find((f) => f.ruleId === 'PCI-003');
    assert.ok(finding);
    assert.equal(finding.severity, 'error');
    assert.equal(report.counts.unverifiedSriScripts, 1);
  });

  it('PCI-004 flags plaintext http:// script URL', () => {
    const html = `<script src="http://cdn.example.com/sdk/1.2.3/sdk.js" integrity="${VALID_SHA384}" crossorigin="anonymous"></script>`;
    const report = scanContent('index.html', html);
    assert.ok(ruleIds(report).includes('PCI-004'));
  });

  it('PCI-004 flags mutable @latest CDN script URL', () => {
    const html = `<script src="https://unpkg.com/widget@latest/dist/widget.js" integrity="${VALID_SHA384}" crossorigin="anonymous"></script>`;
    const report = scanContent('index.html', html);
    assert.ok(ruleIds(report).includes('PCI-004'));
  });

  it('PCI-004 respects allowScriptHosts for unpinned CDN host but still inventories it', () => {
    const html = `<script src="https://unpkg.com/widget@latest/dist/widget.js" integrity="${VALID_SHA384}" crossorigin="anonymous"></script>`;
    const report = scanContent('index.html', html, { allowScriptHosts: ['unpkg.com'] });
    assert.ok(!ruleIds(report).includes('PCI-004'));
    assert.equal(report.counts.externalScripts, 1);
  });

  it('PCI-004 still flags plaintext http:// even if host is in allowScriptHosts', () => {
    const html = `<script src="http://unpkg.com/widget@1.2.3/dist/widget.js" integrity="${VALID_SHA384}" crossorigin="anonymous"></script>`;
    const report = scanContent('index.html', html, { allowScriptHosts: ['unpkg.com'] });
    assert.ok(ruleIds(report).includes('PCI-004'));
  });

  it('PCI-005 flags inline executable script without nonce', () => {
    const report = scanContent('index.html', '<script>window.pay = true;</script>');
    assert.ok(ruleIds(report).includes('PCI-005'));
    assert.equal(report.counts.inlineScripts, 1);
  });

  it('PCI-005 allows inline script with nonce attribute', () => {
    const report = scanContent('index.html', '<script nonce="abc123">window.pay = true;</script>');
    assert.ok(!ruleIds(report).includes('PCI-005'));
  });

  it('PCI-005 ignores non-executable JSON/LD+JSON/importmap script blocks', () => {
    const html = '<script type="application/ld+json">{"@type":"Product"}</script><script type="importmap">{"imports":{}}</script>';
    const report = scanContent('index.html', html);
    assert.equal(report.counts.total, 0);
    assert.equal(report.counts.inlineScripts, 0);
  });

  it('PCI-005 flags inline DOM event handlers in HTML templates', () => {
    const report = scanContent('checkout.ejs', '<button onclick="submitCard()">Pay</button>');
    assert.ok(ruleIds(report).includes('PCI-005'));
  });

  it('PCI-005 skips Vue <script setup> and Svelte <script lang="ts"> compiled blocks', () => {
    const vue = '<script setup lang="ts">\nconst amount = 42;\n</script>';
    const svelte = '<script lang="ts">\nexport let total = 10;\n</script>';
    assert.equal(scanContent('Pay.vue', vue).counts.total, 0);
    assert.equal(scanContent('Pay.svelte', svelte).counts.total, 0);
  });

  it('PCI-013 flags document.write, eval, new Function, and string setTimeout', () => {
    const js = [
      'document.write("<script src=bad></script>");',
      'const x = eval(userCode);',
      'const fn = new Function("return 1");',
      'setTimeout("alert(1)", 100);',
    ].join('\n');
    const report = scanContent('payment.js', js);
    const hits = report.findings.filter((f) => f.ruleId === 'PCI-013');
    assert.equal(hits.length, 4);
  });

  it('PCI-013 flags dynamic createElement("script") with .src and no .integrity', () => {
    const js = [
      'const s = document.createElement("script");',
      's.src = "https://cdn.example.com/pay.js";',
      'document.head.appendChild(s);',
    ].join('\n');
    const report = scanContent('app.js', js);
    assert.ok(ruleIds(report).includes('PCI-013'));
  });

  it('PCI-013 allows dynamic createElement("script") when .integrity is assigned', () => {
    const js = [
      'const s = document.createElement("script");',
      's.src = "https://cdn.example.com/pay.js";',
      `s.integrity = "${VALID_SHA384}";`,
      's.crossOrigin = "anonymous";',
      'document.head.appendChild(s);',
    ].join('\n');
    const report = scanContent('app.js', js);
    assert.ok(!ruleIds(report).includes('PCI-013'));
  });

  it('PCI-014 warns on payment-page external script lacking justification when no repo inventory', () => {
    const html = `<script src="https://cdn.example.com/sdk/1.2.3/sdk.js" integrity="${VALID_SHA384}" crossorigin="anonymous"></script>`;
    const report = scanContent('pages/checkout.html', html);
    assert.ok(ruleIds(report).includes('PCI-014'));
  });

  it('PCI-014 clears when pci-script-inventory.json exists in repo', () => {
    const html = `<script src="https://cdn.example.com/sdk/1.2.3/sdk.js" integrity="${VALID_SHA384}" crossorigin="anonymous"></script>`;
    const report = runPolicyGate({
      rootDir: '/repo',
      files: [
        { path: 'pci-script-inventory.json', content: '{}', kind: 'pci-inventory', isBinary: false, skippedLarge: false },
        { path: 'pages/checkout.html', content: html, kind: 'auditable', isBinary: false, skippedLarge: false },
      ],
    });
    assert.ok(!ruleIds(report).includes('PCI-014'));
  });

  it('supports inline suppression comments (pci-gate-ignore)', () => {
    const html = [
      '<!-- pci-gate-ignore: PCI-005 -->',
      '<script>console.log("bootstrap");</script>',
    ].join('\n');
    const report = scanContent('index.html', html);
    assert.equal(report.counts.total, 0);
  });

  it('scans JSX/TSX script tags with curly-brace string attributes', () => {
    const jsx = '<Script src={"https://cdn.example.com/pay.js"} />';
    const report = scanContent('Checkout.tsx', jsx);
    assert.ok(ruleIds(report).includes('PCI-001'));
  });
});

describe('M54 CSP & Security Header Rules (PCI-006..PCI-012, PCI-014)', () => {
  it('parseCspDirectives parses semicolon-delimited directives accurately', () => {
    const map = parseCspDirectives("default-src 'self'; script-src 'self' 'nonce-xyz'; object-src 'none'");
    assert.deepEqual(map.get('default-src'), ["'self'"]);
    assert.deepEqual(map.get('script-src'), ["'self'", "'nonce-xyz'"]);
    assert.deepEqual(map.get('object-src'), ["'none'"]);
  });

  it('PCI-006 flags unsafe-inline, unsafe-eval, wildcard *, http:, and data: in script-src', () => {
    const conf = `add_header Content-Security-Policy "script-src 'self' 'unsafe-inline' 'unsafe-eval' * http: data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; report-to csp";`;
    const report = scanContent('nginx.conf', conf);
    const finding = report.findings.find((f) => f.ruleId === 'PCI-006');
    assert.ok(finding);
    assert.deepEqual(finding.metadata.unsafeTokens, ["'unsafe-inline'", "'unsafe-eval'", '*', 'http:', 'data:']);
  });

  it('PCI-007 warns when CSP omits object-src none or base-uri', () => {
    const headers = '/*\n  Content-Security-Policy: script-src \'self\'; frame-ancestors \'none\'; report-to csp\n';
    const report = scanContent('_headers', headers);
    assert.ok(ruleIds(report).includes('PCI-007'));
  });

  it('PCI-008 errors when HTTP CSP omits frame-ancestors or uses wildcard *', () => {
    const missing = '/*\n  Content-Security-Policy: script-src \'self\'; object-src \'none\'; base-uri \'self\'; report-to csp\n';
    const wildcard = '/*\n  Content-Security-Policy: script-src \'self\'; object-src \'none\'; base-uri \'self\'; frame-ancestors *; report-to csp\n';
    assert.ok(ruleIds(scanContent('_headers', missing)).includes('PCI-008'));
    assert.ok(ruleIds(scanContent('_headers', wildcard)).includes('PCI-008'));
  });

  it('PCI-014 warns when HTTP CSP omits report-to / report-uri', () => {
    const headers = "/*\n  Content-Security-Policy: script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\n";
    const report = scanContent('_headers', headers);
    assert.ok(ruleIds(report).includes('PCI-014'));
  });

  it('does not trigger PCI-008 or header-level PCI-014 on HTML meta CSP', () => {
    const html = `<meta http-equiv="Content-Security-Policy" content="script-src 'self'; object-src 'none'; base-uri 'self'">`;
    const report = scanContent('index.html', html);
    assert.ok(!ruleIds(report).includes('PCI-008'));
    assert.ok(!ruleIds(report).includes('PCI-014'));
  });

  it('flags reversed meta CSP attribute order for PCI-006', () => {
    const html = `<meta content="script-src 'unsafe-inline'" http-equiv="Content-Security-Policy">`;
    const report = scanContent('index.html', html);
    assert.ok(ruleIds(report).includes('PCI-006'));
  });

  it('PCI-009..PCI-012 flag missing security headers in Cloudflare _headers', () => {
    const report = scanContent('_headers', "/*\n  Content-Security-Policy: script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; report-to csp\n");
    const ids = ruleIds(report);
    assert.ok(ids.includes('PCI-009'));
    assert.ok(ids.includes('PCI-010'));
    assert.ok(ids.includes('PCI-011'));
    assert.ok(ids.includes('PCI-012'));
  });

  it('PCI-009 warns on weak HSTS max-age or missing includeSubDomains', () => {
    const weakAge = '/*\n  Strict-Transport-Security: max-age=3600; includeSubDomains\n';
    const noSub = '/*\n  Strict-Transport-Security: max-age=63072000\n';
    assert.ok(ruleIds(scanContent('_headers', weakAge)).includes('PCI-009'));
    assert.ok(ruleIds(scanContent('_headers', noSub)).includes('PCI-009'));
  });

  it('PCI-011 warns on unsafe Referrer-Policy values', () => {
    const unsafe = '/*\n  Referrer-Policy: unsafe-url\n';
    const report = scanContent('_headers', unsafe);
    assert.ok(ruleIds(report).includes('PCI-011'));
  });

  it('passes fully hardened nginx.conf, netlify.toml, and vercel.json with zero findings', () => {
    const csp = "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; report-to csp";
    const nginx = [
      `add_header Content-Security-Policy "${csp}";`,
      'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload";',
      'add_header X-Content-Type-Options "nosniff";',
      'add_header Referrer-Policy "strict-origin-when-cross-origin";',
      'add_header Permissions-Policy "camera=(), microphone=()";',
    ].join('\n');
    const netlify = [
      '[[headers]]',
      '  for = "/*"',
      '  [headers.values]',
      `    Content-Security-Policy = "${csp}"`,
      '    Strict-Transport-Security = "max-age=63072000; includeSubDomains"',
      '    X-Content-Type-Options = "nosniff"',
      '    Referrer-Policy = "no-referrer"',
      '    Permissions-Policy = "payment=(self)"',
    ].join('\n');
    const vercel = JSON.stringify({
      headers: [
        {
          source: '/(.*)',
          headers: [
            { key: 'Content-Security-Policy', value: csp },
            { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains' },
            { key: 'X-Content-Type-Options', value: 'nosniff' },
            { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
            { key: 'Permissions-Policy', value: 'camera=()' },
          ],
        },
      ],
    });
    assert.equal(scanContent('nginx.conf', nginx).counts.total, 0);
    assert.equal(scanContent('netlify.toml', netlify).counts.total, 0);
    assert.equal(scanContent('vercel.json', vercel).counts.total, 0);
  });

  it('respects disableRules and ruleSeverities overrides', () => {
    const report = scanContent(
      'checkout.html',
      '<script src="https://js.stripe.com/v3/"></script>',
      { disableRules: ['PCI-014'], ruleSeverities: { 'PCI-001': 'warning' } },
    );
    assert.deepEqual(ruleIds(report), ['PCI-001']);
    assert.equal(report.findings[0].severity, 'warning');
    assert.equal(report.status, 'pass');
  });
});
