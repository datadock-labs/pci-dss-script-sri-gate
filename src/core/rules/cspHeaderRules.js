import {
  createFinding,
  getBasename,
  getExtension,
  lineNumberAtOffset,
  parseInlineSuppression,
} from '../utils.js';
import { RULE_MAP } from './catalog.js';

const HEADER_CONFIG_BASENAMES = new Set([
  '_headers',
  '.htaccess',
  'vercel.json',
  'netlify.toml',
  'next.config.js',
  'next.config.mjs',
  'next.config.cjs',
  'next.config.ts',
  'nuxt.config.js',
  'nuxt.config.ts',
  'nuxt.config.mjs',
  'astro.config.js',
  'astro.config.mjs',
  'astro.config.ts',
]);

const CONFIG_EXTS = new Set(['.conf', '.htaccess', '_headers', '.toml', '.json', '.html', '.htm', '.js', '.mjs', '.cjs', '.ts']);

function isHeaderConfigFile(relPath, content) {
  const base = getBasename(relPath).toLowerCase();
  const ext = getExtension(relPath);
  if (HEADER_CONFIG_BASENAMES.has(base)) return true;
  if (ext === '.conf' && /(?:add_header|Header\s+(?:always\s+)?set|Content-Security-Policy|Strict-Transport-Security)/i.test(content)) {
    return true;
  }
  return false;
}

function extractCspPolicies(relPath, content) {
  const policies = [];
  const ext = getExtension(relPath);

  // 1. HTML <meta http-equiv="Content-Security-Policy" content="...">
  if (ext === '.html' || ext === '.htm' || ext === '.jsx' || ext === '.tsx' || ext === '.vue' || ext === '.svelte' || ext === '.astro') {
    const metaRe = /<meta\b[^>]*http-equiv\s*=\s*["']Content-Security-Policy["'][^>]*content\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*>/gi;
    let m;
    while ((m = metaRe.exec(content)) !== null) {
      policies.push({ value: (m[1] ?? m[2]).trim(), line: lineNumberAtOffset(content, m.index), source: 'meta' });
    }
    const metaRevRe = /<meta\b[^>]*content\s*=\s*(?:"([^"]+)"|'([^']+)')[^>]*http-equiv\s*=\s*["']Content-Security-Policy["'][^>]*>/gi;
    while ((m = metaRevRe.exec(content)) !== null) {
      policies.push({ value: (m[1] ?? m[2]).trim(), line: lineNumberAtOffset(content, m.index), source: 'meta' });
    }
  }

  // 2. Nginx / Apache header directives
  if (ext === '.conf' || ext === '.htaccess') {
    const serverHeaderRe =
      /(?:add_header|Header(?:\s+always)?\s+set)\s+["']?Content-Security-Policy["']?\s+(?:"([^"]+)"|'([^']+)')/gi;
    let m;
    while ((m = serverHeaderRe.exec(content)) !== null) {
      policies.push({ value: (m[1] ?? m[2]).trim(), line: lineNumberAtOffset(content, m.index), source: 'server-config' });
    }
  }

  // 3. Cloudflare _headers
  if (ext === '_headers') {
    const lines = content.split('\n');
    for (let i = 0; i < lines.length; i += 1) {
      const m = lines[i].match(/^\s*Content-Security-Policy\s*:\s*(.+)$/i);
      if (m) {
        policies.push({ value: m[1].trim(), line: i + 1, source: 'cloudflare-headers' });
      }
    }
  }

  // 4. Netlify netlify.toml
  if (ext === '.toml') {
    const tomlRe = /Content-Security-Policy\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
    let m;
    while ((m = tomlRe.exec(content)) !== null) {
      policies.push({ value: (m[1] ?? m[2]).trim(), line: lineNumberAtOffset(content, m.index), source: 'netlify-toml' });
    }
  }

  // 5. Vercel JSON / Next.js / Nuxt / Astro JS/TS header objects
  if (ext === '.json' || ext === '.js' || ext === '.mjs' || ext === '.cjs' || ext === '.ts') {
    const kvRe =
      /["']?key["']?\s*:\s*["']Content-Security-Policy["']\s*,\s*["']?value["']?\s*:\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)/gi;
    let m;
    while ((m = kvRe.exec(content)) !== null) {
      policies.push({ value: (m[1] ?? m[2] ?? m[3]).trim(), line: lineNumberAtOffset(content, m.index), source: 'framework-headers' });
    }
    const objRe =
      /["']Content-Security-Policy["']\s*:\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)/gi;
    while ((m = objRe.exec(content)) !== null) {
      policies.push({ value: (m[1] ?? m[2] ?? m[3]).trim(), line: lineNumberAtOffset(content, m.index), source: 'framework-headers' });
    }
  }

  return policies;
}

export function parseCspDirectives(cspString) {
  const directives = new Map();
  const parts = String(cspString || '')
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const part of parts) {
    const tokens = part.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    directives.set(name, tokens.slice(1));
  }
  return directives;
}

export function scanCspAndHeaderRules(relPath, content) {
  const ext = getExtension(relPath);
  if (!CONFIG_EXTS.has(ext) && !['.jsx', '.tsx', '.vue', '.svelte', '.astro'].includes(ext)) {
    return { findings: [], cspPolicies: [], isHeaderConfig: false };
  }

  const lines = content.split('\n');
  const findings = [];
  const extractedPolicies = extractCspPolicies(relPath, content);
  const cspPolicies = [];

  // Evaluate each extracted CSP policy (PCI-006, PCI-007, PCI-008, PCI-014)
  for (const policy of extractedPolicies) {
    const directives = parseCspDirectives(policy.value);
    const lineIdx = Math.max(0, policy.line - 1);
    cspPolicies.push({
      file: relPath,
      line: policy.line,
      source: policy.source,
      policy: policy.value,
    });

    const scriptTokens = directives.get('script-src') || directives.get('default-src') || [];
    const unsafeTokens = [];
    for (const tok of scriptTokens) {
      const lower = tok.toLowerCase();
      if (
        lower === "'unsafe-inline'" ||
        lower === "'unsafe-eval'" ||
        lower === '*' ||
        lower === 'http:' ||
        lower.startsWith('http://') ||
        lower === 'data:'
      ) {
        unsafeTokens.push(tok);
      }
    }

    // PCI-006: Unsafe script-src directives
    if (unsafeTokens.length > 0 && !parseInlineSuppression(lines, lineIdx, 'PCI-006')) {
      findings.push(
        createFinding(RULE_MAP.get('PCI-006'), {
          file: relPath,
          line: policy.line,
          column: 1,
          message: `Unsafe CSP script-src token(s) detected: ${unsafeTokens.join(', ')}.`,
          evidence: policy.value,
          metadata: { unsafeTokens },
        }),
      );
    }

    // PCI-007: Missing object-src 'none' or base-uri
    const objSrc = (directives.get('object-src') || []).map((t) => t.toLowerCase());
    const hasObjectNone = objSrc.includes("'none'");
    const hasBaseUri = directives.has('base-uri');
    if ((!hasObjectNone || !hasBaseUri) && !parseInlineSuppression(lines, lineIdx, 'PCI-007')) {
      const missing = [];
      if (!hasObjectNone) missing.push("object-src 'none'");
      if (!hasBaseUri) missing.push('base-uri');
      findings.push(
        createFinding(RULE_MAP.get('PCI-007'), {
          file: relPath,
          line: policy.line,
          column: 1,
          message: `Content-Security-Policy omits required hardening directive(s): ${missing.join(', ')}.`,
          evidence: policy.value,
        }),
      );
    }

    // PCI-008: Missing frame-ancestors or wildcard frame-ancestors * (note: meta CSP cannot enforce frame-ancestors, still flagged on HTTP headers)
    if (policy.source !== 'meta') {
      const frameAnc = directives.get('frame-ancestors');
      if ((!frameAnc || frameAnc.length === 0 || frameAnc.includes('*')) && !parseInlineSuppression(lines, lineIdx, 'PCI-008')) {
        findings.push(
          createFinding(RULE_MAP.get('PCI-008'), {
            file: relPath,
            line: policy.line,
            column: 1,
            message: !frameAnc
              ? "Content-Security-Policy omits 'frame-ancestors' clickjacking protection."
              : "Content-Security-Policy permits wildcard 'frame-ancestors *'.",
            evidence: policy.value,
          }),
        );
      }
    }

    // PCI-014: Missing CSP violation reporting (report-to / report-uri) for PCI 11.6.1 tamper detection
    if (
      policy.source !== 'meta' &&
      !directives.has('report-to') &&
      !directives.has('report-uri') &&
      !parseInlineSuppression(lines, lineIdx, 'PCI-014')
    ) {
      findings.push(
        createFinding(RULE_MAP.get('PCI-014'), {
          file: relPath,
          line: policy.line,
          column: 1,
          message: 'Content-Security-Policy lacks report-to / report-uri tamper-detection telemetry (PCI-DSS 11.6.1).',
          evidence: policy.value,
        }),
      );
    }
  }

  // Evaluate HTTP security headers in header configuration files (PCI-009, PCI-010, PCI-011, PCI-012)
  const headerConfig = isHeaderConfigFile(relPath, content);
  const definesHeaders =
    headerConfig &&
    /(?:Content-Security-Policy|Strict-Transport-Security|X-Content-Type-Options|Referrer-Policy|Permissions-Policy|X-Frame-Options|headers\s*\(|"headers"\s*:|\[\[headers\]\]|add_header|Header\s+(?:always\s+)?set)/i.test(content);

  if (definesHeaders) {
    // PCI-009: Strict-Transport-Security (HSTS)
    const hstsMatch = content.match(/Strict-Transport-Security[^\n]*(?:max-age\s*=\s*(\d+))?[^\n]*/i);
    if (!hstsMatch) {
      if (!parseInlineSuppression(lines, 0, 'PCI-009')) {
        findings.push(
          createFinding(RULE_MAP.get('PCI-009'), {
            file: relPath,
            line: 1,
            column: 1,
            message: 'Header configuration is missing Strict-Transport-Security (HSTS) header.',
            evidence: 'Missing Strict-Transport-Security',
          }),
        );
      }
    } else {
      const hstsLine = lineNumberAtOffset(content, hstsMatch.index);
      const hstsBlock = lines.slice(Math.max(0, hstsLine - 1), Math.min(lines.length, hstsLine + 2)).join(' ');
      const ageMatch = hstsBlock.match(/max-age\s*=\s*(\d+)/i);
      const maxAge = ageMatch ? Number(ageMatch[1]) : 0;
      const hasSubDomains = /includeSubDomains/i.test(hstsBlock);
      if ((maxAge < 31536000 || !hasSubDomains) && !parseInlineSuppression(lines, Math.max(0, hstsLine - 1), 'PCI-009')) {
        findings.push(
          createFinding(RULE_MAP.get('PCI-009'), {
            file: relPath,
            line: hstsLine,
            column: 1,
            message: `Weak Strict-Transport-Security header (max-age=${maxAge}, includeSubDomains=${hasSubDomains}); require max-age>=31536000 and includeSubDomains.`,
            evidence: hstsMatch[0].trim(),
          }),
        );
      }
    }

    // PCI-010: X-Content-Type-Options: nosniff
    const hasNosniff = /X-Content-Type-Options[\s\S]{0,60}nosniff/i.test(content);
    if (!hasNosniff && !parseInlineSuppression(lines, 0, 'PCI-010')) {
      findings.push(
        createFinding(RULE_MAP.get('PCI-010'), {
          file: relPath,
          line: 1,
          column: 1,
          message: 'Header configuration is missing X-Content-Type-Options: nosniff.',
          evidence: 'Missing X-Content-Type-Options: nosniff',
        }),
      );
    }

    // PCI-011: Referrer-Policy
    const refMatch = content.match(/Referrer-Policy[^\n]*/i);
    if (!refMatch) {
      if (!parseInlineSuppression(lines, 0, 'PCI-011')) {
        findings.push(
          createFinding(RULE_MAP.get('PCI-011'), {
            file: relPath,
            line: 1,
            column: 1,
            message: 'Header configuration is missing Referrer-Policy header.',
            evidence: 'Missing Referrer-Policy',
          }),
        );
      }
    } else {
      const refLine = lineNumberAtOffset(content, refMatch.index);
      const refBlock = lines.slice(Math.max(0, refLine - 1), Math.min(lines.length, refLine + 2)).join(' ');
      if (/\b(?:unsafe-url|no-referrer-when-downgrade)\b/i.test(refBlock) && !parseInlineSuppression(lines, Math.max(0, refLine - 1), 'PCI-011')) {
        findings.push(
          createFinding(RULE_MAP.get('PCI-011'), {
            file: relPath,
            line: refLine,
            column: 1,
            message: 'Unsafe Referrer-Policy value (unsafe-url / no-referrer-when-downgrade) risks leaking payment URLs.',
            evidence: refMatch[0].trim(),
          }),
        );
      }
    }

    // PCI-012: Permissions-Policy
    if (!/Permissions-Policy/i.test(content) && !parseInlineSuppression(lines, 0, 'PCI-012')) {
      findings.push(
        createFinding(RULE_MAP.get('PCI-012'), {
          file: relPath,
          line: 1,
          column: 1,
          message: 'Header configuration is missing Permissions-Policy header.',
          evidence: 'Missing Permissions-Policy',
        }),
      );
    }
  }

  return { findings, cspPolicies, isHeaderConfig: definesHeaders };
}
