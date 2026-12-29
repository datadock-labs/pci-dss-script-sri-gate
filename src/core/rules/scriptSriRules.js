import {
  createFinding,
  getExtension,
  isCommentLine,
  isRegexDefinitionLine,
  lineNumberAtOffset,
  parseInlineSuppression,
  sha256Hex,
} from '../utils.js';
import { RULE_MAP } from './catalog.js';

const MARKUP_EXTS = new Set([
  '.html', '.htm', '.ejs', '.hbs', '.twig', '.njk', '.php',
  '.jsx', '.tsx', '.vue', '.svelte', '.astro',
]);

const SCRIPT_CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.vue', '.svelte', '.astro', '.html', '.htm',
]);

const SCRIPT_TAG_RE = /<(script|Script)\b([^>]*)(?:\/>|>([\s\S]*?)<\/\1>)/g;

const NON_EXEC_SCRIPT_TYPES = new Set([
  'application/json',
  'application/ld+json',
  'importmap',
  'speculationrules',
  'text/template',
  'text/html',
]);

const VALID_SRI_TOKEN_RE = /^(sha256|sha384|sha512)-[A-Za-z0-9+/]{32,}={0,2}$/;

const MUTABLE_CDN_RE =
  /(?:@latest\b|\/latest\/|\b(?:unpkg\.com|cdn\.jsdelivr\.net\/npm|esm\.sh)\/(?:@[^/]+\/)?[A-Za-z0-9._-]+(?:\/|$)(?!.*@[0-9]+\.[0-9]+))/i;

const INLINE_EVENT_HANDLER_RE =
  /\s(on(?:click|load|error|submit|mouseover|focus|change|input))\s*=\s*["'][^"']+["']/i;

const DYNAMIC_INJECTION_RE =
  /(?:\bdocument\.write(?:ln)?\s*\(|\beval\s*\(|\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*["'`])/;

const DYNAMIC_CREATE_SCRIPT_RE = /\bdocument\.createElement\s*\(\s*["']script["']\s*\)/;

function extractAttr(attrs, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|\\{\\s*["'\`]([^"'\`]*)["'\`]\\s*\\}|\\{([^}]*)\\})`, 'i');
  const m = String(attrs || '').match(re);
  if (!m) return null;
  return (m[1] ?? m[2] ?? m[3] ?? m[4] ?? '').trim();
}

function hasBooleanAttr(attrs, name) {
  return new RegExp(`\\b${name}(?:\\s*=|\\s|$)`, 'i').test(String(attrs || ''));
}

function extractHost(url) {
  const m = String(url || '').match(/^(?:https?:)?\/\/([^/:?#]+)/i);
  return m ? m[1].toLowerCase() : '';
}

function isExternalScriptUrl(src) {
  return /^(?:https?:\/\/|\/\/)/i.test(String(src || '').trim());
}

export function scanScriptSriRules(relPath, content, opts = {}) {
  const ext = getExtension(relPath);
  const findings = [];
  const scripts = [];
  const lines = content.split('\n');
  const allowHosts = new Set((opts.allowScriptHosts || []).map((h) => String(h).toLowerCase()));
  const hasRepoInventory = Boolean(opts.hasRepoInventory);
  const isPaymentPath = /(?:checkout|payment|billing|card|cart|pay|wallet|stripe|adyen|braintree)/i.test(relPath);

  // 1. Parse HTML / JSX / TSX / Vue / Svelte / Astro <script> tags
  if (MARKUP_EXTS.has(ext)) {
    SCRIPT_TAG_RE.lastIndex = 0;
    let match;
    while ((match = SCRIPT_TAG_RE.exec(content)) !== null) {
      const attrs = match[2] || '';
      const body = (match[3] || '').trim();
      const lineNo = lineNumberAtOffset(content, match.index);
      const lineIdx = Math.max(0, lineNo - 1);
      const tagPreview = match[0].split('\n')[0].trim();

      const src = extractAttr(attrs, 'src');
      const integrity = extractAttr(attrs, 'integrity');
      const crossorigin = extractAttr(attrs, 'crossorigin') ?? (hasBooleanAttr(attrs, 'crossorigin') ? 'anonymous' : null);
      const nonce = extractAttr(attrs, 'nonce');
      const typeAttr = (extractAttr(attrs, 'type') || '').toLowerCase();
      const justification =
        extractAttr(attrs, 'data-pci-justification') ||
        extractAttr(attrs, 'data-justification') ||
        '';

      // Skip Vue/Svelte component <script setup> / <script lang="ts"> blocks (compiled, not runtime HTML inline script)
      if ((ext === '.vue' || ext === '.svelte') && !src && (hasBooleanAttr(attrs, 'setup') || extractAttr(attrs, 'lang'))) {
        continue;
      }

      if (src && isExternalScriptUrl(src)) {
        const host = extractHost(src);
        let sriAlgorithm = '';
        let sriValid = false;
        if (integrity) {
          const tokens = integrity.split(/\s+/).filter(Boolean);
          const parsedTokens = tokens.map((t) => t.match(VALID_SRI_TOKEN_RE)).filter(Boolean);
          if (parsedTokens.length > 0) {
            sriValid = true;
            const algs = parsedTokens.map((m) => m[1].toLowerCase());
            if (algs.includes('sha512')) sriAlgorithm = 'sha512';
            else if (algs.includes('sha384')) sriAlgorithm = 'sha384';
            else sriAlgorithm = 'sha256';
          }
        }

        const isHttpPlaintext = /^http:\/\//i.test(src);
        const isMutable = MUTABLE_CDN_RE.test(src);
        const pinned = !isHttpPlaintext && !isMutable;

        scripts.push({
          kind: 'external',
          src,
          host,
          file: relPath,
          line: lineNo,
          hasSri: Boolean(integrity) && sriValid,
          sriAlgorithm: sriAlgorithm || null,
          integrity: integrity || null,
          crossorigin: crossorigin || null,
          nonce: nonce || null,
          pinned,
          justification: justification || null,
          entrySha256: sha256Hex(`${relPath}:${lineNo}:${src}:${integrity || ''}`),
        });

        // PCI-001: Missing integrity attribute
        if (!integrity && !parseInlineSuppression(lines, lineIdx, 'PCI-001')) {
          findings.push(
            createFinding(RULE_MAP.get('PCI-001'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `External script '${src}' is missing a Subresource Integrity (integrity="sha384-...") attribute (PCI-DSS 6.4.3).`,
              evidence: tagPreview,
              metadata: { src },
            }),
          );
        } else if (integrity) {
          // PCI-002: Missing crossorigin
          if (!crossorigin && !parseInlineSuppression(lines, lineIdx, 'PCI-002')) {
            findings.push(
              createFinding(RULE_MAP.get('PCI-002'), {
                file: relPath,
                line: lineNo,
                column: 1,
                message: `External SRI script '${src}' omits crossorigin="anonymous" required for CORS integrity verification.`,
                evidence: tagPreview,
                metadata: { src },
              }),
            );
          }

          // PCI-003: Weak sha256 or malformed integrity hash
          if (!sriValid && !parseInlineSuppression(lines, lineIdx, 'PCI-003')) {
            findings.push(
              createFinding(RULE_MAP.get('PCI-003'), {
                severity: 'error',
                file: relPath,
                line: lineNo,
                column: 1,
                message: `External script '${src}' has a malformed SRI integrity value ('${integrity}').`,
                evidence: tagPreview,
                metadata: { src, integrity },
              }),
            );
          } else if (sriAlgorithm === 'sha256' && !parseInlineSuppression(lines, lineIdx, 'PCI-003')) {
            findings.push(
              createFinding(RULE_MAP.get('PCI-003'), {
                file: relPath,
                line: lineNo,
                column: 1,
                message: `External script '${src}' uses sha256 SRI hash; upgrade to sha384 or sha512.`,
                evidence: tagPreview,
                metadata: { src, sriAlgorithm },
              }),
            );
          }
        }

        // PCI-004: Plaintext http:// or unpinned mutable CDN URL
        if ((isHttpPlaintext || (isMutable && !allowHosts.has(host))) && !parseInlineSuppression(lines, lineIdx, 'PCI-004')) {
          findings.push(
            createFinding(RULE_MAP.get('PCI-004'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: isHttpPlaintext
                ? `External script '${src}' uses insecure plaintext http:// transport; require https://.`
                : `External CDN script '${src}' uses an unpinned or mutable version URL (@latest/unversioned).`,
              evidence: tagPreview,
              metadata: { src },
            }),
          );
        }

        // PCI-014: External script missing PCI 6.4.3 written business justification on payment pages
        if (!justification && !hasRepoInventory && isPaymentPath && !parseInlineSuppression(lines, lineIdx, 'PCI-014')) {
          findings.push(
            createFinding(RULE_MAP.get('PCI-014'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: `Payment-page external script '${src}' lacks data-pci-justification metadata or committed PCI 6.4.3 script inventory.`,
              evidence: tagPreview,
              metadata: { src },
            }),
          );
        }
      } else if (!src && body && !NON_EXEC_SCRIPT_TYPES.has(typeAttr)) {
        scripts.push({
          kind: 'inline',
          src: null,
          host: null,
          file: relPath,
          line: lineNo,
          hasSri: false,
          sriAlgorithm: null,
          integrity: null,
          crossorigin: null,
          nonce: nonce || null,
          pinned: true,
          justification: justification || null,
          entrySha256: sha256Hex(`${relPath}:${lineNo}:inline:${sha256Hex(body)}`),
        });

        // PCI-005: Inline <script> without nonce
        if (!nonce && !parseInlineSuppression(lines, lineIdx, 'PCI-005')) {
          findings.push(
            createFinding(RULE_MAP.get('PCI-005'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: 'Inline executable <script> block lacks a CSP nonce attribute (PCI-DSS 6.4.3).',
              evidence: tagPreview,
            }),
          );
        }
      }
    }
  }

  // 2. Line-by-line scan for inline HTML event handlers (PCI-005) and dynamic script injection (PCI-013)
  if (SCRIPT_CODE_EXTS.has(ext) || MARKUP_EXTS.has(ext)) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const lineNo = i + 1;
      const trimmed = line.trim();
      if (!trimmed || isCommentLine(line, ext) || isRegexDefinitionLine(line)) continue;

      // PCI-005: Inline HTML event handlers in markup
      if ((ext === '.html' || ext === '.htm' || ext === '.ejs' || ext === '.hbs' || ext === '.php') && INLINE_EVENT_HANDLER_RE.test(line)) {
        const m = line.match(INLINE_EVENT_HANDLER_RE);
        if (m && !parseInlineSuppression(lines, i, 'PCI-005')) {
          findings.push(
            createFinding(RULE_MAP.get('PCI-005'), {
              file: relPath,
              line: lineNo,
              column: Math.max(1, (m.index ?? 0) + 1),
              message: `Inline DOM event handler attribute '${m[1]}' bypasses strict nonce-based CSP (PCI-DSS 6.4.3).`,
              evidence: trimmed,
            }),
          );
        }
      }

      // PCI-013: Dynamic script injection (document.write, eval, new Function, string setTimeout)
      if (DYNAMIC_INJECTION_RE.test(line) && !parseInlineSuppression(lines, i, 'PCI-013')) {
        const m = line.match(DYNAMIC_INJECTION_RE);
        scripts.push({
          kind: 'dynamic',
          src: null,
          host: null,
          file: relPath,
          line: lineNo,
          hasSri: false,
          sriAlgorithm: null,
          integrity: null,
          crossorigin: null,
          nonce: null,
          pinned: false,
          justification: null,
          entrySha256: sha256Hex(`${relPath}:${lineNo}:dynamic:${trimmed}`),
        });
        findings.push(
          createFinding(RULE_MAP.get('PCI-013'), {
            file: relPath,
            line: lineNo,
            column: Math.max(1, (m?.index ?? 0) + 1),
            message: `Dynamic script injection / runtime eval sink ('${m ? m[0].trim() : 'eval'}') violates PCI-DSS 6.4.3 script integrity controls.`,
            evidence: trimmed,
            metadata: { isPaymentPath },
          }),
        );
      }

      // PCI-013: document.createElement('script') setting .src without .integrity
      if (DYNAMIC_CREATE_SCRIPT_RE.test(line)) {
        const window = lines.slice(i, Math.min(lines.length, i + 10)).join('\n');
        const setsSrc = /\.src\s*=/.test(window);
        const setsIntegrity = /\.integrity\s*=/.test(window);
        if (setsSrc && !setsIntegrity && !parseInlineSuppression(lines, i, 'PCI-013')) {
          scripts.push({
            kind: 'dynamic',
            src: 'dynamic-createElement-script',
            host: null,
            file: relPath,
            line: lineNo,
            hasSri: false,
            sriAlgorithm: null,
            integrity: null,
            crossorigin: null,
            nonce: null,
            pinned: false,
            justification: null,
            entrySha256: sha256Hex(`${relPath}:${lineNo}:createElement-script`),
          });
          findings.push(
            createFinding(RULE_MAP.get('PCI-013'), {
              file: relPath,
              line: lineNo,
              column: 1,
              message: "Dynamic document.createElement('script') assigns .src without setting .integrity (SRI).",
              evidence: trimmed,
              metadata: { isPaymentPath },
            }),
          );
        }
      }
    }
  }

  return { findings, scripts };
}
