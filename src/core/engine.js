import path from 'node:path';
import { resolveConfig, shouldFailGate } from './config.js';
import {
  ALL_RULES,
  RULES,
  scanCspAndHeaderRules,
  scanScriptSriRules,
} from './rules/index.js';
import { classifyFile } from './scanner.js';
import {
  canonicalStringify,
  normalizeLineEndings,
  sha256Hex,
  sortFindings,
  toPosixPath,
} from './utils.js';

export const TOOL_NAME = 'pci-dss-script-sri-gate';
export const TOOL_DISPLAY_NAME = 'PCI-DSS 6.4.3 Payment Script SRI & CSP Gate';
export const TOOL_VERSION = '1.0.0';
export const TOOL_URI = 'https://github.com/datadock-labs/pci-dss-script-sri-gate';
export const PRIVACY_URI = 'https://datadock-labs.github.io/privacy/github-pci-dss-script-sri-gate.html';

export { ALL_RULES, RULES };

function sortScripts(scripts) {
  return [...scripts].sort(
    (a, b) =>
      String(a.file || '').localeCompare(String(b.file || '')) ||
      (a.line || 0) - (b.line || 0) ||
      String(a.src || '').localeCompare(String(b.src || '')) ||
      String(a.kind || '').localeCompare(String(b.kind || '')),
  );
}

function applyPolicy(findings, config) {
  const disabled = new Set((config.disableRules || []).map((r) => String(r).toUpperCase()));
  const sevOverrides = config.ruleSeverities || {};
  const out = [];
  for (const f of findings) {
    if (disabled.has(f.ruleId)) continue;
    const override = sevOverrides[f.ruleId];
    if (override === 'off') continue;
    out.push({ ...f, severity: override || f.severity });
  }
  return sortFindings(out);
}

export function runPolicyGate(scanResult, config = {}) {
  const start = Date.now();
  const resolvedConfig = {
    allowScriptHosts: config.allowScriptHosts || [],
    failOn: config.failOn || 'error',
    strict: Boolean(config.strict),
    disableRules: config.disableRules || [],
    ruleSeverities: config.ruleSeverities || {},
  };

  const disabled = new Set(resolvedConfig.disableRules.map((r) => String(r).toUpperCase()));
  const rulesEvaluated = RULES
    .filter((r) => !disabled.has(r.id) && resolvedConfig.ruleSeverities[r.id] !== 'off')
    .map((r) => r.id);

  const hasRepoInventory = (scanResult.files || []).some((f) => f.kind === 'pci-inventory');

  const rawFindings = [];
  const allScripts = [];
  const allCspPolicies = [];
  let headerConfigsFound = 0;
  let filesScanned = 0;

  for (const file of scanResult.files || []) {
    if (file.isBinary || file.skippedLarge || !file.kind || file.kind === 'ignore' || file.kind === 'pci-inventory') {
      continue;
    }
    filesScanned += 1;

    const scriptRes = scanScriptSriRules(file.path, file.content, {
      allowScriptHosts: resolvedConfig.allowScriptHosts,
      hasRepoInventory,
    });
    rawFindings.push(...scriptRes.findings);
    allScripts.push(...scriptRes.scripts);

    const headerRes = scanCspAndHeaderRules(file.path, file.content);
    rawFindings.push(...headerRes.findings);
    allCspPolicies.push(...headerRes.cspPolicies);
    if (headerRes.isHeaderConfig) headerConfigsFound += 1;
  }

  const findings = applyPolicy(rawFindings, resolvedConfig);
  const scripts = sortScripts(allScripts);
  const cspPolicies = [...allCspPolicies].sort(
    (a, b) => String(a.file).localeCompare(String(b.file)) || (a.line || 0) - (b.line || 0),
  );

  let errors = 0;
  let warnings = 0;
  let notes = 0;
  for (const f of findings) {
    if (f.severity === 'error') errors += 1;
    else if (f.severity === 'warning') warnings += 1;
    else notes += 1;
  }

  const externalScripts = scripts.filter((s) => s.kind === 'external');
  const inlineScripts = scripts.filter((s) => s.kind === 'inline');
  const verifiedSriScripts = externalScripts.filter((s) => s.hasSri).length;
  const unverifiedSriScripts = externalScripts.length - verifiedSriScripts;

  const baselineSha256 = sha256Hex(
    canonicalStringify({
      scripts: scripts.map((s) => ({
        kind: s.kind,
        src: s.src,
        file: s.file,
        line: s.line,
        integrity: s.integrity,
        crossorigin: s.crossorigin,
        entrySha256: s.entrySha256,
      })),
      cspPolicies,
    }),
  );

  const failed = shouldFailGate({
    errors,
    warnings,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
  });

  const counts = {
    filesScanned,
    totalScripts: scripts.length,
    externalScripts: externalScripts.length,
    inlineScripts: inlineScripts.length,
    verifiedSriScripts,
    unverifiedSriScripts,
    cspPoliciesFound: cspPolicies.length,
    headerConfigsFound,
    errors,
    warnings,
    notes,
    total: findings.length,
  };

  const summarySha256 = sha256Hex(
    canonicalStringify({
      tool: TOOL_NAME,
      version: TOOL_VERSION,
      status: failed ? 'fail' : 'pass',
      baselineSha256,
      counts,
      findings: findings.map((f) => ({
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        message: f.message,
      })),
    }),
  );

  return {
    tool: {
      name: TOOL_NAME,
      displayName: TOOL_DISPLAY_NAME,
      version: TOOL_VERSION,
      informationUri: TOOL_URI,
      privacyUri: PRIVACY_URI,
    },
    project: {
      name: scanResult.rootDir ? path.basename(scanResult.rootDir) : 'payment-web-app',
      version: '1.0.0',
    },
    status: failed ? 'fail' : 'pass',
    failed,
    failOn: resolvedConfig.failOn,
    strict: resolvedConfig.strict,
    externalEgress: false,
    piiCollected: false,
    rulesEvaluated,
    counts,
    baselineSha256,
    inventory: {
      scripts,
      cspPolicies,
      hasRepoInventory,
    },
    summarySha256,
    durationMs: Date.now() - start,
    findings,
  };
}

export function scanContent(relPathOrContent, maybeContent, options = {}) {
  let relPath = relPathOrContent;
  let content = maybeContent;
  let opts = options;

  if (typeof maybeContent !== 'string') {
    opts = maybeContent && typeof maybeContent === 'object' ? maybeContent : {};
    relPath = opts.filePath || opts.file || 'checkout.html';
    content = String(relPathOrContent ?? '');
  }

  const config = resolveConfig({
    rootDir: opts.rootDir || process.cwd(),
    configPath: opts.configPath || '',
    overrides: opts.overrides || opts,
  });

  const posixRel = toPosixPath(relPath || 'checkout.html');
  const normalized = normalizeLineEndings(content);
  const kind = classifyFile(posixRel);

  return runPolicyGate(
    {
      mode: 'scan',
      rootDir: opts.rootDir || process.cwd(),
      files: [
        {
          path: posixRel,
          content: normalized,
          kind: kind === 'ignore' ? 'auditable' : kind,
          isBinary: false,
          skippedLarge: false,
        },
      ],
    },
    config,
  );
}

export function listRules({ family = '' } = {}) {
  const filter = String(family || '').trim().toLowerCase();
  const rules = filter ? RULES.filter((r) => r.family === filter) : RULES;
  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    externalEgress: false,
    total: rules.length,
    rules: rules.map((r) => ({ ...r })),
  };
}
