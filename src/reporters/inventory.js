import { TOOL_NAME, TOOL_VERSION } from '../core/engine.js';
import { canonicalStringify, sha256Hex } from '../core/utils.js';

export const INVENTORY_SCHEMA_VERSION = '1.0.0';
export const INVENTORY_STANDARD = 'PCI-DSS v4.0.1 Req. 6.4.3 & 11.6.1';

export function formatInventory(report, options = {}) {
  const project = report.project || { name: 'payment-web-app', version: '1.0.0' };
  const generatedAt = options.timestamp || '2026-01-01T00:00:00.000Z';
  const rawScripts = report.inventory?.scripts || [];
  const rawCspPolicies = report.inventory?.cspPolicies || [];

  const scripts = rawScripts
    .slice()
    .sort(
      (a, b) =>
        String(a.file || '').localeCompare(String(b.file || '')) ||
        (a.line || 0) - (b.line || 0) ||
        String(a.src || '').localeCompare(String(b.src || '')) ||
        String(a.kind || '').localeCompare(String(b.kind || '')),
    )
    .map((s) => ({
      kind: s.kind || 'external',
      src: s.src ?? null,
      host: s.host ?? null,
      file: s.file || '.',
      line: s.line ?? 1,
      hasSri: Boolean(s.hasSri),
      sriAlgorithm: s.sriAlgorithm ?? null,
      integrity: s.integrity ?? null,
      crossorigin: s.crossorigin ?? null,
      nonce: s.nonce ?? null,
      pinned: Boolean(s.pinned),
      justification: s.justification ?? null,
      entrySha256: s.entrySha256 || sha256Hex(`${s.file}:${s.line}:${s.src || s.kind}:${s.integrity || ''}`),
    }));

  const cspPolicies = rawCspPolicies
    .slice()
    .sort(
      (a, b) =>
        String(a.file || '').localeCompare(String(b.file || '')) ||
        (a.line || 0) - (b.line || 0),
    )
    .map((p) => ({
      file: p.file || '.',
      line: p.line ?? 1,
      source: p.source || 'header',
      policy: p.policy || '',
    }));

  const computedBaselineSha256 =
    report.baselineSha256 ||
    sha256Hex(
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

  const externalScripts = scripts.filter((s) => s.kind === 'external');
  const inlineScripts = scripts.filter((s) => s.kind === 'inline');
  const dynamicScripts = scripts.filter((s) => s.kind === 'dynamic');
  const verifiedSriScripts = externalScripts.filter((s) => s.hasSri).length;
  const unverifiedSriScripts = externalScripts.length - verifiedSriScripts;

  const inventory = {
    schema: 'datadock.pci-dss.script-inventory',
    schemaVersion: INVENTORY_SCHEMA_VERSION,
    standard: INVENTORY_STANDARD,
    generatedAt,
    tool: {
      name: `@datadock-labs/${TOOL_NAME}`,
      version: TOOL_VERSION,
      externalEgress: false,
      piiCollected: false,
    },
    project: {
      name: project.name || 'payment-web-app',
      version: project.version || '1.0.0',
    },
    baselineSha256: computedBaselineSha256,
    summary: {
      totalScripts: scripts.length,
      externalScripts: externalScripts.length,
      inlineScripts: inlineScripts.length,
      dynamicScripts: dynamicScripts.length,
      verifiedSriScripts,
      unverifiedSriScripts,
      cspPoliciesFound: cspPolicies.length,
      hasRepoInventory: Boolean(report.inventory?.hasRepoInventory),
      status: report.status || 'pass',
    },
    scripts,
    cspPolicies,
  };

  return `${JSON.stringify(inventory, null, 2)}\n`;
}
