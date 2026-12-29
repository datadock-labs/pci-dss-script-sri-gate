import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  SARIF_SCHEMA,
  SARIF_VERSION,
  formatCsv,
  formatInventory,
  formatJson,
  formatMarkdown,
  formatSarif,
  scanContent,
} from '../src/index.js';

const VALID_SHA384 = 'sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC';

function makeSampleReport() {
  const html = [
    `<script src="https://cdn.example.com/safe/1.0.0/safe.js" integrity="${VALID_SHA384}" crossorigin="anonymous" data-pci-justification="Checkout UI"></script>`,
    '<script src="https://js.example.com/missing-sri.js"></script>',
    '<script>window.unsafeInline = true;</script>',
  ].join('\n');
  return scanContent('checkout.html', html);
}

describe('M54 Reporters & PCI 6.4.3 Inventory Export', () => {
  it('formatInventory exports deterministic PCI 6.4.3 Script Inventory JSON with baselineSha256', () => {
    const report = makeSampleReport();
    const invA = formatInventory(report);
    const invB = formatInventory(report);
    assert.equal(invA, invB);

    const parsed = JSON.parse(invA);
    assert.equal(parsed.schema, 'datadock.pci-dss.script-inventory');
    assert.equal(parsed.baselineSha256, report.baselineSha256);
    assert.match(parsed.baselineSha256, /^[0-9a-f]{64}$/);
    assert.equal(parsed.tool.externalEgress, false);
    assert.equal(parsed.tool.piiCollected, false);
    assert.equal(parsed.summary.externalScripts, 2);
    assert.equal(parsed.summary.inlineScripts, 1);
    assert.equal(parsed.summary.verifiedSriScripts, 1);
    assert.equal(parsed.summary.unverifiedSriScripts, 1);
    assert.equal(parsed.scripts.length, 3);
    assert.ok(parsed.scripts.every((s) => /^[0-9a-f]{64}$/.test(s.entrySha256)));
  });

  it('formatSarif emits valid SARIF 2.1.0 with baselineSha256 and ruleIndex mapping', () => {
    const report = makeSampleReport();
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.$schema, SARIF_SCHEMA);
    assert.equal(sarif.version, SARIF_VERSION);
    assert.equal(sarif.runs.length, 1);
    const run = sarif.runs[0];
    assert.equal(run.properties.externalEgress, false);
    assert.equal(run.properties.piiCollected, false);
    assert.equal(run.properties.baselineSha256, report.baselineSha256);
    assert.equal(run.tool.driver.rules.length, 14);
    assert.ok(run.results.length >= 2);
    for (const r of run.results) {
      assert.ok(Number.isInteger(r.ruleIndex));
      assert.equal(run.tool.driver.rules[r.ruleIndex].id, r.ruleId);
    }
  });

  it('formatJson wraps report with verifiable SHA-256 integrity envelope', () => {
    const report = makeSampleReport();
    const envelope = JSON.parse(formatJson(report));
    assert.equal(envelope.externalEgress, false);
    assert.equal(envelope.piiCollected, false);
    assert.equal(envelope.integrity.algorithm, 'SHA-256');
    const copy = { ...envelope };
    delete copy.integrity;
    const expected = crypto.createHash('sha256').update(JSON.stringify(copy)).digest('hex');
    assert.equal(envelope.integrity.sha256, expected);
  });

  it('formatCsv produces RFC 4180 CRLF output with CWE-1236 formula neutralization', () => {
    const report = makeSampleReport();
    report.findings.push({
      ruleId: 'PCI-001',
      family: 'sri-integrity',
      standard: 'PCI-DSS v4.0.1 Req. 6.4.3',
      severity: 'error',
      file: 'checkout.html',
      line: 1,
      message: '=CMD("calc")',
      recommendation: '+fix',
    });
    const csv = formatCsv(report);
    assert.ok(csv.endsWith('\r\n'));
    assert.ok(csv.startsWith('severity,ruleId,family,standard,file,line,message,recommendation\r\n'));
    assert.ok(csv.includes("'=CMD"));
    assert.ok(csv.includes("'+fix"));
  });

  it('formatMarkdown renders PASS summary when zero findings', () => {
    const report = scanContent('clean.html', '<h1>Safe</h1>');
    const md = formatMarkdown(report);
    assert.ok(md.includes('**PASS**'));
    assert.ok(md.includes('Baseline SHA-256'));
    assert.ok(md.includes(report.baselineSha256));
    assert.ok(md.includes('zero findings'));
  });

  it('formatMarkdown renders FAIL findings table and truncates beyond 50 rows', () => {
    const lines = Array.from({ length: 55 }, (_, i) => `<script src="https://cdn.example.com/s${i}.js"></script>`).join('\n');
    const report = scanContent('many.html', lines);
    const md = formatMarkdown(report);
    assert.ok(md.includes('**FAIL**'));
    assert.ok(md.includes('Showing first 50 of'));
  });
});
