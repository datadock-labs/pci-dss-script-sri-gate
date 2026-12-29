import { escapeMarkdownCell } from '../core/utils.js';

const MAX_TABLE_ROWS = 50;

export function formatMarkdown(report) {
  const passed = report.status === 'pass';
  const badge = passed ? 'PASS' : 'FAIL';
  const icon = passed ? '\u2705' : '\u274c';
  const counts = report.counts || {};
  const lines = [];

  lines.push(`## ${icon} PCI-DSS 6.4.3 Payment Script SRI & CSP Gate — **${badge}**`);
  lines.push('');
  lines.push('| Metric | Value |');
  lines.push('| --- | --- |');
  lines.push(`| Fail Threshold | \`${escapeMarkdownCell(report.failOn || 'error')}\`${report.strict ? ' (strict)' : ''} |`);
  lines.push(`| Files Scanned | ${counts.filesScanned ?? 0} |`);
  lines.push(`| External Scripts (SRI Verified / Unverified) | ${counts.externalScripts ?? 0} (${counts.verifiedSriScripts ?? 0} / ${counts.unverifiedSriScripts ?? 0}) |`);
  lines.push(`| Inline Scripts / CSP Policies | ${counts.inlineScripts ?? 0} / ${counts.cspPoliciesFound ?? 0} |`);
  lines.push(`| Errors / Warnings / Total | **${counts.errors ?? 0}** / **${counts.warnings ?? 0}** / **${counts.total ?? 0}** |`);
  lines.push(`| Baseline SHA-256 | \`${escapeMarkdownCell(report.baselineSha256 || '')}\` |`);
  lines.push(`| External Egress / PII | \`false\` / \`false\` |`);
  lines.push(`| Summary SHA-256 | \`${escapeMarkdownCell(report.summarySha256 || '')}\` |`);
  lines.push(`| Duration | ${report.durationMs ?? 0} ms |`);
  lines.push('');

  const findings = report.findings || [];
  if (findings.length === 0) {
    lines.push('All PCI-DSS v4.0.1 req. 6.4.3 & 11.6.1 payment script SRI, CSP, and security header checks passed with zero findings.');
    lines.push('');
    return `${lines.join('\n')}`;
  }

  lines.push('### Findings');
  lines.push('');
  lines.push('| Severity | Rule | Standard | Location | Message | Recommendation |');
  lines.push('| --- | --- | --- | --- | --- | --- |');

  const visible = findings.slice(0, MAX_TABLE_ROWS);
  for (const f of visible) {
    const sevBadge =
      f.severity === 'error'
        ? '\ud83d\udd34 error'
        : f.severity === 'note'
          ? '\ud83d\udd35 note'
          : '\ud83d\udfe1 warning';
    const location = `\`${escapeMarkdownCell(f.file)}:${f.line}\``;
    lines.push(
      `| ${sevBadge} | \`${escapeMarkdownCell(f.ruleId)}\` | ${escapeMarkdownCell(f.standard || '-')} | ${location} | ${escapeMarkdownCell(f.message)} | ${escapeMarkdownCell(f.recommendation || '-')} |`,
    );
  }

  lines.push('');
  if (findings.length > MAX_TABLE_ROWS) {
    lines.push(
      `_Showing first ${MAX_TABLE_ROWS} of ${findings.length} findings. Use JSON, CSV, inventory, or SARIF output for the complete list._`,
    );
    lines.push('');
  }

  return `${lines.join('\n')}`;
}
