import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'pci-sri-test-'));
}

function runCli(args, cwd = REPO_ROOT) {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      status: err.status ?? 2,
      stdout: String(err.stdout || ''),
      stderr: String(err.stderr || ''),
    };
  }
}

describe('M54 CLI & GitHub Action Entry', () => {
  it('CLI rules --json prints all 14 rules and exits 0', () => {
    const res = runCli(['rules', '--json']);
    assert.equal(res.status, 0);
    const rules = JSON.parse(res.stdout);
    assert.equal(rules.length, 14);
    assert.equal(rules[0].id, 'PCI-001');
  });

  it('CLI --help and --version exit 0', () => {
    assert.equal(runCli(['--help']).status, 0);
    const ver = runCli(['--version']);
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), '1.0.0');
  });

  it('CLI scan returns exit 1 on violation and writes inventory, sarif, csv, json', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, 'checkout.html'), '<script src="https://cdn.example.com/a.js"></script>\n');
      const inv = path.join(dir, 'out', 'inv.json');
      const sarif = path.join(dir, 'out', 'res.sarif');
      const csv = path.join(dir, 'out', 'res.csv');
      const jsonFile = path.join(dir, 'out', 'res.json');

      const res = runCli([
        'scan', dir,
        '--inventory-file', inv,
        '--sarif', sarif,
        '--csv', csv,
        '--json-file', jsonFile,
      ]);
      assert.equal(res.status, 1);
      assert.ok(fs.existsSync(inv));
      assert.ok(fs.existsSync(sarif));
      assert.ok(fs.existsSync(csv));
      assert.ok(fs.existsSync(jsonFile));
      assert.equal(JSON.parse(fs.readFileSync(inv, 'utf8')).summary.unverifiedSriScripts, 1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('CLI returns exit 2 on unknown option or missing scan dir', () => {
    assert.equal(runCli(['--bogus-flag']).status, 2);
    assert.equal(runCli(['scan', path.join(os.tmpdir(), 'does-not-exist-pci-sri-999')]).status, 2);
  });

  it('CLI supports --fail-on none and --markdown stdout', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, 'index.html'), '<script src="https://cdn.example.com/a.js"></script>\n');
      const res = runCli(['scan', dir, '--fail-on', 'none', '--markdown']);
      assert.equal(res.status, 0);
      assert.ok(res.stdout.includes('PCI-DSS 6.4.3 Payment Script SRI & CSP Gate'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('action-entry writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, inventory, and sarif', () => {
    const dir = makeTempDir();
    try {
      fs.writeFileSync(path.join(dir, 'index.html'), '<script src="https://cdn.example.com/a.js"></script>\n');
      const outputFile = path.join(dir, 'gh_output.txt');
      const summaryFile = path.join(dir, 'gh_summary.md');

      const report = runAction({
        GITHUB_WORKSPACE: dir,
        GITHUB_OUTPUT: outputFile,
        GITHUB_STEP_SUMMARY: summaryFile,
        INPUT_PATH: '.',
        'INPUT_INVENTORY-FILE': 'reports/inv.json',
        'INPUT_SARIF-FILE': 'reports/pci.sarif',
        'INPUT_WRITE-SUMMARY': 'true',
      });

      assert.equal(report.status, 'fail');
      const ghOut = fs.readFileSync(outputFile, 'utf8');
      assert.ok(ghOut.includes('status=fail'));
      assert.ok(ghOut.includes('external-scripts=1'));
      assert.ok(ghOut.includes('unverified-scripts=1'));
      assert.ok(ghOut.includes(`baseline-sha256=${report.baselineSha256}`));
      assert.ok(ghOut.includes('inventory-file=reports/inv.json'));
      assert.ok(ghOut.includes('sarif-file=reports/pci.sarif'));
      assert.ok(fs.readFileSync(summaryFile, 'utf8').includes('PCI-DSS 6.4.3'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
