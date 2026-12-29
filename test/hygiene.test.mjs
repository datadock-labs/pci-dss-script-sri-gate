import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveConfig, runPolicyGate, scanDirectory } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function collectFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git') continue;
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) collectFiles(abs, out);
    else if (entry.isFile()) out.push(abs);
  }
  return out;
}

describe('M54 Package, Node24 Action & Repository Hygiene', () => {
  it('package.json has zero dependencies, ESM type, MIT license, bin, exports, and Node >= 18', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
    assert.equal(pkg.name, '@datadock-labs/pci-dss-script-sri-gate');
    assert.equal(pkg.version, '1.0.0');
    assert.equal(pkg.type, 'module');
    assert.equal(pkg.license, 'MIT');
    assert.equal(pkg.bin['pci-dss-script-sri-gate'], './bin/cli.mjs');
    assert.equal(pkg.exports['.'], './src/index.js');
    assert.equal(pkg.engines.node, '>=18');
    assert.equal(pkg.scripts.test, 'node --test');
    assert.deepEqual(pkg.dependencies, {});
    assert.deepEqual(pkg.devDependencies, {});
  });

  it('action.yml uses node24, description <= 125 chars, and declares all inputs/outputs', () => {
    const yml = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');
    assert.ok(yml.includes('using: "node24"'));
    assert.ok(yml.includes('main: "bin/action-entry.mjs"'));
    const descMatch = yml.match(/^description:\s*"([^"]+)"/m);
    assert.ok(descMatch);
    assert.ok(descMatch[1].length <= 125, `description too long: ${descMatch[1].length}`);
    for (const key of ['path:', 'allow-script-hosts:', 'fail-on:', 'strict:', 'inventory-file:', 'sarif-file:', 'csv-file:', 'json-file:', 'baseline-sha256:']) {
      assert.ok(yml.includes(key), `action.yml missing ${key}`);
    }
  });

  it('all repository files are UTF-8 without BOM and use strict LF line endings', () => {
    const files = collectFiles(REPO_ROOT);
    assert.ok(files.length >= 20);
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs);
      const buf = fs.readFileSync(abs);
      assert.ok(
        !(buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf),
        `UTF-8 BOM found in ${rel}`,
      );
      assert.ok(!buf.toString('utf8').includes('\r\n'), `CRLF found in ${rel}`);
    }
  });

  it('source and bin files contain zero outbound network imports or fetch calls', () => {
    const files = collectFiles(path.join(REPO_ROOT, 'src')).concat(
      collectFiles(path.join(REPO_ROOT, 'bin')),
    );
    for (const abs of files) {
      const rel = path.relative(REPO_ROOT, abs);
      const text = fs.readFileSync(abs, 'utf8');
      assert.ok(
        !/from\s+['"](?:node:)?(?:http|https|http2|net|tls|dns|dgram)['"]/.test(text),
        `Network module import in ${rel}`,
      );
      assert.ok(!/\bfetch\s*\(/.test(text), `fetch() call found in ${rel}`);
    }
  });

  it('README, OPS, and CHANGELOG include the exact M54 privacy policy URL', () => {
    const url = 'https://datadock-labs.github.io/privacy/github-pci-dss-script-sri-gate.html';
    assert.ok(fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8').includes(url));
    assert.ok(fs.readFileSync(path.join(REPO_ROOT, 'OPS.md'), 'utf8').includes(url));
    assert.ok(fs.readFileSync(path.join(REPO_ROOT, 'CHANGELOG.md'), 'utf8').includes(url));
  });

  it('passes dogfood self-scan on src/ and bin/ with zero errors and zero warnings', () => {
    const config = resolveConfig({ rootDir: REPO_ROOT, overrides: { ignorePaths: ['test'] } });
    const scan = scanDirectory(REPO_ROOT, config);
    const report = runPolicyGate(scan, config);
    assert.equal(report.status, 'pass', JSON.stringify(report.findings, null, 2));
    assert.equal(report.counts.errors, 0, JSON.stringify(report.findings, null, 2));
    assert.equal(report.counts.warnings, 0, JSON.stringify(report.findings, null, 2));
    assert.equal(report.externalEgress, false);
    assert.equal(report.piiCollected, false);
  });
});
