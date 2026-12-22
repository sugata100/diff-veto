import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanSupplyChainDiffs, OsvSqliteCache, probeOsvVulnerabilities } from '../src/supplyChain.js';

describe('src/supplyChain.js', () => {
  it('flags lifecycle hooks added to package.json', () => {
    const findings = scanSupplyChainDiffs({
      diffs: [
        {
          path: 'package.json',
          addedLines: [{ line: 12, text: '    "postinstall": "node scripts/setup.js"' }],
        },
      ],
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'SC_LIFECYCLE_HOOK_ADDED');
    assert.equal(findings[0].severity, 'HIGH');
  });

  it('flags lockfile drift, hasInstallScript, and unsafe resolved sources', () => {
    const findings = scanSupplyChainDiffs({
      diffs: [
        {
          path: 'package-lock.json',
          addedLines: [
            { line: 10, text: '      "resolved": "http://registry.npmjs.org/foo/-/foo-1.0.0.tgz",' },
            { line: 11, text: '      "hasInstallScript": true,' },
          ],
        },
      ],
    });
    const ruleIds = findings.map((f) => f.ruleId);
    assert.ok(ruleIds.includes('SC_LOCKFILE_DRIFT'));
    assert.ok(ruleIds.includes('SC_INSTALL_SCRIPT_ADDED'));
    assert.ok(ruleIds.includes('SC_UNSAFE_DEP_SOURCE'));
  });

  it('does NOT flag lockfile drift when package.json in same dir is also changed', () => {
    const findings = scanSupplyChainDiffs({
      diffs: [
        { path: 'package.json', addedLines: [{ line: 5, text: '    "pkg": "^1.0.0"' }] },
        { path: 'package-lock.json', addedLines: [{ line: 5, text: '      "version": "1.0.0"' }] },
      ],
    });
    assert.equal(findings.length, 0);
  });
});
describe('OsvSqliteCache and probeOsvVulnerabilities', () => {
  it('caches OSV batch results and skips duplicate fetches', async () => {
    const cache = new OsvSqliteCache(':memory:', { ttlMs: 60_000 });
    let calls = 0;
    const fetchImpl = async () => {
      calls += 1;
      return {
        ok: true,
        async json() {
          return { results: [{ vulns: [{ id: 'GHSA-demo-1234' }] }] };
        },
      };
    };
    const pkgs = [{ name: 'demo-pkg', version: '1.0.0', ecosystem: 'npm' }];
    const first = await probeOsvVulnerabilities(pkgs, { cache, fetchImpl });
    const second = await probeOsvVulnerabilities(pkgs, { cache, fetchImpl });
    assert.equal(first.length, 1);
    assert.equal(first[0].ruleId, 'SC_OSV_ADVISORY');
    assert.equal(second.length, 1);
    assert.equal(calls, 1);
    cache.close();
  });

  it('expires entries after TTL', async () => {
    const cache = new OsvSqliteCache(':memory:', { ttlMs: 10 });
    await cache.init();
    cache.set('npm:exp@1.0.0', ['GHSA-exp-1'], 5);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(cache.get('npm:exp@1.0.0'), null);
    cache.close();
  });

  it('emits SC_OSV_PROBE_FAILED when failClosed is true on errors', async () => {
    const fetchImpl = async () => {
      throw new Error('network down');
    };
    const findings = await probeOsvVulnerabilities(
      [{ name: 'demo-pkg', version: '1.0.0', ecosystem: 'npm' }],
      { failClosed: true, fetchImpl },
    );
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'SC_OSV_PROBE_FAILED');
  });
});
