import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanSupplyChainDiffs } from '../src/supplyChain.js';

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
