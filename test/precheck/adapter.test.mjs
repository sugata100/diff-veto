import test from 'node:test';
import assert from 'node:assert/strict';
import { runPrecheckOnRepo } from '../../src/precheckAdapter.js';
import { checkRepository } from '../../src/index.js';

test('runPrecheckOnRepo returns SARIF 2.1.0 for valid repo', () => {
  const res = runPrecheckOnRepo({ dir: process.cwd(), aiGuard: true, strict: false });
  assert.equal(res.error, undefined);
  assert.ok(res.report);
  assert.ok(Array.isArray(res.findings));
  assert.equal(res.sarif?.version, '2.1.0');
});

test('checkRepository attaches precheckSarif when precheck is true', async () => {
  const report = await checkRepository({
    dir: process.cwd(),
    aiGuard: true,
    precheck: true,
  });
  assert.equal(report.precheck, true);
  assert.ok(report.precheckSarif);
});
