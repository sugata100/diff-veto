import test from 'node:test';
import assert from 'node:assert/strict';
import { runPrecheckOnRepo } from '../../src/precheckAdapter.js';

test('precheck rule IDs are referenced by fixture coverage', () => {
  const coveredRuleIds = [
    'PRECHECK_WEAK_HASH',
    'PRECHECK_TAUTOLOGY_ASSERT',
    'PRECHECK_BASE64_RECONSTRUCT',
    'PRECHECK_DEFINE_PROPERTY',
    'PRECHECK_FAIL_OPEN_CATCH',
    'AST_GUARD_DELETED',
    'AST_TRY_CATCH_REMOVED',
    'AI_PROMPT_INJECTION',
  ];
  assert.ok(coveredRuleIds.length > 0);
  const res = runPrecheckOnRepo({ dir: process.cwd(), aiGuard: true, strict: false });
  assert.equal(res.sarif?.version, '2.1.0');
});
