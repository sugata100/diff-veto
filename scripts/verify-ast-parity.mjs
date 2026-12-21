import assert from 'node:assert/strict';
import { analyzeAstDiffFallback, extractChangedSymbolsFallback } from '../src/astFallback.js';

const oldAuth = [
  'describe("Auth", () => {',
  '  it("rejects expired tokens", () => {',
  '    const res = verifyToken("expired");',
  '    expect(res.valid).toBe(false);',
  '    expect(res.code).toEqual(401);',
  '  });',
  '  test("checks admin role", () => {',
  '    assert.strictEqual(hasRole("guest", "admin"), false);',
  '  });',
  '});',
].join('\n');

const newAuth = [
  'describe("Auth", () => {',
  '  it.skip("rejects expired tokens", () => {',
  '    const res = verifyToken("expired");',
  '    expect(res.valid).toBe(false);',
  '    expect(res.code).toEqual(401);',
  '  });',
  '});',
].join('\n');

const authRes = analyzeAstDiffFallback({
  filePath: 'tests/auth.test.js',
  oldContent: oldAuth,
  newContent: newAuth,
});
assert.equal(authRes.supported, true);
assert.ok(
  authRes.findings.some((f) => f.ruleId === 'AST_TEST_SKIPPED'),
  'Expected AST_TEST_SKIPPED in zero-dep fallback',
);

const symRes = extractChangedSymbolsFallback({
  filePath: 'src/billing/controller.ts',
  oldContent: 'export class BillingController { verifyWebhook() { return true; } }',
  newContent: 'export class BillingController { verifyWebhook() { return false; } }',
});
assert.equal(symRes.supported, true);
console.log('AST parity probe OK:', {
  findings: authRes.findings.map((f) => f.ruleId),
  symbols: symRes.symbols.map((s) => s.symbol),
});
