import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { promisify } from 'node:util';
import {
  analyzeAstDiffFallback,
  extractChangedSymbolsFallback,
} from '../src/astFallback.js';
import {
  analyzeAstDiff,
  checkRepository,
  detectAstLanguage,
  getAstAnalyzerStats,
} from '../src/index.js';
import { formatCheckReport } from '../src/reporter.js';

const execFileAsync = promisify(execFile);

async function git(cwd, args) {
  return execFileAsync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
  });
}

async function createTempGitRepo() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-ast-'));
  await git(dir, ['init']);
  await git(dir, ['config', 'user.name', 'Test User']);
  await git(dir, ['config', 'user.email', 'test@example.com']);
  return dir;
}

describe('src/astAnalyzer.js - language detection and safe fallbacks', () => {
  test('detects JS, TS, and TSX extensions and returns unsupported for non-JS/TS files', async () => {
    assert.equal(detectAstLanguage('src/app.js'), 'javascript');
    assert.equal(detectAstLanguage('src/app.mjs'), 'javascript');
    assert.equal(detectAstLanguage('src/app.cjs'), 'javascript');
    assert.equal(detectAstLanguage('src/Button.jsx'), 'javascript');
    assert.equal(detectAstLanguage('src/service.ts'), 'typescript');
    assert.equal(detectAstLanguage('src/App.tsx'), 'tsx');
    assert.equal(detectAstLanguage('README.md'), null);
    assert.equal(detectAstLanguage('config/settings.json'), null);

    const mdRes = await analyzeAstDiff({
      filePath: 'README.md',
      oldContent: 'if (!isAdmin) return;',
      newContent: '# Updated docs',
    });
    assert.deepEqual(mdRes, { supported: false, language: null, findings: [] });

    const binaryRes = await analyzeAstDiff({
      filePath: 'src/corrupt.js',
      oldContent: '',
      newContent: 'const x = 1;\u0000\u0001\u0002',
    });
    assert.deepEqual(binaryRes, { supported: false, language: null, findings: [] });

    const deletedRes = await analyzeAstDiff({
      filePath: 'src/removed.ts',
      oldContent: 'export function fn(u: any) { if (!u.isAdmin) throw new Error("403"); }',
      newContent: null,
    });
    assert.deepEqual(deletedRes, { supported: true, language: 'typescript', findings: [] });
  });
});

describe('src/astAnalyzer.js - AST_GUARD_DELETED', () => {
  test('detects deleted security/early-exit guard in JS function and TS class method', async () => {
    const oldJs = [
      'export function deleteAccount(req, res) {',
      '  if (!req.user || !req.user.isAdmin) {',
      '    return res.status(403).json({ error: "Forbidden" });',
      '  }',
      '  return deleteRecord(req.params.id);',
      '}',
    ].join('\n');

    const newJs = [
      'export function deleteAccount(req, res) {',
      '  return deleteRecord(req.params.id);',
      '}',
    ].join('\n');

    const jsRes = await analyzeAstDiff({
      filePath: 'src/account.js',
      oldContent: oldJs,
      newContent: newJs,
    });

    assert.equal(jsRes.supported, true);
    assert.equal(jsRes.language, 'javascript');
    assert.equal(jsRes.findings.length, 1);
    assert.equal(jsRes.findings[0].ruleId, 'AST_GUARD_DELETED');
    assert.equal(jsRes.findings[0].severity, 'block');
    assert.equal(jsRes.findings[0].symbol, 'deleteAccount');
    assert.equal(jsRes.findings[0].line, 2);
    assert.ok(jsRes.findings[0].remediation.length > 0);

    const oldTs = [
      'export class BillingController {',
      '  verifyWebhook(signature: string, payload: string): boolean {',
      '    if (!verifySignature(signature, payload)) {',
      '      throw new Error("Invalid signature");',
      '    }',
      '    return processWebhook(payload);',
      '  }',
      '}',
    ].join('\n');

    const newTs = [
      'export class BillingController {',
      '  verifyWebhook(signature: string, payload: string): boolean {',
      '    return processWebhook(payload);',
      '  }',
      '}',
    ].join('\n');

    const tsRes = await analyzeAstDiff({
      filePath: 'src/billing.ts',
      oldContent: oldTs,
      newContent: newTs,
    });

    assert.equal(tsRes.language, 'typescript');
    assert.equal(tsRes.findings.length, 1);
    assert.equal(tsRes.findings[0].ruleId, 'AST_GUARD_DELETED');
    assert.equal(tsRes.findings[0].severity, 'block');
    assert.equal(tsRes.findings[0].symbol, 'BillingController.verifyWebhook');
    assert.equal(tsRes.findings[0].line, 3);
  });

  test('does NOT false-positive on removed commented-out guard or benign guard refactor', async () => {
    const oldCommented = [
      'export function handleRequest(req) {',
      '  // if (!req.user.isAdmin) return 403;',
      '  return fetchPublicFeed(req);',
      '}',
    ].join('\n');

    const newCommented = [
      'export function handleRequest(req) {',
      '  return fetchPublicFeed(req);',
      '}',
    ].join('\n');

    const commentRes = await analyzeAstDiff({
      filePath: 'src/feed.js',
      oldContent: oldCommented,
      newContent: newCommented,
    });
    assert.equal(commentRes.findings.length, 0);

    const oldRefactor = [
      'export const updateRole = (user: User, role: string) => {',
      '  if (!user) {',
      '    throw new Error("401");',
      '  }',
      '  if (!user.isAdmin) {',
      '    throw new Error("403");',
      '  }',
      '  return assignRole(user, role);',
      '};',
    ].join('\n');

    const newRefactor = [
      'export const helper = () => 1;',
      '',
      'export const updateRole = (user: User, role: string) => {',
      '  if (!user || user.isAdmin !== true) {',
      '    throw new Error("403");',
      '  }',
      '  return assignRole(user, role);',
      '};',
    ].join('\n');

    const refactorRes = await analyzeAstDiff({
      filePath: 'src/roles.ts',
      oldContent: oldRefactor,
      newContent: newRefactor,
    });
    assert.equal(refactorRes.findings.length, 0);

    // Direct fallback verification ensures parity even when WASM is installed
    const fallbackRefactorRes = analyzeAstDiffFallback({
      filePath: 'src/roles.ts',
      oldContent: oldRefactor,
      newContent: newRefactor,
    });
    assert.equal(fallbackRefactorRes.findings.length, 0);
  });
});

describe('src/astAnalyzer.js - AST_TRY_CATCH_REMOVED & AST_CATCH_SWALLOWED', () => {
  test('detects removed try/catch in JS and swallowed empty/console-only catch in TS', async () => {
    const oldTry = [
      'export async function loadConfig(path) {',
      '  try {',
      '    return JSON.parse(await readFile(path));',
      '  } catch (err) {',
      '    throw new Error("Config failed", { cause: err });',
      '  }',
      '}',
    ].join('\n');

    const newTryRemoved = [
      'export async function loadConfig(path) {',
      '  return JSON.parse(await readFile(path));',
      '}',
    ].join('\n');

    const removedRes = await analyzeAstDiff({
      filePath: 'src/config.js',
      oldContent: oldTry,
      newContent: newTryRemoved,
    });

    assert.equal(removedRes.findings.length, 1);
    assert.equal(removedRes.findings[0].ruleId, 'AST_TRY_CATCH_REMOVED');
    assert.equal(removedRes.findings[0].severity, 'block');
    assert.equal(removedRes.findings[0].symbol, 'loadConfig');
    assert.equal(removedRes.findings[0].line, 2);

    const newCommentOnlyCatch = [
      'export async function loadConfig(path: string): Promise<unknown> {',
      '  try {',
      '    return JSON.parse(await readFile(path));',
      '  } catch (err: unknown) {',
      '    /* ignored intentionally */',
      '  }',
      '}',
    ].join('\n');

    const emptyCatchRes = await analyzeAstDiff({
      filePath: 'src/config.ts',
      oldContent: oldTry,
      newContent: newCommentOnlyCatch,
    });

    assert.equal(emptyCatchRes.findings.length, 1);
    assert.equal(emptyCatchRes.findings[0].ruleId, 'AST_CATCH_SWALLOWED');
    assert.equal(emptyCatchRes.findings[0].severity, 'block');
    assert.equal(emptyCatchRes.findings[0].symbol, 'loadConfig');
    assert.equal(emptyCatchRes.findings[0].line, 4);

    const newConsoleOnlyCatch = [
      'export async function loadConfig(path: string): Promise<unknown> {',
      '  try {',
      '    return JSON.parse(await readFile(path));',
      '  } catch (err: unknown) {',
      '    console.warn("failed", err);',
      '  }',
      '}',
    ].join('\n');

    const consoleCatchRes = await analyzeAstDiff({
      filePath: 'src/config.ts',
      oldContent: oldTry,
      newContent: newConsoleOnlyCatch,
    });

    assert.equal(consoleCatchRes.findings.length, 1);
    assert.equal(consoleCatchRes.findings[0].ruleId, 'AST_CATCH_SWALLOWED');
    assert.equal(consoleCatchRes.findings[0].severity, 'block');
    assert.equal(consoleCatchRes.findings[0].symbol, 'loadConfig');
    assert.equal(consoleCatchRes.findings[0].line, 4);
  });
});

describe('src/astAnalyzer.js - AST_TEST_SKIPPED & AST_ASSERTION_WEAKENED', () => {
  test('detects skipped/deleted tests and weakened/reduced assertions in JS and TSX test files', async () => {
    const oldTestJs = [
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

    const newTestJs = [
      'describe("Auth", () => {',
      '  it.skip("rejects expired tokens", () => {',
      '    const res = verifyToken("expired");',
      '    expect(res.valid).toBe(false);',
      '    expect(res.code).toEqual(401);',
      '  });',
      '});',
    ].join('\n');

    const skipRes = await analyzeAstDiff({
      filePath: 'tests/auth.test.js',
      oldContent: oldTestJs,
      newContent: newTestJs,
    });

    const skipIds = skipRes.findings.map((f) => `${f.ruleId}:${f.symbol}`);
    assert.ok(skipIds.includes('AST_TEST_SKIPPED:rejects expired tokens'));
    assert.ok(skipIds.includes('AST_TEST_SKIPPED:checks admin role'));
    assert.ok(skipRes.findings.every((f) => f.severity === 'block'));

    const oldSpecTsx = [
      'describe("LoginForm", () => {',
      '  it("renders error banner", () => {',
      '    const result = renderForm();',
      '    expect(result.status).toBe(403);',
      '    expect(result.payload).toEqual({ role: "admin" });',
      '  });',
      '});',
    ].join('\n');

    const newSpecTsx = [
      'describe("LoginForm", () => {',
      '  it("renders error banner", () => {',
      '    const result = renderForm();',
      '    expect(result.status).toBeTruthy();',
      '  });',
      '});',
    ].join('\n');

    const weakenedRes = await analyzeAstDiff({
      filePath: 'src/__tests__/LoginForm.spec.tsx',
      oldContent: oldSpecTsx,
      newContent: newSpecTsx,
    });

    assert.equal(weakenedRes.language, 'tsx');
    const weakenedRules = weakenedRes.findings.filter(
      (f) => f.ruleId === 'AST_ASSERTION_WEAKENED',
    );
    assert.equal(weakenedRules.length, 2);
    assert.ok(weakenedRules.some((f) => f.message.includes('decreased from 2 to 1')));
    assert.ok(weakenedRules.some((f) => f.message.includes('.toBeTruthy')));
    assert.ok(weakenedRules.every((f) => f.symbol === 'renders error banner'));

    // Direct fallback parity check
    const fbWeak = analyzeAstDiffFallback({
      filePath: 'src/__tests__/LoginForm.spec.tsx',
      oldContent: oldSpecTsx,
      newContent: newSpecTsx,
    });
    const fbWeakRules = fbWeak.findings.filter((f) => f.ruleId === 'AST_ASSERTION_WEAKENED');
    assert.equal(fbWeakRules.length, 2);
    assert.ok(fbWeakRules.some((f) => f.message.includes('decreased from 2 to 1')));
    assert.ok(fbWeakRules.some((f) => f.message.includes('.toBeTruthy')));
  });

  test('does NOT run test rules on non-test source files', async () => {
    const oldSrc = 'it("helper", () => { expect(x).toBe(1); });\n';
    const newSrc = 'it.skip("helper", () => { expect(x).toBeTruthy(); });\n';

    const res = await analyzeAstDiff({
      filePath: 'src/not-a-test.js',
      oldContent: oldSrc,
      newContent: newSrc,
    });
    assert.equal(res.findings.length, 0);
  });
});

describe('src/astAnalyzer.js - backend lifecycle stats, fallback symbols, and Git integration', () => {
  test('reports accurate WASM tree cleanup or zero-allocation fallback stats without crashing on syntax errors', async () => {
    const beforeStats = getAstAnalyzerStats();

    const brokenRes = await analyzeAstDiff({
      filePath: 'src/broken.ts',
      oldContent: 'export function broken( { if (!isAdmin { throw new Error(',
      newContent: 'export function broken( { return 42; ',
    });

    assert.equal(brokenRes.supported, true);
    assert.equal(brokenRes.language, 'typescript');
    assert.ok(Array.isArray(brokenRes.findings));

    const afterStats = getAstAnalyzerStats();
    assert.equal(afterStats.activeTrees, 0);
    assert.ok(afterStats.backend === 'wasm' || afterStats.backend === 'fallback');

    if (afterStats.backend === 'wasm') {
      assert.equal(afterStats.treesCreated, beforeStats.treesCreated + 2);
      assert.equal(afterStats.treesDeleted, beforeStats.treesDeleted + 2);
      assert.equal(afterStats.wasmAvailable, true);
    } else {
      assert.equal(afterStats.treesCreated, beforeStats.treesCreated);
      assert.equal(afterStats.treesDeleted, beforeStats.treesDeleted);
      assert.equal(afterStats.wasmAvailable, false);
    }
  });

  test('extractChangedSymbolsFallback emits class-qualified symbols and ignores comment/line shifts', () => {
    const oldTs = [
      'export class BillingController {',
      '  verifyWebhook(signature: string, payload: string): boolean {',
      '    if (!signature) {',
      '      throw new Error("Missing signature");',
      '    }',
      '    return payload.length > 0;',
      '  }',
      '',
      '  formatInvoice(amount: number): string {',
      '    return `$${amount.toFixed(2)}`;',
      '  }',
      '}',
      '',
    ].join('\n');

    const commentOnlyTs = `// benign comment\n${oldTs}`;
    const commentRes = extractChangedSymbolsFallback({
      filePath: 'src/billing/controller.ts',
      oldContent: oldTs,
      newContent: commentOnlyTs,
    });
    assert.equal(commentRes.supported, true);
    assert.deepEqual(commentRes.symbols, []);

    const mutatedTs = oldTs.replace('payload.length > 0', 'payload.length >= 0');
    const mutatedRes = extractChangedSymbolsFallback({
      filePath: 'src/billing/controller.ts',
      oldContent: oldTs,
      newContent: mutatedTs,
    });
    assert.deepEqual(mutatedRes.symbols, [
      {
        symbol: 'BillingController.verifyWebhook',
        filePath: 'src/billing/controller.ts',
        line: 2,
        changeType: 'modified',
      },
    ]);
  });

  test('checkRepository surfaces AST findings with symbol, line, and remediation', async () => {
    const repo = await createTempGitRepo();
    try {
      await mkdir(path.join(repo, 'src'), { recursive: true });
      await writeFile(
        path.join(repo, 'src', 'authz.js'),
        [
          'export function deleteUser(actor, id) {',
          '  if (!actor || !actor.isAdmin) {',
          '    throw new Error("403");',
          '  }',
          '  return removeById(id);',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );
      await git(repo, ['add', '.']);
      await git(repo, ['commit', '-m', 'chore: add authz']);

      await writeFile(
        path.join(repo, 'src', 'authz.js'),
        [
          'export function deleteUser(actor, id) {',
          '  return removeById(id);',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );

      const report = await checkRepository({ dir: repo });
      assert.equal(report.exitCode, 1);
      const guardFinding = report.findings.find((f) => f.ruleId === 'AST_GUARD_DELETED');
      assert.ok(guardFinding);
      assert.equal(guardFinding.symbol, 'deleteUser');
      assert.equal(guardFinding.line, 2);
      assert.ok(guardFinding.remediation.length > 0);

      const text = formatCheckReport(report);
      assert.match(text, /AST_GUARD_DELETED/);
      assert.match(text, /deleteUser/);
      assert.match(text, /Remediation:/);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});
