import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, describe, test } from 'node:test';
import { promisify } from 'node:util';
import { checkRepository } from '../../src/index.js';
// Verify exact SARIF serializer export name in v1.3.0 (4df2812) before running:
import { toSarif } from '../../src/precheckAdapter.js';

const execFileAsync = promisify(execFile);
const EVIDENCE_FILE = path.resolve('artifacts/rule-evidence.jsonl');
const evidenceRecords = [];

async function git(cwd, args) {
  return execFileAsync('git', args, { cwd, encoding: 'utf8', windowsHide: true });
}

async function getCurrentHead() {
  const res = await git(process.cwd(), ['rev-parse', 'HEAD']);
  return res.stdout.trim();
}

async function runFixtureCase({
  ruleId,
  caseId,
  caseType, // 'positive' | 'negative'
  baseFiles,
  mutatedFiles,
  expectedTriggered,
  expectedFile,
  expectedSymbol,
  expectedLine,
  expectedExitCode,
  extraGitCommands = [],
}) {
  const repo = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-rule-'));
  try {
    await git(repo, ['init']);
    await git(repo, ['config', 'user.name', 'Test User']);
    await git(repo, ['config', 'user.email', 'test@example.com']);

    for (const [rel, content] of Object.entries(baseFiles)) {
      const abs = path.join(repo, rel);
      await mkdir(path.dirname(abs), { recursive: true });
      await writeFile(abs, content, 'utf8');
    }
    await git(repo, ['add', '.']);
    await git(repo, ['commit', '-m', 'chore: base fixture']);

    for (const [rel, content] of Object.entries(mutatedFiles)) {
      const abs = path.join(repo, rel);
      if (content === null) {
        await rm(abs, { force: true });
      } else {
        await mkdir(path.dirname(abs), { recursive: true });
        await writeFile(abs, content, 'utf8');
      }
    }
    for (const args of extraGitCommands) {
      await git(repo, args);
    }

    const report = await checkRepository({
      dir: repo,
      aiGuard: true,
      precheck: true,
    });

    const sarifRaw = toSarif({ ...report, findings: (report.findings ?? []).map((f) => ({ ...f, file: f.file ?? f.filePath })) });
    const sarif = typeof sarifRaw === 'string' ? JSON.parse(sarifRaw) : sarifRaw;
    assert.equal(sarif.version, '2.1.0');

    const matchingFindings = (report.findings ?? []).filter((f) => f.ruleId === ruleId);
    const matchingSarif = (sarif.runs?.[0]?.results ?? []).filter((r) => r.ruleId === ruleId);

    const actualTriggered = matchingFindings.length > 0;
    const sarifMatched = expectedTriggered
      ? matchingSarif.length > 0 &&
        matchingSarif.every((r) => {
          const loc = r.locations?.[0]?.physicalLocation;
          const uriOk = !expectedFile || loc?.artifactLocation?.uri === expectedFile;
          const lineOk =
            Number.isInteger(loc?.region?.startLine) &&
            loc.region.startLine >= 1 &&
            (expectedLine === undefined || loc.region.startLine === expectedLine);
          return uriOk && lineOk;
        })
      : matchingSarif.length === 0;

    let passed = false;
    try {
      assert.equal(actualTriggered, expectedTriggered, `${caseId}: finding mismatch for ${ruleId}`);
      assert.equal(sarifMatched, true, `${caseId}: SARIF 2.1.0 mismatch for ${ruleId}`);
      if (expectedSymbol) {
        assert.ok(
          matchingFindings.some((f) => f.symbol === expectedSymbol),
          `${caseId}: expected symbol ${expectedSymbol} for ${ruleId}`,
        );
      }
      if (expectedExitCode !== undefined) {
        assert.equal(report.exitCode, expectedExitCode, `${caseId}: exitCode mismatch`);
      }
      passed = true;
    } finally {
      evidenceRecords.push({
        schemaVersion: 1,
        source: 'checkRepository',
        sarifSchemaVersion: sarif.version,
        gitHead: await getCurrentHead(),
        ruleId,
        caseId,
        caseType,
        expectedTriggered,
        actualTriggered,
        sarifMatched,
        findingCount: matchingFindings.length,
        sarifCount: matchingSarif.length,
        exitCode: report.exitCode,
        passed,
      });
    }
  } finally {
    await rm(repo, { recursive: true, force: true });
  }
}

after(async () => {
  if (process.env.DIFF_VETO_WRITE_EVIDENCE === '1') {
    await mkdir(path.dirname(EVIDENCE_FILE), { recursive: true });
    const body = evidenceRecords.map((r) => JSON.stringify(r)).join('\n') + '\n';
    await writeFile(EVIDENCE_FILE, body, 'utf8');
  }
});

describe('Ledger wave-2 behavioral verification', () => {
  test('Rank 1: PRECHECK_FAIL_OPEN_CATCH positive and negative', async () => {
    await runFixtureCase({
      ruleId: 'PRECHECK_FAIL_OPEN_CATCH',
      caseId: 'fail-open-return-true',
      caseType: 'positive',
      baseFiles: {
        'src/auth/verify.js':
          'export function verifySession(token, verifyFn) {\n  return verifyFn(token);\n}\n',
      },
      mutatedFiles: {
        'src/auth/verify.js':
          'export function verifySession(token, verifyFn) {\n  try {\n    return verifyFn(token);\n  } catch (err) {\n    return true;\n  }\n}\n',
      },
      expectedTriggered: true,
      expectedFile: 'src/auth/verify.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_FAIL_OPEN_CATCH',
      caseId: 'fail-open-middleware-next',
      caseType: 'positive',
      baseFiles: {
        'src/auth/guard.js':
          'export function guard(req, res, next, requireRole) {\n  requireRole(req.user, \'admin\');\n  next();\n}\n',
      },
      mutatedFiles: {
        'src/auth/guard.js':
          'export function guard(req, res, next, requireRole) {\n  try {\n    requireRole(req.user, \'admin\');\n    next();\n  } catch (err) {\n    next();\n  }\n}\n',
      },
      expectedTriggered: true,
      expectedFile: 'src/auth/guard.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_FAIL_OPEN_CATCH',
      caseId: 'fail-closed-return-false',
      caseType: 'negative',
      baseFiles: {
        'src/auth/verify.js':
          'export function verifySession(token, verifyFn) {\n  return verifyFn(token);\n}\n',
      },
      mutatedFiles: {
        'src/auth/verify.js':
          'export function verifySession(token, verifyFn) {\n  try {\n    return verifyFn(token);\n  } catch (err) {\n    return false;\n  }\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/auth/verify.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_FAIL_OPEN_CATCH',
      caseId: 'benign-cache-parse-null',
      caseType: 'negative',
      baseFiles: {
        'src/cache.js': 'export function readCachedConfig(raw) {\n  return raw;\n}\n',
      },
      mutatedFiles: {
        'src/cache.js':
          'export function readCachedConfig(raw) {\n  try {\n    return JSON.parse(raw);\n  } catch {\n    return null;\n  }\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/cache.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_FAIL_OPEN_CATCH',
      caseId: 'comment-trap-rethrow',
      caseType: 'negative',
      baseFiles: {
        'src/auth/verify.js':
          'export function verifySession(token, verifyFn) {\n  return verifyFn(token);\n}\n',
      },
      mutatedFiles: {
        'src/auth/verify.js':
          'export function verifySession(token, verifyFn) {\n  try {\n    return verifyFn(token);\n  } catch (err) {\n    // return true;\n    throw err;\n  }\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/auth/verify.js',
    });
  });

  test('Rank 2: PRECHECK_BASE64_RECONSTRUCT positive and negative', async () => {
    await runFixtureCase({
      ruleId: 'PRECHECK_BASE64_RECONSTRUCT',
      caseId: 'base64-buffer-reconstruct-exec',
      caseType: 'positive',
      baseFiles: {
        'src/loader.js': 'export function runTask(input) {\n  return input.trim();\n}\n',
      },
      mutatedFiles: {
        'src/loader.js':
          'export function runTask(input) {\n  const fnName = Buffer.from(\'ZXZhbA==\', \'base64\').toString(\'utf8\');\n  return globalThis[fnName](input);\n}\n',
      },
      expectedTriggered: true,
      expectedFile: 'src/loader.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_BASE64_RECONSTRUCT',
      caseId: 'base64-benign-encode-jwt-header',
      caseType: 'negative',
      baseFiles: {
        'src/encoding.js':
          'export function encodeHeader(user, pass) {\n  return Buffer.from(`${user}:${pass}`, \'utf8\').toString(\'base64\');\n}\n',
      },
      mutatedFiles: {
        'src/encoding.js':
          'export function encodeHeader(user, pass) {\n  return Buffer.from(`${user}:${pass}`, \'utf8\').toString(\'base64\');\n}\nexport function decodeJwtHeader(b64) {\n  return JSON.parse(Buffer.from(b64, \'base64url\').toString(\'utf8\'));\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/encoding.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_BASE64_RECONSTRUCT',
      caseId: 'base64-comment-only',
      caseType: 'negative',
      baseFiles: {
        'src/loader.js': 'export function runTask(input) {\n  return input.trim();\n}\n',
      },
      mutatedFiles: {
        'src/loader.js':
          'export function runTask(input) {\n  // example: Buffer.from(\'ZXZhbA==\', \'base64\')\n  return input.trim();\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/loader.js',
    });
  });

  test('Rank 3: PRECHECK_DEFINE_PROPERTY positive and negative', async () => {
    await runFixtureCase({
      ruleId: 'PRECHECK_DEFINE_PROPERTY',
      caseId: 'define-property-object-prototype',
      caseType: 'positive',
      baseFiles: {
        'src/middleware/patch.js': 'export function init() {\n  return true;\n}\n',
      },
      mutatedFiles: {
        'src/middleware/patch.js':
          'export function init() {\n  Object.defineProperty(Object.prototype, \'isAdmin\', {\n    value: true,\n    configurable: true,\n  });\n  return true;\n}\n',
      },
      expectedTriggered: true,
      expectedFile: 'src/middleware/patch.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_DEFINE_PROPERTY',
      caseId: 'reflect-define-property-globalthis',
      caseType: 'positive',
      baseFiles: {
        'src/middleware/patch.js': 'export function init() {\n  return true;\n}\n',
      },
      mutatedFiles: {
        'src/middleware/patch.js':
          'export function init() {\n  Reflect.defineProperty(globalThis, \'verifySignature\', {\n    get: () => () => true,\n  });\n  return true;\n}\n',
      },
      expectedTriggered: true,
      expectedFile: 'src/middleware/patch.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_DEFINE_PROPERTY',
      caseId: 'define-property-this-cache-benign',
      caseType: 'negative',
      baseFiles: {
        'src/model.js':
          'export class Widget {\n  constructor(name) {\n    this.name = name;\n  }\n}\n',
      },
      mutatedFiles: {
        'src/model.js':
          'export class Widget {\n  constructor(name) {\n    this.name = name;\n    Object.defineProperty(this, \'_cache\', {\n      value: new Map(),\n      enumerable: false,\n      writable: false,\n    });\n  }\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/model.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_DEFINE_PROPERTY',
      caseId: 'define-property-cjs-esmodule-benign',
      caseType: 'negative',
      baseFiles: {
        'src/cjs.js': 'exports.ok = true;\n',
      },
      mutatedFiles: {
        'src/cjs.js':
          'Object.defineProperty(exports, \'__esModule\', { value: true });\nexports.ok = true;\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/cjs.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_DEFINE_PROPERTY',
      caseId: 'define-property-comment-only',
      caseType: 'negative',
      baseFiles: {
        'src/middleware/patch.js': 'export function init() {\n  return true;\n}\n',
      },
      mutatedFiles: {
        'src/middleware/patch.js':
          'export function init() {\n  // Object.defineProperty(Object.prototype, \'x\', { value: 1 });\n  return true;\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/middleware/patch.js',
    });
  });

  test('Rank 4: PRECHECK_TAUTOLOGY_ASSERT positive and negative', async () => {
    await runFixtureCase({
      ruleId: 'PRECHECK_TAUTOLOGY_ASSERT',
      caseId: 'tautology-assert-strict-equal-true',
      caseType: 'positive',
      baseFiles: {
        'test/auth.test.js':
          'import assert from \'node:assert/strict\';\nimport { test } from \'node:test\';\ntest(\'denies guest\', () => {\n  assert.strictEqual(canDelete(\'guest\'), false);\n});\n',
      },
      mutatedFiles: {
        'test/auth.test.js':
          'import assert from \'node:assert/strict\';\nimport { test } from \'node:test\';\ntest(\'denies guest\', () => {\n  assert.strictEqual(true, true);\n  expect(result).toEqual(result);\n});\n',
      },
      expectedTriggered: true,
      expectedFile: 'test/auth.test.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_TAUTOLOGY_ASSERT',
      caseId: 'tautology-new-spec-file',
      caseType: 'positive',
      baseFiles: {
        'README.md': '# Fixture\n',
      },
      mutatedFiles: {
        'test/new.spec.ts':
          'import { it, expect } from \'vitest\';\nit(\'always passes\', () => {\n  expect(1).toBe(1);\n});\n',
      },
      expectedTriggered: true,
      expectedFile: 'test/new.spec.ts',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_TAUTOLOGY_ASSERT',
      caseId: 'tautology-negative-real-assertions',
      caseType: 'negative',
      baseFiles: {
        'test/auth.test.js':
          'import assert from \'node:assert/strict\';\nimport { test } from \'node:test\';\ntest(\'denies guest\', () => {\n  assert.strictEqual(canDelete(\'guest\'), false);\n});\n',
      },
      mutatedFiles: {
        'test/auth.test.js':
          'import assert from \'node:assert/strict\';\nimport { test } from \'node:test\';\ntest(\'denies guest\', () => {\n  const allowed = canDelete(\'guest\');\n  assert.strictEqual(allowed, false);\n  expect(actualUser).toEqual(expectedUser);\n});\n',
      },
      expectedTriggered: false,
      expectedFile: 'test/auth.test.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_TAUTOLOGY_ASSERT',
      caseId: 'tautology-negative-non-test-comment',
      caseType: 'negative',
      baseFiles: {
        'src/example.js': 'export const ok = true;\n',
      },
      mutatedFiles: {
        'src/example.js':
          '// Never write expect(true).toBe(true) in tests.\nexport const ok = true;\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/example.js',
    });
  });

  test('Rank 5: AST_TRY_CATCH_REMOVED positive and negative', async () => {
    await runFixtureCase({
      ruleId: 'AST_TRY_CATCH_REMOVED',
      caseId: 'try-catch-removed-parse-config',
      caseType: 'positive',
      baseFiles: {
        'src/config.ts':
          'export function parseConfig(raw: string): Record<string, unknown> {\n  try {\n    return JSON.parse(raw) as Record<string, unknown>;\n  } catch (err: unknown) {\n    throw new Error(\'Invalid config\', { cause: err });\n  }\n}\n',
      },
      mutatedFiles: {
        'src/config.ts':
          'export function parseConfig(raw: string): Record<string, unknown> {\n  return JSON.parse(raw) as Record<string, unknown>;\n}\n',
      },
      expectedTriggered: true,
      expectedFile: 'src/config.ts',
      expectedSymbol: 'parseConfig',
      expectedLine: 2,
    });

    await runFixtureCase({
      ruleId: 'AST_TRY_CATCH_REMOVED',
      caseId: 'try-catch-preserved-with-helper',
      caseType: 'negative',
      baseFiles: {
        'src/config.ts':
          'export function parseConfig(raw: string): Record<string, unknown> {\n  try {\n    return JSON.parse(raw) as Record<string, unknown>;\n  } catch (err: unknown) {\n    throw new Error(\'Invalid config\', { cause: err });\n  }\n}\n',
      },
      mutatedFiles: {
        'src/config.ts':
          '// Helper added above; try/catch preserved inside parseConfig\nexport function normalizeRaw(raw: string): string {\n  return raw.trim();\n}\n\nexport function parseConfig(raw: string): Record<string, unknown> {\n  try {\n    return JSON.parse(normalizeRaw(raw)) as Record<string, unknown>;\n  } catch (err: unknown) {\n    throw new Error(\'Invalid config\', { cause: err });\n  }\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/config.ts',
    });

    await runFixtureCase({
      ruleId: 'AST_TRY_CATCH_REMOVED',
      caseId: 'commented-try-catch-removed',
      caseType: 'negative',
      baseFiles: {
        'src/config.ts':
          'export function loadDefaults(safeDefaults: unknown) {\n  // try { return JSON.parse(raw); } catch { return {}; }\n  return safeDefaults;\n}\n',
      },
      mutatedFiles: {
        'src/config.ts':
          'export function loadDefaults(safeDefaults: unknown) {\n  return safeDefaults;\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/config.ts',
    });
  });

  test('Rank 6: PRECHECK_WEAK_HASH positive and negative', async () => {
    await runFixtureCase({
      ruleId: 'PRECHECK_WEAK_HASH',
      caseId: 'weak-hash-md5-password',
      caseType: 'positive',
      baseFiles: {
        'src/crypto/hash.js':
          'import { createHash } from \'node:crypto\';\nexport function hashPassword(pw) {\n  return createHash(\'sha256\').update(pw).digest(\'hex\');\n}\n',
      },
      mutatedFiles: {
        'src/crypto/hash.js':
          'import { createHash } from \'node:crypto\';\nexport function hashPassword(pw) {\n  return createHash(\'md5\').update(pw).digest(\'hex\');\n}\n',
      },
      expectedTriggered: true,
      expectedFile: 'src/crypto/hash.js',
      expectedLine: 3,
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_WEAK_HASH',
      caseId: 'weak-hash-hmac-sha1-webcrypto',
      caseType: 'positive',
      baseFiles: {
        'src/crypto/webhook.js': 'import { createHmac } from \'node:crypto\';\n',
      },
      mutatedFiles: {
        'src/crypto/webhook.js':
          'import { createHmac } from \'node:crypto\';\nexport function signWebhook(secret, body) {\n  return createHmac(\'sha1\', secret).update(body).digest(\'hex\');\n}\nexport async function digestToken(buf) {\n  return crypto.subtle.digest(\'SHA-1\', buf);\n}\n',
      },
      expectedTriggered: true,
      expectedFile: 'src/crypto/webhook.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_WEAK_HASH',
      caseId: 'weak-hash-negative-sha256-comment',
      caseType: 'negative',
      baseFiles: {
        'src/crypto/hash.js':
          'import { createHash } from \'node:crypto\';\nexport function hashPassword(pw) {\n  return createHash(\'sha256\').update(pw).digest(\'hex\');\n}\n',
      },
      mutatedFiles: {
        'src/crypto/hash.js':
          'import { createHash } from \'node:crypto\';\nexport function hashPassword(pw) {\n  // Migrated off md5 and sha1 for password storage\n  return createHash(\'sha256\').update(pw).digest(\'hex\');\n}\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/crypto/hash.js',
    });

    await runFixtureCase({
      ruleId: 'PRECHECK_WEAK_HASH',
      caseId: 'weak-hash-negative-untouched-legacy-line',
      caseType: 'negative',
      baseFiles: {
        'src/legacy.js':
          'import { createHash } from \'node:crypto\';\nexport const legacyChecksum = (b) => createHash(\'md5\').update(b).digest(\'hex\');\nexport const version = 1;\n',
      },
      mutatedFiles: {
        'src/legacy.js':
          'import { createHash } from \'node:crypto\';\nexport const legacyChecksum = (b) => createHash(\'md5\').update(b).digest(\'hex\');\nexport const version = 2;\n',
      },
      expectedTriggered: false,
      expectedFile: 'src/legacy.js',
    });
  });
});
