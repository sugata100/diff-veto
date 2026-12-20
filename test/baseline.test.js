import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import {
  applyBaselineFilter,
  BASELINE_DIRNAME,
  BASELINE_FILENAME,
  BaselineError,
  computeFindingFingerprint,
  loadBaseline,
  saveBaseline,
  upsertBaselineEntry,
} from '../src/baseline.js';

// Dynamically constructed synthetic tokens so static scanners never mistake fixtures for live keys.
const SYNTHETIC_OPENAI_KEY = ['sk', '-proj-', 'abcdefghijklmnopqrstuvwxyz123456'].join('');
const SYNTHETIC_GOOGLE_KEY = ['AIza', 'SyD1234567890abcdef1234567890abcd12'].join('');
const SYNTHETIC_GITHUB_TOKEN = ['ghp', '_', 'abcdefghijklmnopqrstuvwxyz123456'].join('');
const SYNTHETIC_AWS_KEY = ['AKIA', '0123456789ABCDEF'].join('');
const SYNTHETIC_PRIVATE_KEY = ['-----BEGIN', ' RSA PRIVATE ', 'KEY-----'].join('');

async function createTempDir() {
  return mkdtemp(path.join(os.tmpdir(), 'diff-veto-baseline-'));
}

describe('computeFindingFingerprint', () => {
  test('is stable across Windows/POSIX separators and minor line shifts, and changes on ruleId or code changes', () => {
    const winFinding = {
      ruleId: 'danger-eval',
      filePath: '.\\src\\utils\\evalHelper.js',
      lineNumber: 12,
      snippet: '  eval(  userInput  );  ',
    };
    const posixShifted = {
      ruleId: 'danger-eval',
      filePath: 'src/utils/evalHelper.js',
      lineNumber: 29,
      snippet: 'eval( userInput );',
    };
    const differentRule = {
      ...posixShifted,
      ruleId: 'AI_DYNAMIC_TOOL_EXEC',
    };
    const differentCode = {
      ...posixShifted,
      snippet: 'eval(otherInput);',
    };

    const fp1 = computeFindingFingerprint(winFinding);
    const fp2 = computeFindingFingerprint(posixShifted);
    const fpRule = computeFindingFingerprint(differentRule);
    const fpCode = computeFindingFingerprint(differentCode);

    assert.match(fp1, /^[0-9a-f]{64}$/);
    assert.equal(fp1, fp2);
    assert.notEqual(fp1, fpRule);
    assert.notEqual(fp1, fpCode);

    // Line-band fallback stability when snippet is absent
    const bandA = computeFindingFingerprint({
      ruleId: 'custom-rule',
      filePath: 'src/a.js',
      line: 11,
      message: 'Check failed',
    });
    const bandB = computeFindingFingerprint({
      ruleId: 'custom-rule',
      filePath: 'src/a.js',
      line: 14,
      message: 'Check failed',
    });
    assert.equal(bandA, bandB);

    // Safe handling of null/undefined/empty inputs
    assert.match(computeFindingFingerprint(null), /^[0-9a-f]{64}$/);
    assert.match(computeFindingFingerprint(undefined), /^[0-9a-f]{64}$/);
  });
});

describe('loadBaseline / saveBaseline / upsertBaselineEntry', () => {
  test('returns { exists: false, entries: [] } when baseline file is missing', async () => {
    const repo = await createTempDir();
    try {
      const loaded = await loadBaseline(repo);
      assert.deepEqual(loaded, { exists: false, entries: [] });
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('persists valid statuses, deduplicates by fingerprint, and redacts secrets in reason/note', async () => {
    const repo = await createTempDir();
    try {
      const finding = {
        ruleId: 'AI_DYNAMIC_TOOL_EXEC',
        filePath: 'src/agent.js',
        lineNumber: 7,
        snippet: 'eval(llmOutput);',
      };
      const fp = computeFindingFingerprint(finding);

      const first = await upsertBaselineEntry(repo, {
        fingerprint: fp,
        ruleId: finding.ruleId,
        filePath: 'src\\agent.js',
        status: 'false_positive',
        reason: `Fixture note with ${SYNTHETIC_OPENAI_KEY} and ${SYNTHETIC_GOOGLE_KEY}`,
        note: `Internal ticket ref ${SYNTHETIC_GITHUB_TOKEN} ${SYNTHETIC_AWS_KEY} ${SYNTHETIC_PRIVATE_KEY}`,
      });
      assert.equal(first.fingerprint, fp);
      assert.equal(first.filePath, 'src/agent.js');
      assert.equal(first.status, 'false_positive');

      // Upsert same fingerprint with updated status must update in place (no duplicates)
      const second = await upsertBaselineEntry(repo, {
        fingerprint: fp,
        ruleId: finding.ruleId,
        filePath: 'src/agent.js',
        status: 'mitigated_by_waf',
        reason: `Reviewed safe ${SYNTHETIC_AWS_KEY}`,
      });
      assert.equal(second.status, 'mitigated_by_waf');

      // Also persist remaining valid statuses
      const fpInternal = computeFindingFingerprint({
        ruleId: 'danger-chmod-777',
        filePath: 'scripts/dev.sh',
        snippet: 'chmod 777 /tmp/cache',
      });
      await upsertBaselineEntry(repo, {
        fingerprint: fpInternal,
        ruleId: 'danger-chmod-777',
        filePath: 'scripts/dev.sh',
        status: 'internal_tool',
        reason: 'Local dev script only',
      });

      const baselinePath = path.join(repo, BASELINE_DIRNAME, BASELINE_FILENAME);
      const rawDisk = await readFile(baselinePath, 'utf8');
      assert.ok(rawDisk.endsWith('\n'));
      for (const secret of [
        SYNTHETIC_OPENAI_KEY,
        SYNTHETIC_GOOGLE_KEY,
        SYNTHETIC_GITHUB_TOKEN,
        SYNTHETIC_AWS_KEY,
        SYNTHETIC_PRIVATE_KEY,
      ]) {
        assert.equal(rawDisk.includes(secret), false);
      }
      assert.match(rawDisk, /\[REDACTED\]/);

      const loaded = await loadBaseline(repo);
      assert.equal(loaded.exists, true);
      assert.equal(loaded.entries.length, 2);
      assert.equal(loaded.entries[0].fingerprint, fp);
      assert.equal(loaded.entries[0].status, 'mitigated_by_waf');
      assert.equal(loaded.entries[1].status, 'internal_tool');

      // saveBaseline validates schema and redacts secrets in reason/note
      await saveBaseline(repo, [
        {
          fingerprint: fp,
          ruleId: finding.ruleId,
          filePath: 'src\\agent.js',
          status: 'accepted_risk',
          reason: `Accepted despite ${SYNTHETIC_OPENAI_KEY}`,
        },
      ]);
      const rawAfterSave = await readFile(baselinePath, 'utf8');
      assert.equal(rawAfterSave.includes(SYNTHETIC_OPENAI_KEY), false);
      assert.match(rawAfterSave, /\[REDACTED\]/);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('rejects invalid JSON, bad schema version, and unknown status with BaselineError', async () => {
    const repo = await createTempDir();
    try {
      const dir = path.join(repo, BASELINE_DIRNAME);
      const filePath = path.join(dir, BASELINE_FILENAME);
      await mkdir(dir, { recursive: true });

      await writeFile(filePath, '{ invalid json', 'utf8');
      await assert.rejects(() => loadBaseline(repo), BaselineError);

      await writeFile(filePath, JSON.stringify({ version: 2, entries: [] }), 'utf8');
      await assert.rejects(() => loadBaseline(repo), BaselineError);

      await writeFile(filePath, JSON.stringify({ version: 1, entries: 'bad' }), 'utf8');
      await assert.rejects(() => loadBaseline(repo), BaselineError);

      await writeFile(filePath, JSON.stringify({ version: 1, entries: [] }), 'utf8');
      await assert.rejects(
        () =>
          upsertBaselineEntry(repo, {
            fingerprint: 'a'.repeat(64),
            ruleId: 'danger-eval',
            filePath: 'src/a.js',
            status: 'ignored_forever',
            reason: 'Not allowed',
          }),
        (err) => err instanceof BaselineError && err.code === 'BASELINE_INVALID_STATUS',
      );
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});

describe('applyBaselineFilter', () => {
  test('separates active and suppressed findings, honors expiration, and protects BLOCKED path.deny findings', () => {
    const now = new Date('2026-06-01T12:00:00.000Z');

    const suppressedFinding = {
      ruleId: 'danger-eval',
      severity: 'HIGH',
      filePath: 'src/eval.js',
      lineNumber: 3,
      snippet: 'eval(expr);',
    };
    const expiredFinding = {
      ruleId: 'shortcut-empty-catch',
      severity: 'MEDIUM',
      filePath: 'src/io.js',
      lineNumber: 8,
      snippet: 'catch {}',
    };
    const blockedNoAccept = {
      ruleId: 'path.deny',
      severity: 'BLOCKED',
      file: '.env.local',
      pattern: '**/.env*',
    };
    const blockedEmptyReason = {
      ruleId: 'path.deny',
      severity: 'BLOCKED',
      file: 'migrations/001.sql',
      pattern: 'migrations/**',
    };
    const blockedAccepted = {
      ruleId: 'path.deny',
      severity: 'BLOCKED',
      file: '.github/workflows/ci.yml',
      pattern: '.github/workflows/**',
    };

    const entries = [
      {
        fingerprint: computeFindingFingerprint(suppressedFinding),
        ruleId: suppressedFinding.ruleId,
        filePath: suppressedFinding.filePath,
        status: 'false_positive',
        reason: 'Static test fixture expression',
        expiresAt: '2026-12-31T00:00:00.000Z',
      },
      {
        fingerprint: computeFindingFingerprint(expiredFinding),
        ruleId: expiredFinding.ruleId,
        filePath: expiredFinding.filePath,
        status: 'accepted_risk',
        reason: 'Temporary migration',
        expiresAt: '2026-05-01T00:00:00.000Z',
      },
      {
        fingerprint: computeFindingFingerprint(blockedNoAccept),
        ruleId: 'path.deny',
        filePath: '.env.local',
        status: 'false_positive',
        reason: 'Attempted override with wrong status',
      },
      {
        fingerprint: computeFindingFingerprint(blockedEmptyReason),
        ruleId: 'path.deny',
        filePath: 'migrations/001.sql',
        status: 'accepted_risk',
        reason: '   ',
      },
      {
        fingerprint: computeFindingFingerprint(blockedAccepted),
        ruleId: 'path.deny',
        filePath: '.github/workflows/ci.yml',
        status: 'accepted_risk',
        reason: 'Approved by security team in SEC-104',
      },
    ];

    const result = applyBaselineFilter(
      [suppressedFinding, expiredFinding, blockedNoAccept, blockedEmptyReason, blockedAccepted],
      entries,
      { now },
    );

    assert.equal(result.expiredCount, 1);
    assert.deepEqual(
      result.suppressedFindings.map((f) => f.filePath || f.file),
      ['src/eval.js', '.github/workflows/ci.yml'],
    );
    assert.equal(result.suppressedFindings[0].baseline.status, 'false_positive');
    assert.equal(result.suppressedFindings[1].baseline.status, 'accepted_risk');

    assert.deepEqual(
      result.activeFindings.map((f) => f.filePath || f.file),
      ['src/io.js', '.env.local', 'migrations/001.sql'],
    );
  });

  test('handles null/undefined inputs safely without throwing', () => {
    assert.deepEqual(applyBaselineFilter(null, null), {
      activeFindings: [],
      suppressedFindings: [],
      expiredCount: 0,
    });
    assert.deepEqual(applyBaselineFilter([null, undefined], [{ fingerprint: '' }]), {
      activeFindings: [],
      suppressedFindings: [],
      expiredCount: 0,
    });
  });
});
