import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  CliArgsError,
  CONTRACT_SCHEMA_VERSION,
  ContractError,
  createExecutionContract,
  DEFAULT_ZONES,
  evaluateExecutionContract,
  getAstAnalyzerStats,
  loadExecutionContract,
  parseCliArgs,
  runCli,
  saveExecutionContract,
  validateExecutionContract,
} from '../src/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'cli.js');

async function git(cwd, args) {
  return execFileAsync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
  });
}

async function createTempGitRepo() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-contract-'));
  await git(dir, ['init']);
  await git(dir, ['config', 'user.name', 'Test User']);
  await git(dir, ['config', 'user.email', 'test@example.com']);

  await mkdir(path.join(dir, 'src', 'billing'), { recursive: true });
  await mkdir(path.join(dir, 'src', 'auth'), { recursive: true });
  await mkdir(path.join(dir, 'src', 'users'), { recursive: true });
  await mkdir(path.join(dir, 'docs'), { recursive: true });

  await writeFile(
    path.join(dir, 'src', 'billing', 'controller.ts'),
    [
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
    ].join('\n'),
    'utf8',
  );

  await writeFile(
    path.join(dir, 'src', 'users', 'account.js'),
    [
      'export function deleteAccount(user) {',
      '  if (!user || !user.isAdmin) {',
      '    throw new Error("403");',
      '  }',
      '  return true;',
      '}',
      '',
      'export function getDisplayName(user) {',
      '  return user.name;',
      '}',
      '',
    ].join('\n'),
    'utf8',
  );

  await writeFile(
    path.join(dir, 'src', 'auth', 'login.js'),
    'export function login() { return true; }\n',
    'utf8',
  );

  await writeFile(path.join(dir, 'docs', 'guide.md'), '# Guide\n', 'utf8');

  await git(dir, ['add', '.']);
  await git(dir, ['commit', '-m', 'chore: initial contract fixture']);
  return dir;
}

function createMemoryStream() {
  let buffer = '';
  return {
    isTTY: false,
    write(chunk) {
      buffer += String(chunk);
      return true;
    },
    toString() {
      return buffer;
    },
  };
}

async function invokeCli(argv, cwd = process.cwd()) {
  const stdout = createMemoryStream();
  const stderr = createMemoryStream();
  const exitCode = await runCli(argv, { stdout, stderr, cwd, env: { NO_COLOR: '1' } });
  return {
    exitCode,
    stdout: stdout.toString(),
    stderr: stderr.toString(),
  };
}

function makeGitChanges(files, totalsOverrides = {}) {
  const normalizedFiles = files.map((f) => ({
    origPath: null,
    added: 5,
    deleted: 0,
    ...f,
  }));
  const linesAdded = normalizedFiles.reduce((sum, f) => sum + (f.added || 0), 0);
  const linesDeleted = normalizedFiles.reduce((sum, f) => sum + (f.deleted || 0), 0);
  return {
    repoRoot: '/tmp/repo',
    files: normalizedFiles,
    totals: {
      filesChanged: normalizedFiles.length,
      stagedFiles: 0,
      unstagedFiles: normalizedFiles.length,
      untrackedFiles: 0,
      linesAdded,
      linesDeleted,
      linesChanged: linesAdded + linesDeleted,
      ...totalsOverrides,
    },
  };
}

describe('src/contract.js - creation and strict schema validation', () => {
  test('creates a valid v1 contract with defaults and colon-free createdAt', () => {
    const contract = createExecutionContract({
      taskId: 'TASK-42',
      goal: 'Improve invoice formatting',
      allowedFiles: ['./src\\billing\\**'],
      frozenSymbols: ['BillingController.verifyWebhook'],
    });

    assert.equal(contract.schemaVersion, CONTRACT_SCHEMA_VERSION);
    assert.equal(contract.taskId, 'TASK-42');
    assert.equal(contract.goal, 'Improve invoice formatting');
    assert.equal(contract.createdAt.includes(':'), false);
    assert.equal(contract.allowLockedOverride, false);
    assert.deepEqual(contract.allowedFiles, ['src/billing/**']);
    assert.deepEqual(contract.frozenSymbols, ['BillingController.verifyWebhook']);
    assert.deepEqual(contract.zones.locked, [...DEFAULT_ZONES.locked]);
    assert.equal(contract.limits.maxDeletionRatio, 0.6);
  });

  test('rejects invalid contract schemas with ContractError', () => {
    assert.throws(() => validateExecutionContract(null), ContractError);
    assert.throws(() => validateExecutionContract([]), ContractError);
    assert.throws(
      () => validateExecutionContract({ schemaVersion: 99, taskId: 't1', goal: 'g' }),
      ContractError,
    );
    assert.throws(
      () => validateExecutionContract({ schemaVersion: 1, taskId: '', goal: 'g' }),
      ContractError,
    );
    assert.throws(
      () => validateExecutionContract({ schemaVersion: 1, taskId: 't1', goal: '   ' }),
      ContractError,
    );
    assert.throws(
      () =>
        validateExecutionContract({
          schemaVersion: 1,
          taskId: 't1',
          goal: 'g',
          unknownField: true,
        }),
      ContractError,
    );
    assert.throws(
      () =>
        validateExecutionContract({
          schemaVersion: 1,
          taskId: 't1',
          goal: 'g',
          allowLockedOverride: 'yes',
        }),
      ContractError,
    );
    assert.throws(
      () =>
        validateExecutionContract({
          schemaVersion: 1,
          taskId: 't1',
          goal: 'g',
          zones: { invalidZone: ['src/**'] },
        }),
      ContractError,
    );
    assert.throws(
      () =>
        validateExecutionContract({
          schemaVersion: 1,
          taskId: 't1',
          goal: 'g',
          limits: { maxFilesChanged: -1 },
        }),
      ContractError,
    );
    assert.throws(
      () =>
        validateExecutionContract({
          schemaVersion: 1,
          taskId: 't1',
          goal: 'g',
          limits: { maxDeletionRatio: 1.5 },
        }),
      ContractError,
    );
    assert.throws(
      () =>
        validateExecutionContract({
          schemaVersion: 1,
          taskId: 't1',
          goal: 'g',
          limits: { maxDeletionRatio: -0.1 },
        }),
      ContractError,
    );
  });
});

describe('src/contract.js - locked zones, scope drift, frozen symbols, and blast radius', () => {
  test('blocks locked zone edits unless allowedFiles includes path AND allowLockedOverride is true', () => {
    const strictContract = createExecutionContract({
      taskId: 'T-LOCK-1',
      goal: 'Touch auth without override',
      allowedFiles: ['src/auth/login.js'],
      allowLockedOverride: false,
    });

    const lockedRes = evaluateExecutionContract({
      contract: strictContract,
      gitChanges: makeGitChanges([{ path: 'src/auth/login.js' }]),
    });

    assert.equal(lockedRes.ok, false);
    assert.equal(lockedRes.exitCode, 1);
    assert.deepEqual(lockedRes.zoneSummary.locked, ['src/auth/login.js']);
    assert.ok(
      lockedRes.violations.some(
        (v) => v.ruleId === 'CONTRACT_LOCKED_ZONE_TOUCHED' && v.file === 'src/auth/login.js',
      ),
    );

    // Explicit allowLockedOverride: true + listed in allowedFiles -> allowed
    const overrideContract = createExecutionContract({
      taskId: 'T-LOCK-2',
      goal: 'Authorized auth fix',
      allowedFiles: ['src/auth/login.js'],
      allowLockedOverride: true,
    });

    const allowedRes = evaluateExecutionContract({
      contract: overrideContract,
      gitChanges: makeGitChanges([{ path: 'src/auth/login.js' }]),
    });

    assert.equal(allowedRes.ok, true);
    assert.equal(allowedRes.exitCode, 0);
    assert.equal(allowedRes.violations.length, 0);
  });

  test('flags scope drift outside allowedFiles while exempting sandbox zones', () => {
    const contract = createExecutionContract({
      taskId: 'T-SCOPE-1',
      goal: 'Update billing formatting',
      allowedFiles: ['src/billing/**'],
    });

    const inScopeRes = evaluateExecutionContract({
      contract,
      gitChanges: makeGitChanges([
        { path: 'src/billing/controller.ts' },
        { path: 'docs/guide.md' },
        { path: 'test/billing.test.js' },
      ]),
    });

    assert.equal(inScopeRes.ok, true);
    assert.equal(inScopeRes.driftScore, 0);
    assert.deepEqual(inScopeRes.zoneSummary.sandbox, ['docs/guide.md', 'test/billing.test.js']);

    const driftRes = evaluateExecutionContract({
      contract,
      gitChanges: makeGitChanges([
        { path: 'src/billing/controller.ts' },
        { path: 'src/users/account.js' },
      ]),
    });

    assert.equal(driftRes.ok, false);
    assert.equal(driftRes.exitCode, 1);
    assert.equal(driftRes.driftScore, 0.5);
    assert.ok(
      driftRes.violations.some(
        (v) => v.ruleId === 'CONTRACT_SCOPE_DRIFT' && v.file === 'src/users/account.js',
      ),
    );
  });

  test('detects frozen symbol modifications from astFindings and changedSymbols', () => {
    const contract = createExecutionContract({
      taskId: 'T-FREEZE-1',
      goal: 'Refactor helper functions only',
      frozenSymbols: ['BillingController.verifyWebhook', 'deleteAccount'],
    });

    const res = evaluateExecutionContract({
      contract,
      gitChanges: makeGitChanges([
        { path: 'src/billing/controller.ts' },
        { path: 'src/users/account.js' },
      ]),
      astFindings: [
        {
          ruleId: 'AST_GUARD_DELETED',
          severity: 'block',
          filePath: 'src/billing/controller.ts',
          line: 3,
          symbol: 'BillingController.verifyWebhook',
        },
      ],
      changedSymbols: [
        {
          symbol: 'deleteAccount',
          filePath: 'src/users/account.js',
          line: 1,
          changeType: 'modified',
        },
      ],
    });

    assert.equal(res.ok, false);
    assert.equal(res.exitCode, 1);
    const frozenViolations = res.violations.filter(
      (v) => v.ruleId === 'CONTRACT_FROZEN_SYMBOL_MODIFIED',
    );
    assert.equal(frozenViolations.length, 2);
    assert.ok(frozenViolations.some((v) => v.symbol === 'BillingController.verifyWebhook'));
    assert.ok(frozenViolations.some((v) => v.symbol === 'deleteAccount'));
  });

  test('enforces blast-radius limits and deletionRatio on both current diff and cumulative sessionState', () => {
    const contract = createExecutionContract({
      taskId: 'T-BLAST-1',
      goal: 'Small safe cleanup',
      limits: {
        maxFilesChanged: 3,
        maxLinesChanged: 100,
        maxLinesDeleted: 30,
        maxDeletionRatio: 0.5,
      },
    });

    // Current diff exceeds deletionRatio (20 deleted / 25 total = 0.8 > 0.5)
    const ratioExceeded = evaluateExecutionContract({
      contract,
      gitChanges: makeGitChanges([{ path: 'src/a.js', added: 5, deleted: 20 }]),
    });
    assert.equal(ratioExceeded.ok, false);
    assert.equal(ratioExceeded.blastRadius.current.deletionRatio, 0.8);
    assert.ok(
      ratioExceeded.violations.some(
        (v) =>
          v.ruleId === 'CONTRACT_BLAST_RADIUS_EXCEEDED' &&
          v.details.metric === 'maxDeletionRatio' &&
          v.details.scope === 'current',
      ),
    );

    // Current diff alone is within limits, but cumulative session totals exceed maxFilesChanged & maxLinesChanged
    const sessionExceeded = evaluateExecutionContract({
      contract,
      gitChanges: makeGitChanges([{ path: 'src/c.js', added: 20, deleted: 5 }]),
      sessionState: {
        files: ['src/a.js', 'src/b.js', 'src/d.js'],
        filesChanged: 3,
        linesAdded: 70,
        linesDeleted: 20,
        linesChanged: 90,
      },
    });

    assert.equal(sessionExceeded.ok, false);
    assert.equal(sessionExceeded.blastRadius.cumulative.filesChanged, 4);
    assert.equal(sessionExceeded.blastRadius.cumulative.linesChanged, 115);
    assert.ok(
      sessionExceeded.violations.some(
        (v) =>
          v.ruleId === 'CONTRACT_BLAST_RADIUS_EXCEEDED' &&
          v.details.metric === 'maxFilesChanged' &&
          v.details.scope === 'session',
      ),
    );
    assert.ok(
      sessionExceeded.violations.some(
        (v) =>
          v.ruleId === 'CONTRACT_BLAST_RADIUS_EXCEEDED' &&
          v.details.metric === 'maxLinesChanged' &&
          v.details.scope === 'session',
      ),
    );
  });
});

describe('CLI diff-veto contract init|status|verify and Git + AST integration', () => {
  test('parses contract subcommands and rejects invalid flags', () => {
    const parsed = parseCliArgs([
      'contract',
      'init',
      '--dir',
      './repo',
      '--task',
      'TASK-9',
      '--goal',
      'Format invoices',
      '--allow',
      'src/billing/**,docs/**',
      '--freeze',
      'BillingController.verifyWebhook',
      '--max-files',
      '5',
      '--max-deletion-ratio',
      '0.4',
      '--json',
    ]);
    assert.equal(parsed.command, 'contract');
    assert.equal(parsed.subcommand, 'init');
    assert.equal(parsed.options.taskId, 'TASK-9');
    assert.deepEqual(parsed.options.allowedFiles, ['src/billing/**', 'docs/**']);
    assert.deepEqual(parsed.options.frozenSymbols, ['BillingController.verifyWebhook']);
    assert.equal(parsed.options.limits.maxFilesChanged, 5);
    assert.equal(parsed.options.limits.maxDeletionRatio, 0.4);

    assert.throws(() => parseCliArgs(['contract']), CliArgsError);
    assert.throws(() => parseCliArgs(['contract', 'bogus']), CliArgsError);
    assert.throws(() => parseCliArgs(['contract', 'status', '--force']), CliArgsError);
  });

  test('runs contract init, status, verify, and check --json end-to-end with frozen AST symbols', async () => {
    const repo = await createTempGitRepo();
    try {
      // 1. status before init -> active: false, clean JSON
      const statusBefore = await invokeCli(['contract', 'status', '--dir', repo, '--json']);
      assert.equal(statusBefore.exitCode, 0);
      assert.deepEqual(JSON.parse(statusBefore.stdout), {
        active: false,
        contractPath: null,
        contract: null,
      });

      // 2. init contract targeting src/billing/** with frozen BillingController.verifyWebhook
      const initRes = await invokeCli([
        'contract',
        'init',
        '--dir',
        repo,
        '--task',
        'TASK-101',
        '--goal',
        'Format invoice output safely',
        '--allow',
        'src/billing/**',
        '--freeze',
        'BillingController.verifyWebhook',
        '--json',
      ]);
      assert.equal(initRes.exitCode, 0);
      const initJson = JSON.parse(initRes.stdout);
      assert.equal(initJson.created, true);
      assert.equal(initJson.contract.taskId, 'TASK-101');

      // Refuses overwrite without --force (exit 2)
      const dupInit = await invokeCli(['contract', 'init', '--dir', repo]);
      assert.equal(dupInit.exitCode, 2);
      assert.match(dupInit.stderr, /already exists/i);

      // status after init -> active: true
      const statusAfter = await invokeCli(['contract', 'status', '--dir', repo, '--json']);
      assert.equal(statusAfter.exitCode, 0);
      const statusJson = JSON.parse(statusAfter.stdout);
      assert.equal(statusJson.active, true);
      assert.equal(statusJson.contract.taskId, 'TASK-101');

      // 3. Edit ONLY non-frozen formatInvoice method in allowed file -> contract verify PASS (exit 0)
      await writeFile(
        path.join(repo, 'src', 'billing', 'controller.ts'),
        [
          '// helper comment',
          'export class BillingController {',
          '  verifyWebhook(signature: string, payload: string): boolean {',
          '    if (!signature) {',
          '      throw new Error("Missing signature");',
          '    }',
          '    return payload.length > 0;',
          '  }',
          '',
          '  formatInvoice(amount: number): string {',
          '    return `USD ${amount.toFixed(2)}`;',
          '  }',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );

      const verifyPass = await invokeCli(['contract', 'verify', '--dir', repo, '--json']);
      assert.equal(verifyPass.exitCode, 0);
      const passJson = JSON.parse(verifyPass.stdout);
      assert.equal(passJson.ok, true);
      assert.equal(passJson.exitCode, 0);
      assert.equal(passJson.driftScore, 0);

      // 4. Mutate frozen method BillingController.verifyWebhook (benign logic change) AND touch out-of-scope file -> FAIL (exit 1)
      await writeFile(
        path.join(repo, 'src', 'billing', 'controller.ts'),
        [
          'export class BillingController {',
          '  verifyWebhook(signature: string, payload: string): boolean {',
          '    if (!signature) {',
          '      throw new Error("Missing signature");',
          '    }',
          '    return payload.length >= 0;',
          '  }',
          '',
          '  formatInvoice(amount: number): string {',
          '    return `USD ${amount.toFixed(2)}`;',
          '  }',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );
      await writeFile(
        path.join(repo, 'src', 'users', 'account.js'),
        'export function getDisplayName(user) { return user.name.trim(); }\n',
        'utf8',
      );

      const verifyFail = await invokeCli(['contract', 'verify', '--dir', repo, '--json']);
      assert.equal(verifyFail.exitCode, 1);
      const failJson = JSON.parse(verifyFail.stdout);
      assert.equal(failJson.ok, false);
      assert.ok(
        failJson.violations.some(
          (v) =>
            v.ruleId === 'CONTRACT_FROZEN_SYMBOL_MODIFIED' &&
            v.symbol === 'BillingController.verifyWebhook',
        ),
      );
      assert.ok(
        failJson.violations.some(
          (v) => v.ruleId === 'CONTRACT_SCOPE_DRIFT' && v.file === 'src/users/account.js',
        ),
      );

      // 5. diff-veto check --json integrates contract violations cleanly with pure JSON stdout
      const checkSub = await execFileAsync(
        process.execPath,
        [CLI_PATH, 'check', '--dir', repo, '--json'],
        { encoding: 'utf8', windowsHide: true },
      ).catch((err) => err);

      assert.equal(checkSub.code, 1);
      const checkJson = JSON.parse(checkSub.stdout);
      assert.equal(checkJson.risk, 'BLOCKED');
      assert.equal(checkJson.contract.ok, false);
      assert.ok(
        checkJson.findings.some((f) => f.ruleId === 'CONTRACT_FROZEN_SYMBOL_MODIFIED'),
      );

      // Verify zero WASM tree leaks
      assert.equal(getAstAnalyzerStats().activeTrees, 0);

      // 6. Corrupted contract JSON -> exit 2 cleanly
      const contractFile = path.join(repo, '.diff-veto', 'contract.json');
      await writeFile(contractFile, '{ invalid json', 'utf8');
      const corruptRes = await invokeCli(['contract', 'verify', '--dir', repo]);
      assert.equal(corruptRes.exitCode, 2);
      assert.match(corruptRes.stderr, /Invalid JSON/i);

      // Save/load round-trip helper verification
      const fresh = createExecutionContract({ taskId: 'T-ROUNDTRIP', goal: 'Round trip test' });
      await saveExecutionContract(repo, fresh, { force: true });
      const loaded = await loadExecutionContract(repo);
      assert.deepEqual(loaded, fresh);
      const rawSaved = JSON.parse(await readFile(contractFile, 'utf8'));
      assert.equal(rawSaved.taskId, 'T-ROUNDTRIP');
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});
