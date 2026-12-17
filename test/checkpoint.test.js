import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { promisify } from 'node:util';
import {
  CliArgsError,
  createCheckpoint,
  parseCliArgs,
  readAuditEntries,
  runCli,
} from '../src/index.js';

const execFileAsync = promisify(execFile);

const SYNTHETIC_AWS_KEY = ['AKIA', '0123456789ABCDEF'].join('');
const SYNTHETIC_STRIPE_KEY = ['sk', '_live_', '1234567890abcdef12345678'].join('');

async function git(cwd, args) {
  return execFileAsync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
  });
}

async function createTempGitRepo({ withInitialCommit = true } = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-chk-'));
  await git(dir, ['init']);
  await git(dir, ['config', 'user.name', 'Test User']);
  await git(dir, ['config', 'user.email', 'test@example.com']);
  await git(dir, ['config', 'core.autocrlf', 'false']);

  if (withInitialCommit) {
    await mkdir(path.join(dir, 'src'), { recursive: true });
    await writeFile(path.join(dir, 'README.md'), '# Checkpoint Fixture\n', 'utf8');
    await writeFile(path.join(dir, 'src', 'app.js'), 'export const value = 1;\n', 'utf8');
    await writeFile(path.join(dir, 'src', 'keep.js'), 'export const keep = "v1";\n', 'utf8');
    await git(dir, ['add', '.']);
    await git(dir, ['commit', '-m', 'chore: initial fixture']);
  }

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

async function fileExists(targetPath) {
  try {
    await access(targetPath);
    return true;
  } catch {
    return false;
  }
}

describe('Step 4 CLI argument parsing', () => {
  test('parses checkpoint, rollback, and explain commands', () => {
    assert.deepEqual(
      parseCliArgs([
        'checkpoint',
        '--dir',
        './repo',
        '--reason',
        'Before auth refactor',
        '--agent',
        'claude-code',
      ]),
      {
        command: 'checkpoint',
        help: false,
        version: false,
        options: { dir: './repo', reason: 'Before auth refactor', agent: 'claude-code' },
      },
    );

    assert.deepEqual(
      parseCliArgs(['rollback', 'chk_20260319_120000_abcd', '--file', 'src/app.js', '--dir=./repo']),
      {
        command: 'rollback',
        checkpointId: 'chk_20260319_120000_abcd',
        help: false,
        version: false,
        options: { dir: './repo', file: 'src/app.js' },
      },
    );

    assert.deepEqual(parseCliArgs(['explain', '--dir', './repo', '--json']), {
      command: 'explain',
      id: null,
      help: false,
      version: false,
      options: { dir: './repo', json: true },
    });

    assert.deepEqual(parseCliArgs(['explain', 'chk_20260319_120000_abcd']), {
      command: 'explain',
      id: 'chk_20260319_120000_abcd',
      help: false,
      version: false,
      options: { dir: null, json: false },
    });
  });

  test('rejects missing rollback ID and invalid Step 4 flags', () => {
    assert.throws(() => parseCliArgs(['rollback']), CliArgsError);
    assert.throws(() => parseCliArgs(['rollback', 'chk_1', 'extra']), CliArgsError);
    assert.throws(() => parseCliArgs(['explain', 'id1', 'id2']), CliArgsError);
    assert.throws(() => parseCliArgs(['checkpoint', '--file', 'a.js']), CliArgsError);
    assert.throws(() => parseCliArgs(['init', '--reason', 'x']), CliArgsError);
  });
});

describe('Checkpoints and rollback integration tests', () => {
  test('checkpoint does NOT alter HEAD, git stash list, or real Git index (and supports unborn HEAD)', async () => {
    const repo = await createTempGitRepo();
    const unbornRepo = await createTempGitRepo({ withInitialCommit: false });

    try {
      await writeFile(path.join(repo, 'src', 'app.js'), 'export const value = 2;\n', 'utf8');
      await git(repo, ['add', 'src/app.js']);
      await writeFile(path.join(repo, 'notes.txt'), 'untracked note\n', 'utf8');

      const headBefore = (await git(repo, ['rev-parse', 'HEAD'])).stdout.trim();
      const stashBefore = (await git(repo, ['stash', 'list'])).stdout.trim();
      const stagedBefore = (await git(repo, ['diff', '--cached', '--name-only'])).stdout.trim();

      const chk = await createCheckpoint(repo, {
        reason: 'Snapshot before agent edits',
        agent: 'claude-code',
      });

      assert.match(chk.checkpointId, /^chk_\d{8}_\d{6}_[0-9a-f]{4}$/);
      assert.equal(chk.checkpointId.includes(':'), false);
      assert.equal(chk.ref, `refs/diff-veto/${chk.checkpointId}`);

      const headAfter = (await git(repo, ['rev-parse', 'HEAD'])).stdout.trim();
      const stashAfter = (await git(repo, ['stash', 'list'])).stdout.trim();
      const stagedAfter = (await git(repo, ['diff', '--cached', '--name-only'])).stdout.trim();

      assert.equal(headAfter, headBefore);
      assert.equal(stashAfter, stashBefore);
      assert.equal(stagedAfter, stagedBefore);

      const treeFiles = (await git(repo, ['ls-tree', '-r', '--name-only', chk.ref])).stdout;
      assert.equal(treeFiles.includes('.diff-veto'), false);
      assert.match(treeFiles, /notes\.txt/);

      await writeFile(path.join(unbornRepo, 'draft.js'), 'export const draft = 1;\n', 'utf8');
      const unbornChk = await createCheckpoint(unbornRepo, { reason: 'Initial unborn snapshot' });
      assert.match(unbornChk.checkpointId, /^chk_\d{8}_\d{6}_[0-9a-f]{4}$/);
    } finally {
      await rm(repo, { recursive: true, force: true });
      await rm(unbornRepo, { recursive: true, force: true });
    }
  });

  test('single-file rollback restores exact content and removes post-checkpoint file without touching other files', async () => {
    const repo = await createTempGitRepo();
    try {
      const chk = await createCheckpoint(repo, {
        reason: 'Before targeted changes',
        agent: 'codex',
      });

      await writeFile(path.join(repo, 'src', 'app.js'), 'export const value = 999;\n', 'utf8');
      await writeFile(path.join(repo, 'src', 'keep.js'), 'export const keep = "v2-untouched";\n', 'utf8');
      await writeFile(path.join(repo, 'src', 'extra.js'), 'export const extra = true;\n', 'utf8');

      const restoreRes = await invokeCli([
        'rollback',
        chk.checkpointId,
        '--file',
        'src/app.js',
        '--dir',
        repo,
      ]);
      assert.equal(restoreRes.exitCode, 0);
      assert.match(restoreRes.stdout, /Restored file "src\/app\.js"/);

      assert.equal(
        await readFile(path.join(repo, 'src', 'app.js'), 'utf8'),
        'export const value = 1;\n',
      );
      assert.equal(
        await readFile(path.join(repo, 'src', 'keep.js'), 'utf8'),
        'export const keep = "v2-untouched";\n',
      );
      assert.equal(await fileExists(path.join(repo, 'src', 'extra.js')), true);

      const removeRes = await invokeCli([
        'rollback',
        chk.checkpointId,
        '--file',
        'src/extra.js',
        '--dir',
        repo,
      ]);
      assert.equal(removeRes.exitCode, 0);
      assert.match(removeRes.stdout, /Removed post-checkpoint file "src\/extra\.js"/);
      assert.equal(await fileExists(path.join(repo, 'src', 'extra.js')), false);
      assert.equal(
        await readFile(path.join(repo, 'src', 'keep.js'), 'utf8'),
        'export const keep = "v2-untouched";\n',
      );

      const missingRes = await invokeCli(['rollback', 'chk_missing_0000', '--dir', repo]);
      assert.equal(missingRes.exitCode, 2);
      assert.match(missingRes.stderr, /not found/i);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('full rollback restores tracked files, deletes post-checkpoint untracked files, and preserves .diff-veto/audit.jsonl', async () => {
    const repo = await createTempGitRepo();
    try {
      await writeFile(path.join(repo, 'pre-existing.txt'), 'keep me v1\n', 'utf8');

      const chkRes = await invokeCli([
        'checkpoint',
        '--dir',
        repo,
        '--reason',
        'Clean baseline before experiment',
        '--agent',
        'claude-code',
      ]);
      assert.equal(chkRes.exitCode, 0);
      const idMatch = chkRes.stdout.match(/chk_\d{8}_\d{6}_[0-9a-f]{4}/);
      assert.ok(idMatch, 'checkpoint output must contain checkpoint ID');
      const checkpointId = idMatch[0];

      await writeFile(path.join(repo, 'src', 'app.js'), 'export const broken = true;\n', 'utf8');
      await rm(path.join(repo, 'src', 'keep.js'));
      await writeFile(path.join(repo, 'pre-existing.txt'), 'mutated v2\n', 'utf8');
      await mkdir(path.join(repo, 'rogue', 'nested'), { recursive: true });
      await writeFile(path.join(repo, 'rogue', 'nested', 'junk.js'), 'console.log("junk");\n', 'utf8');

      const rollbackRes = await invokeCli(['rollback', checkpointId, '--dir', repo]);
      assert.equal(rollbackRes.exitCode, 0);
      assert.match(rollbackRes.stdout, /Rolled back repository to checkpoint/);

      assert.equal(
        await readFile(path.join(repo, 'src', 'app.js'), 'utf8'),
        'export const value = 1;\n',
      );
      assert.equal(
        await readFile(path.join(repo, 'src', 'keep.js'), 'utf8'),
        'export const keep = "v1";\n',
      );
      assert.equal(
        await readFile(path.join(repo, 'pre-existing.txt'), 'utf8'),
        'keep me v1\n',
      );
      assert.equal(await fileExists(path.join(repo, 'rogue', 'nested', 'junk.js')), false);
      assert.equal(await fileExists(path.join(repo, '.git')), true);
      assert.equal(await fileExists(path.join(repo, '.diff-veto', 'audit.jsonl')), true);

      const entries = await readAuditEntries(repo);
      assert.ok(entries.some((e) => e.action === 'checkpoint' && e.checkpointId === checkpointId));
      assert.ok(entries.some((e) => e.action === 'rollback' && e.checkpointId === checkpointId));
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});

describe('Audit log explainability and init .gitignore tests', () => {
  test('explain prints recorded intent/reason, agent, redacted findings, and rollback command', async () => {
    const repo = await createTempGitRepo();
    try {
      const chk = await createCheckpoint(repo, {
        reason: 'Refactor billing webhook',
        agent: 'claude-code',
      });

      const explainChk = await invokeCli(['explain', chk.checkpointId, '--dir', repo]);
      assert.equal(explainChk.exitCode, 0);
      assert.match(explainChk.stdout, /Refactor billing webhook/);
      assert.match(explainChk.stdout, /claude-code/);
      assert.match(explainChk.stdout, new RegExp(`diff-veto rollback ${chk.checkpointId}`));

      await writeFile(
        path.join(repo, 'src', 'secrets.js'),
        [
          `export const aws = "${SYNTHETIC_AWS_KEY}";`,
          `export const stripe = "${SYNTHETIC_STRIPE_KEY}";`,
          '',
        ].join('\n'),
        'utf8',
      );

      const checkRes = await invokeCli([
        'check',
        '--dir',
        repo,
        '--reason',
        `Verify payment config ${SYNTHETIC_AWS_KEY}`,
        '--agent',
        'cursor-agent',
      ]);
      assert.equal(checkRes.exitCode, 1);

      const rawAuditFile = await readFile(path.join(repo, '.diff-veto', 'audit.jsonl'), 'utf8');
      assert.equal(rawAuditFile.includes(SYNTHETIC_AWS_KEY), false);
      assert.equal(rawAuditFile.includes(SYNTHETIC_STRIPE_KEY), false);
      assert.match(rawAuditFile, /\[REDACTED\]/);

      const explainLatest = await invokeCli(['explain', '--dir', repo]);
      assert.equal(explainLatest.exitCode, 0);
      assert.match(explainLatest.stdout, /Action:\s+check/);
      assert.match(explainLatest.stdout, /Agent:\s+cursor-agent/);
      assert.match(explainLatest.stdout, /Verify payment config \[REDACTED\]/);
      assert.match(explainLatest.stdout, /secret-aws-key/);
      assert.match(explainLatest.stdout, /secret-stripe-key/);
      assert.match(explainLatest.stdout, /\[REDACTED\]/);
      assert.match(explainLatest.stdout, new RegExp(`diff-veto rollback ${chk.checkpointId}`));
      assert.equal(explainLatest.stdout.includes(SYNTHETIC_AWS_KEY), false);
      assert.equal(explainLatest.stdout.includes(SYNTHETIC_STRIPE_KEY), false);

      const explainJsonRes = await invokeCli(['explain', '--dir', repo, '--json']);
      assert.equal(explainJsonRes.exitCode, 0);
      assert.equal(explainJsonRes.stdout.includes(SYNTHETIC_AWS_KEY), false);
      const parsedEntry = JSON.parse(explainJsonRes.stdout);
      assert.equal(parsedEntry.action, 'check');
      assert.equal(parsedEntry.agent, 'cursor-agent');
      assert.equal(parsedEntry.checkpointId, chk.checkpointId);
      assert.equal(parsedEntry.timestamp.includes(':'), false);
      assert.ok(parsedEntry.findings.some((f) => f.ruleId === 'secret-aws-key'));
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('init appends .diff-veto/ to .gitignore only if not already present', async () => {
    const repoNoGitignore = await createTempGitRepo();
    const repoWithGitignore = await createTempGitRepo();

    try {
      const res1 = await invokeCli(['init', '--dir', repoNoGitignore]);
      assert.equal(res1.exitCode, 0);
      const gi1 = await readFile(path.join(repoNoGitignore, '.gitignore'), 'utf8');
      assert.equal(gi1, '.diff-veto/\n');

      const res1Again = await invokeCli(['init', '--dir', repoNoGitignore, '--force']);
      assert.equal(res1Again.exitCode, 0);
      const gi1Again = await readFile(path.join(repoNoGitignore, '.gitignore'), 'utf8');
      assert.equal(gi1Again.match(/\.diff-veto/g).length, 1);

      await writeFile(path.join(repoWithGitignore, '.gitignore'), 'node_modules/', 'utf8');
      const res2 = await invokeCli(['init', '--dir', repoWithGitignore]);
      assert.equal(res2.exitCode, 0);
      const gi2 = await readFile(path.join(repoWithGitignore, '.gitignore'), 'utf8');
      assert.equal(gi2, 'node_modules/\n.diff-veto/\n');

      const res3 = await invokeCli(['init', '--dir', repoWithGitignore, '--force']);
      assert.equal(res3.exitCode, 0);
      const gi3 = await readFile(path.join(repoWithGitignore, '.gitignore'), 'utf8');
      assert.equal(gi3, 'node_modules/\n.diff-veto/\n');
    } finally {
      await rm(repoNoGitignore, { recursive: true, force: true });
      await rm(repoWithGitignore, { recursive: true, force: true });
    }
  });
});
