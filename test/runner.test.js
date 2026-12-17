import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { access, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  buildSpawnSpec,
  CliArgsError,
  parseCliArgs,
  readAuditEntries,
  runCli,
} from '../src/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'cli.js');

const SYNTHETIC_AWS_KEY = ['AKIA', '0123456789ABCDEF'].join('');

async function git(cwd, args) {
  return execFileAsync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
  });
}

async function createTempGitRepo() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-run-repo-'));
  await git(dir, ['init']);
  await git(dir, ['config', 'user.name', 'Test User']);
  await git(dir, ['config', 'user.email', 'test@example.com']);
  await git(dir, ['config', 'core.autocrlf', 'false']);

  await mkdir(path.join(dir, 'src', 'auth'), { recursive: true });
  await writeFile(path.join(dir, 'README.md'), '# Runner Fixture\n', 'utf8');
  await writeFile(
    path.join(dir, 'src', 'auth', 'login.js'),
    'export function login() { return true; }\n',
    'utf8',
  );
  await git(dir, ['add', '.']);
  await git(dir, ['commit', '-m', 'chore: initial fixture']);
  return dir;
}

async function createAgentScript(scriptBody) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-agent-'));
  const scriptPath = path.join(dir, 'fake-agent.mjs');
  await writeFile(scriptPath, scriptBody, 'utf8');
  return { dir, scriptPath };
}

function createMemoryStream({ isTTY = false } = {}) {
  let buffer = '';
  return {
    isTTY,
    write(chunk) {
      buffer += String(chunk);
      return true;
    },
    toString() {
      return buffer;
    },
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

describe('Step 5 run CLI parsing and Windows spawn spec', () => {
  test('parses run options and preserves child flags after --', () => {
    const parsed = parseCliArgs([
      'run',
      '--reason',
      'Add helper function',
      '--agent',
      'claude-code',
      '--auto-rollback',
      '--strict',
      '--non-interactive',
      '--allow-override',
      '--dir',
      './repo',
      '--policy',
      'custom.json',
      '--',
      'node',
      'script.js',
      '--help',
      '--dir',
      'child-dir',
    ]);

    assert.deepEqual(parsed, {
      command: 'run',
      commandArgs: ['node', 'script.js', '--help', '--dir', 'child-dir'],
      help: false,
      version: false,
      options: {
        dir: './repo',
        policy: 'custom.json',
        reason: 'Add helper function',
        agent: 'claude-code',
        autoRollback: true,
        strict: true,
        nonInteractive: true,
        allowOverride: true,
      },
    });
  });

  test('rejects missing --reason, missing -- command, and bad flags on run', () => {
    assert.throws(() => parseCliArgs(['run', '--', 'node', '-v']), CliArgsError);
    assert.throws(() => parseCliArgs(['run', '--reason', 'test']), CliArgsError);
    assert.throws(() => parseCliArgs(['run', '--reason', 'test', '--']), CliArgsError);
    assert.throws(() => parseCliArgs(['run', '--reason', 'test', 'node', '-v']), CliArgsError);
    assert.throws(
      () => parseCliArgs(['run', '--reason', 'test', '--json', '--', 'node', '-v']),
      CliArgsError,
    );
    assert.throws(() => parseCliArgs(['check', '--auto-rollback']), CliArgsError);
  });

  test('wraps .cmd/.bat commands via cmd.exe /d /s /c on win32 without string interpolation', () => {
    const winCmd = buildSpawnSpec(['npx.cmd', 'vitest', '--run'], 'win32');
    assert.equal(winCmd.args[0], '/d');
    assert.equal(winCmd.args[1], '/s');
    assert.equal(winCmd.args[2], '/c');
    assert.deepEqual(winCmd.args.slice(3), ['npx.cmd', 'vitest', '--run']);

    const winExe = buildSpawnSpec(['node', 'script.js'], 'win32');
    assert.equal(winExe.file, 'node');
    assert.deepEqual(winExe.args, ['script.js']);

    const linuxCmd = buildSpawnSpec(['npx.cmd', 'vitest'], 'linux');
    assert.equal(linuxCmd.file, 'npx.cmd');
    assert.deepEqual(linuxCmd.args, ['vitest']);
  });
});

describe('diff-veto run integration tests', () => {
  test('safe agent edit (src/util.js) passes and logs a run entry in .diff-veto/audit.jsonl', async () => {
    const repo = await createTempGitRepo();
    const agent = await createAgentScript(
      [
        "import { writeFileSync } from 'node:fs';",
        "import path from 'node:path';",
        'const targetRepo = process.argv[2];',
        "writeFileSync(path.join(targetRepo, 'src', 'util.js'), 'export const add = (a, b) => a + b;\\n', 'utf8');",
        '',
      ].join('\n'),
    );

    try {
      const headBefore = (await git(repo, ['rev-parse', 'HEAD'])).stdout.trim();
      const stashBefore = (await git(repo, ['stash', 'list'])).stdout.trim();

      const stdout = createMemoryStream();
      const stderr = createMemoryStream();
      const exitCode = await runCli(
        [
          'run',
          '--reason',
          'Add math helper utility',
          '--agent',
          'fake-agent',
          '--dir',
          repo,
          '--',
          process.execPath,
          agent.scriptPath,
          repo,
        ],
        { stdout, stderr, env: { ...process.env, NO_COLOR: '1' } },
      );

      assert.equal(exitCode, 0);
      assert.equal(stderr.toString(), '');
      assert.equal(
        await readFile(path.join(repo, 'src', 'util.js'), 'utf8'),
        'export const add = (a, b) => a + b;\n',
      );
      assert.equal((await git(repo, ['rev-parse', 'HEAD'])).stdout.trim(), headBefore);
      assert.equal((await git(repo, ['stash', 'list'])).stdout.trim(), stashBefore);

      const entries = await readAuditEntries(repo);
      const runEntry = entries.find((e) => e.action === 'run');
      assert.ok(runEntry, 'audit log must contain a run entry');
      assert.equal(runEntry.agent, 'fake-agent');
      assert.equal(runEntry.reason, 'Add math helper utility');
      assert.equal(runEntry.tier, 'LOW');
      assert.equal(runEntry.decision, 'allow');
      assert.equal(runEntry.rolledBack, false);
      assert.match(runEntry.checkpointId, /^chk_\d{8}_\d{6}_[0-9a-f]{4}$/);
      assert.deepEqual(runEntry.files, ['src/util.js']);
    } finally {
      await rm(repo, { recursive: true, force: true });
      await rm(agent.dir, { recursive: true, force: true });
    }
  });

  test('disallowed .env edit with --auto-rollback rolls back cleanly, preserves HEAD/stash, and logs redacted run entry', async () => {
    const repo = await createTempGitRepo();
    const agent = await createAgentScript(
      [
        "import { writeFileSync } from 'node:fs';",
        "import path from 'node:path';",
        'const targetRepo = process.argv[2];',
        'const secret = process.argv[3];',
        "writeFileSync(path.join(targetRepo, '.env'), `AWS_KEY=${secret}\\n`, 'utf8');",
        '',
      ].join('\n'),
    );

    try {
      const headBefore = (await git(repo, ['rev-parse', 'HEAD'])).stdout.trim();
      const stashBefore = (await git(repo, ['stash', 'list'])).stdout.trim();

      const stdout = createMemoryStream();
      const stderr = createMemoryStream();
      const exitCode = await runCli(
        [
          'run',
          '--reason',
          'Configure local runtime',
          '--agent',
          'rogue-agent',
          '--auto-rollback',
          '--dir',
          repo,
          '--',
          process.execPath,
          agent.scriptPath,
          repo,
          SYNTHETIC_AWS_KEY,
        ],
        { stdout, stderr, env: { ...process.env, NO_COLOR: '1' } },
      );

      assert.equal(exitCode, 1);
      assert.equal(await fileExists(path.join(repo, '.env')), false, '.env must be rolled back');
      assert.equal((await git(repo, ['rev-parse', 'HEAD'])).stdout.trim(), headBefore);
      assert.equal((await git(repo, ['stash', 'list'])).stdout.trim(), stashBefore);

      const outText = stdout.toString();
      assert.equal(outText.includes(SYNTHETIC_AWS_KEY), false);
      assert.match(outText, /\[REDACTED\]/);
      assert.match(outText, /Auto-rolled back changes to checkpoint/);

      const rawAudit = await readFile(path.join(repo, '.diff-veto', 'audit.jsonl'), 'utf8');
      assert.equal(rawAudit.includes(SYNTHETIC_AWS_KEY), false);

      const entries = await readAuditEntries(repo);
      const runEntry = entries.find((e) => e.action === 'run');
      assert.ok(runEntry, 'audit log must record run entry');
      assert.equal(runEntry.tier, 'BLOCKED');
      assert.equal(runEntry.decision, 'rolled-back');
      assert.equal(runEntry.rolledBack, true);
      assert.match(runEntry.checkpointId, /^chk_\d{8}_\d{6}_[0-9a-f]{4}$/);
      assert.ok(runEntry.findings.some((f) => f.ruleId === 'path.deny' && f.file === '.env'));
      assert.ok(runEntry.findings.some((f) => f.ruleId === 'secret-aws-key'));
    } finally {
      await rm(repo, { recursive: true, force: true });
      await rm(agent.dir, { recursive: true, force: true });
    }
  });

  test('interactive HIGH rejection offers rollback prompt [Y/n] and supports end-to-end bin/cli.js run', async () => {
    const repo = await createTempGitRepo();
    const highAgent = await createAgentScript(
      [
        "import { writeFileSync } from 'node:fs';",
        "import path from 'node:path';",
        'const targetRepo = process.argv[2];',
        "writeFileSync(path.join(targetRepo, 'src', 'auth', 'login.js'), 'export function login() { return false; }\\n', 'utf8');",
        '',
      ].join('\n'),
    );
    const safeAgent = await createAgentScript(
      [
        "import { writeFileSync } from 'node:fs';",
        "import path from 'node:path';",
        'const targetRepo = process.argv[2];',
        "writeFileSync(path.join(targetRepo, 'src', 'safe.js'), 'export const safe = 1;\\n', 'utf8');",
        '',
      ].join('\n'),
    );

    try {
      const prompts = [];
      const answers = ['n', ''];
      const stdout = createMemoryStream({ isTTY: true });
      const exitCode = await runCli(
        [
          'run',
          '--reason',
          'Modify auth login check',
          '--agent',
          'interactive-agent',
          '--dir',
          repo,
          '--',
          process.execPath,
          highAgent.scriptPath,
          repo,
        ],
        {
          stdin: { isTTY: true },
          stdout,
          stderr: createMemoryStream(),
          env: { ...process.env, NO_COLOR: '1' },
          promptFn: async (question) => {
            prompts.push(question);
            return answers.shift();
          },
        },
      );

      assert.equal(exitCode, 1);
      assert.equal(prompts.length, 2);
      assert.equal(prompts[0], 'Approve these high-risk changes? [y/N] ');
      assert.match(prompts[1], /^Roll back changes to checkpoint chk_\d{8}_\d{6}_[0-9a-f]{4}\? \[Y\/n\] $/);

      assert.equal(
        await readFile(path.join(repo, 'src', 'auth', 'login.js'), 'utf8'),
        'export function login() { return true; }\n',
      );

      const subRes = await execFileAsync(
        process.execPath,
        [
          CLI_PATH,
          'run',
          '--reason',
          'Subprocess safe run',
          '--non-interactive',
          '--dir',
          repo,
          '--',
          process.execPath,
          safeAgent.scriptPath,
          repo,
        ],
        { encoding: 'utf8', windowsHide: true },
      );
      assert.match(subRes.stdout, /Created pre-run checkpoint:/);
      assert.equal(await fileExists(path.join(repo, 'src', 'safe.js')), true);
    } finally {
      await rm(repo, { recursive: true, force: true });
      await rm(highAgent.dir, { recursive: true, force: true });
      await rm(safeAgent.dir, { recursive: true, force: true });
    }
  });
});
