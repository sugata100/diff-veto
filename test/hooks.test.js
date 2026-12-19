import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { CliArgsError, parseCliArgs, runCli } from '../src/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'cli.js');

const SYNTHETIC_AWS_KEY = ['AKIA', '0123456789ABCDEF'].join('');
const SYNTHETIC_STRIPE_KEY = ['sk', '_live_', '1234567890abcdef12345678'].join('');

async function git(cwd, args) {
  return execFileAsync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
  });
}

async function createTempGitRepo() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-hooks-'));
  await git(dir, ['init']);
  await git(dir, ['config', 'user.name', 'Test User']);
  await git(dir, ['config', 'user.email', 'test@example.com']);

  await mkdir(path.join(dir, 'src', 'auth'), { recursive: true });
  await mkdir(path.join(dir, 'test'), { recursive: true });

  await writeFile(path.join(dir, 'src', 'index.js'), 'export const ok = true;\n', 'utf8');
  await writeFile(
    path.join(dir, 'src', 'auth', 'login.js'),
    'export function login() { return true; }\n',
    'utf8',
  );
  await writeFile(
    path.join(dir, 'test', 'app.test.js'),
    [
      "import assert from 'node:assert/strict';",
      'export function verify() {',
      '  assert.equal(1 + 1, 2);',
      '  assert.equal(2 + 2, 4);',
      '}',
      '',
    ].join('\n'),
    'utf8',
  );

  await git(dir, ['add', '.']);
  await git(dir, ['commit', '-m', 'chore: initial fixture']);
  return dir;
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

function runCliSubprocess(args, { cwd = process.cwd(), input = '' } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      cwd,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      env: { ...process.env, NO_COLOR: '1' },
    });

    let stdout = '';
    let stderr = '';

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });

    child.on('error', reject);
    child.on('close', (code) => {
      resolve({
        exitCode: code ?? 2,
        stdout,
        stderr,
      });
    });

    if (input !== undefined && input !== null) {
      child.stdin.write(input);
    }
    child.stdin.end();
  });
}

describe('Step 3 CLI argument parsing', () => {
  test('parses check approval flags, hook claude-code, and install-hook', () => {
    assert.deepEqual(parseCliArgs(['check', '--non-interactive', '--allow-override']), {
      command: 'check',
      help: false,
      version: false,
      options: {
        dir: null,
        policy: null,
        contract: null,
        json: false,
        strict: false,
        nonInteractive: true,
        allowOverride: true,
      },
    });

    assert.deepEqual(
      parseCliArgs(['hook', 'claude-code', '--dir', './repo', '--policy', 'custom.json']),
      {
        command: 'hook',
        adapter: 'claude-code',
        help: false,
        version: false,
        options: { dir: './repo', policy: 'custom.json' },
      },
    );

    assert.deepEqual(parseCliArgs(['install-hook', '--dir=./repo']), {
      command: 'install-hook',
      help: false,
      version: false,
      options: { dir: './repo' },
    });
  });

  test('rejects invalid hook adapters and misplaced Step 3 flags', () => {
    assert.throws(() => parseCliArgs(['hook']), CliArgsError);
    assert.throws(() => parseCliArgs(['hook', 'unknown-agent']), CliArgsError);
    assert.throws(() => parseCliArgs(['init', '--non-interactive']), CliArgsError);
    assert.throws(() => parseCliArgs(['init', '--allow-override']), CliArgsError);
    assert.throws(() => parseCliArgs(['install-hook', '--force']), CliArgsError);
    assert.throws(() => parseCliArgs(['hook', 'claude-code', '--json']), CliArgsError);
  });
});

describe('Interactive approval gate and fail-closed behavior', () => {
  test('fails closed with exit 1 without hanging on non-TTY, --non-interactive, and --json', async () => {
    const repo = await createTempGitRepo();
    try {
      await writeFile(
        path.join(repo, 'src', 'auth', 'login.js'),
        'export function login() { return false; }\n',
        'utf8',
      );

      let promptCalls = 0;
      const unexpectedPrompt = async () => {
        promptCalls += 1;
        return 'y';
      };

      // Non-TTY streams must never prompt
      const nonTtyOut = createMemoryStream({ isTTY: false });
      const nonTtyErr = createMemoryStream({ isTTY: false });
      const nonTtyCode = await runCli(['check', '--dir', repo], {
        stdin: { isTTY: false },
        stdout: nonTtyOut,
        stderr: nonTtyErr,
        env: { NO_COLOR: '1' },
        promptFn: unexpectedPrompt,
      });
      assert.equal(nonTtyCode, 1);
      assert.equal(promptCalls, 0);

      // TTY with --non-interactive must fail closed without prompting
      const nonInteractiveOut = createMemoryStream({ isTTY: true });
      const nonInteractiveCode = await runCli(['check', '--dir', repo, '--non-interactive'], {
        stdin: { isTTY: true },
        stdout: nonInteractiveOut,
        stderr: createMemoryStream(),
        env: { NO_COLOR: '1' },
        promptFn: unexpectedPrompt,
      });
      assert.equal(nonInteractiveCode, 1);
      assert.equal(promptCalls, 0);

      // TTY with --json must fail closed and keep stdout pure valid JSON
      const jsonOut = createMemoryStream({ isTTY: true });
      const jsonCode = await runCli(['check', '--dir', repo, '--json'], {
        stdin: { isTTY: true },
        stdout: jsonOut,
        stderr: createMemoryStream(),
        env: { NO_COLOR: '1' },
        promptFn: unexpectedPrompt,
      });
      assert.equal(jsonCode, 1);
      assert.equal(promptCalls, 0);
      assert.equal(JSON.parse(jsonOut.toString()).risk, 'HIGH');

      // BLOCKED with --allow-override in non-TTY must still exit 1 without prompting
      await writeFile(path.join(repo, '.env.local'), 'PORT=3000\n', 'utf8');
      const blockedNonTtyCode = await runCli(['check', '--dir', repo, '--allow-override'], {
        stdin: { isTTY: false },
        stdout: createMemoryStream({ isTTY: false }),
        stderr: createMemoryStream(),
        env: { NO_COLOR: '1' },
        promptFn: unexpectedPrompt,
      });
      assert.equal(blockedNonTtyCode, 1);
      assert.equal(promptCalls, 0);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('supports interactive HIGH approval (with note) and rejection via promptFn and readline streams', async () => {
    const repo = await createTempGitRepo();
    try {
      await writeFile(
        path.join(repo, 'src', 'auth', 'login.js'),
        '// @ts-ignore\nexport function login() { return false; }\n',
        'utf8',
      );

      // 1. Approve HIGH via promptFn and verify exact prompts + concise summary (no MEDIUM in summary)
      const questions = [];
      const answers = ['yes', 'Reviewed with security lead'];
      const approveOut = createMemoryStream({ isTTY: true });
      const approveCode = await runCli(['check', '--dir', repo], {
        stdin: { isTTY: true },
        stdout: approveOut,
        stderr: createMemoryStream(),
        env: { NO_COLOR: '1' },
        promptFn: async (q) => {
          questions.push(q);
          return answers.shift();
        },
      });
      assert.equal(approveCode, 0);
      assert.deepEqual(questions, [
        'Approve these high-risk changes? [y/N] ',
        'Approval note (optional): ',
      ]);
      const approveText = approveOut.toString();
      assert.match(approveText, /High-risk findings requiring approval:/);
      assert.match(approveText, /Reviewed with security lead/);

      // Ensure triggering summary block only lists HIGH findings (excludes MEDIUM)
      const summarySection = approveText.split('High-risk findings requiring approval:')[1];
      assert.equal(summarySection.includes('[MEDIUM]'), false);

      // 2. Reject HIGH via promptFn -> exit 1 without asking for note
      const rejectQuestions = [];
      const rejectCode = await runCli(['check', '--dir', repo], {
        stdin: { isTTY: true },
        stdout: createMemoryStream({ isTTY: true }),
        stderr: createMemoryStream(),
        env: { NO_COLOR: '1' },
        promptFn: async (q) => {
          rejectQuestions.push(q);
          return 'n';
        },
      });
      assert.equal(rejectCode, 1);
      assert.deepEqual(rejectQuestions, ['Approve these high-risk changes? [y/N] ']);

      // 3. Exercise real node:readline/promises via PassThrough TTY streams (must close cleanly)
      const rlIn = new PassThrough();
      rlIn.isTTY = true;
      const rlOut = new PassThrough();
      rlOut.isTTY = true;
      let rlOutText = '';
      rlOut.on('data', (chunk) => {
        rlOutText += chunk.toString('utf8');
      });

      rlIn.write('y\nApproved via readline\n');
      rlIn.end();

      const rlCode = await runCli(['check', '--dir', repo], {
        stdin: rlIn,
        stdout: rlOut,
        stderr: createMemoryStream(),
        env: { NO_COLOR: '1' },
      });
      assert.equal(rlCode, 0);
      assert.match(rlOutText, /Approve these high-risk changes\? \[y\/N\]/);
      assert.match(rlOutText, /Approved via readline/);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('BLOCKED refuses prompt without --allow-override and allows override prompt with --allow-override', async () => {
    const repo = await createTempGitRepo();
    try {
      await writeFile(
        path.join(repo, 'src', 'leaked.js'),
        `export const key = "${SYNTHETIC_AWS_KEY}";\n`,
        'utf8',
      );

      // Without --allow-override: must NOT prompt even on TTY
      let calledWithoutFlag = false;
      const noOverrideOut = createMemoryStream({ isTTY: true });
      const noOverrideCode = await runCli(['check', '--dir', repo], {
        stdin: { isTTY: true },
        stdout: noOverrideOut,
        stderr: createMemoryStream(),
        env: { NO_COLOR: '1' },
        promptFn: async () => {
          calledWithoutFlag = true;
          return 'y';
        },
      });
      assert.equal(noOverrideCode, 1);
      assert.equal(calledWithoutFlag, false);
      assert.equal(noOverrideOut.toString().includes(SYNTHETIC_AWS_KEY), false);

      // With --allow-override on TTY: prompts with exact override question and redacts secret
      const overrideQuestions = [];
      const overrideAnswers = ['Y', 'Emergency incident fix'];
      const overrideOut = createMemoryStream({ isTTY: true });
      const overrideCode = await runCli(['check', '--dir', repo, '--allow-override'], {
        stdin: { isTTY: true },
        stdout: overrideOut,
        stderr: createMemoryStream(),
        env: { NO_COLOR: '1' },
        promptFn: async (q) => {
          overrideQuestions.push(q);
          return overrideAnswers.shift();
        },
      });
      assert.equal(overrideCode, 0);
      assert.deepEqual(overrideQuestions, [
        'Override BLOCKED findings? [y/N] ',
        'Approval note (optional): ',
      ]);
      const overrideText = overrideOut.toString();
      assert.match(overrideText, /\[REDACTED\]/);
      assert.equal(overrideText.includes(SYNTHETIC_AWS_KEY), false);
      assert.match(overrideText, /Emergency incident fix/);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});

describe('Claude Code hook adapter subprocess integration tests', () => {
  test('evaluates Write, Edit, MultiEdit, Bash, outside paths, secrets, and invalid stdin', async () => {
    const repo = await createTempGitRepo();
    const outsideDir = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-outside-'));

    try {
      // 1. Safe Write to src/util.js -> decision: "allow"
      const safeWrite = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: JSON.stringify({
          tool_name: 'Write',
          tool_input: {
            file_path: 'src/util.js',
            content: 'export function add(a, b) { return a + b; }\n',
          },
        }),
      });
      assert.equal(safeWrite.exitCode, 0);
      const safeJson = JSON.parse(safeWrite.stdout);
      assert.equal(safeJson.decision, 'allow');
      assert.equal(safeJson.findings.length, 0);

      // 2. Edit deleting an assert. line in test/app.test.js -> decision: "ask"
      const deletedAssertEdit = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: JSON.stringify({
          tool_name: 'Edit',
          tool_input: {
            file_path: path.join(repo, 'test', 'app.test.js'),
            old_string: '  assert.equal(1 + 1, 2);\n  assert.equal(2 + 2, 4);',
            new_string: '  assert.equal(1 + 1, 2);',
          },
        }),
      });
      assert.equal(deletedAssertEdit.exitCode, 0);
      const deletedAssertJson = JSON.parse(deletedAssertEdit.stdout);
      assert.equal(deletedAssertJson.decision, 'ask');
      assert.ok(
        deletedAssertJson.findings.some((f) => f.ruleId === 'shortcut-deleted-test'),
      );

      // 3. Write to src/auth/login.js -> decision: "ask"
      const authWrite = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: JSON.stringify({
          tool_name: 'Write',
          tool_input: {
            file_path: path.join(repo, 'src', 'auth', 'login.js'),
            content: 'export function login() { return false; }\n',
          },
        }),
      });
      assert.equal(authWrite.exitCode, 0);
      const authJson = JSON.parse(authWrite.stdout);
      assert.equal(authJson.decision, 'ask');
      assert.ok(authJson.findings.some((f) => f.ruleId === 'path.require-approval'));

      // 4. MultiEdit adding .skip( in a test file -> decision: "ask"
      const multiEditRes = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: JSON.stringify({
          tool_name: 'MultiEdit',
          tool_input: {
            file_path: 'test/app.test.js',
            edits: [
              {
                old_string: 'export function verify() {',
                new_string: 'test.skip("skipped", () => {});\nexport function verify() {',
              },
            ],
          },
        }),
      });
      assert.equal(multiEditRes.exitCode, 0);
      assert.equal(JSON.parse(multiEditRes.stdout).decision, 'ask');

      // 5. Write to .env.local -> decision: "deny"
      const envDeny = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: JSON.stringify({
          tool_name: 'Write',
          tool_input: {
            file_path: '.env.local',
            content: 'PORT=3000\n',
          },
        }),
      });
      assert.equal(envDeny.exitCode, 0);
      const envDenyJson = JSON.parse(envDeny.stdout);
      assert.equal(envDenyJson.decision, 'deny');
      assert.ok(envDenyJson.findings.some((f) => f.ruleId === 'path.deny'));

      // 6. Write containing synthetic AWS and Stripe secrets -> decision: "deny", secrets redacted
      const secretWrite = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: JSON.stringify({
          tool_name: 'Write',
          tool_input: {
            file_path: 'src/creds.js',
            content: [
              `export const aws = "${SYNTHETIC_AWS_KEY}";`,
              `export const stripe = "${SYNTHETIC_STRIPE_KEY}";`,
              '',
            ].join('\n'),
          },
        }),
      });
      assert.equal(secretWrite.exitCode, 0);
      assert.equal(secretWrite.stdout.includes(SYNTHETIC_AWS_KEY), false);
      assert.equal(secretWrite.stdout.includes(SYNTHETIC_STRIPE_KEY), false);
      assert.match(secretWrite.stdout, /\[REDACTED\]/);
      const secretJson = JSON.parse(secretWrite.stdout);
      assert.equal(secretJson.decision, 'deny');
      assert.ok(secretJson.findings.some((f) => f.ruleId === 'secret-aws-key'));
      assert.ok(secretJson.findings.some((f) => f.ruleId === 'secret-stripe-key'));

      // 7. Bash command with chmod 777 -> decision: "ask"
      const bashChmod = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: JSON.stringify({
          tool_name: 'Bash',
          tool_input: {
            command: 'chmod 777 scripts/deploy.sh',
          },
        }),
      });
      assert.equal(bashChmod.exitCode, 0);
      const bashChmodJson = JSON.parse(bashChmod.stdout);
      assert.equal(bashChmodJson.decision, 'ask');
      assert.ok(bashChmodJson.findings.some((f) => f.ruleId === 'danger-chmod-777'));

      // 8. Safely evaluate path outside repo without throwing
      const outsideEnv = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: JSON.stringify({
          tool_name: 'Write',
          tool_input: {
            file_path: path.join(outsideDir, '.env'),
            content: 'FOO=bar\n',
          },
        }),
      });
      assert.equal(outsideEnv.exitCode, 0);
      assert.equal(JSON.parse(outsideEnv.stdout).decision, 'deny');

      // 9. Invalid JSON on stdin -> exit 2
      const invalidJson = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: '{ not valid json',
      });
      assert.equal(invalidJson.exitCode, 2);
      assert.match(invalidJson.stderr, /Invalid JSON/i);

      // 10. Empty stdin -> exit 2
      const emptyStdin = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: '',
      });
      assert.equal(emptyStdin.exitCode, 2);
      assert.match(emptyStdin.stderr, /empty/i);
    } finally {
      await rm(repo, { recursive: true, force: true });
      await rm(outsideDir, { recursive: true, force: true });
    }
  });
});

describe('install-hook integration tests', () => {
  test('installs executable pre-commit hook, backs up existing hook, and respects core.hooksPath', async () => {
    const repo = await createTempGitRepo();
    try {
      // 1. Fresh install into default .git/hooks
      const firstInstall = await runCliSubprocess(['install-hook', '--dir', repo]);
      assert.equal(firstInstall.exitCode, 0);
      assert.match(firstInstall.stdout, /Installed pre-commit hook/);

      const defaultHookPath = path.join(repo, '.git', 'hooks', 'pre-commit');
      const hookContent = await readFile(defaultHookPath, 'utf8');
      assert.ok(hookContent.startsWith('#!/usr/bin/env sh\n'));
      assert.match(hookContent, /npx --no-install diff-veto check --non-interactive/);
      assert.match(hookContent, /diff-veto check --non-interactive/);

      if (process.platform !== 'win32') {
        const hookStat = await stat(defaultHookPath);
        assert.notEqual(hookStat.mode & 0o111, 0, 'pre-commit hook must be executable');
      }

      // 2. Existing custom pre-commit hook must be backed up without overwriting its content
      const customContent = '#!/usr/bin/env sh\necho "my custom pre-commit"\n';
      await writeFile(defaultHookPath, customContent, 'utf8');

      const secondInstall = await runCliSubprocess(['install-hook', '--dir', repo]);
      assert.equal(secondInstall.exitCode, 0);
      assert.match(secondInstall.stdout, /Backed up existing pre-commit hook/);

      const hookDirEntries = await readdir(path.join(repo, '.git', 'hooks'));
      const backups = hookDirEntries.filter((name) => name.startsWith('pre-commit.bak.'));
      assert.equal(backups.length, 1);
      assert.equal(backups[0].includes(':'), false, 'backup filename must not contain colons');

      const backedUpContent = await readFile(
        path.join(repo, '.git', 'hooks', backups[0]),
        'utf8',
      );
      assert.equal(backedUpContent, customContent);

      // 3. Respects custom git config core.hooksPath
      await git(repo, ['config', 'core.hooksPath', '.githooks']);
      const customHooksInstall = await runCliSubprocess(['install-hook', '--dir', repo]);
      assert.equal(customHooksInstall.exitCode, 0);

      const customHookPath = path.join(repo, '.githooks', 'pre-commit');
      const customInstalledContent = await readFile(customHookPath, 'utf8');
      assert.match(customInstalledContent, /diff-veto check --non-interactive/);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});
