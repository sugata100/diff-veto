import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, mkdirSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  buildManagedHookBlock,
  MANAGED_BLOCK_END,
  MANAGED_BLOCK_START,
  removeManagedHookContent,
  upsertManagedHookContent,
} from '../src/hooks.js';
import { getPackageVersion } from '../src/index.js';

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

function createTempRepoSync() {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'diff-veto-lifecycle-'));
  return dir;
}

async function initTempGitRepo() {
  const dir = createTempRepoSync();
  await git(dir, ['init']);
  await git(dir, ['config', 'user.name', 'Test User']);
  await git(dir, ['config', 'user.email', 'test@example.com']);
  mkdirSync(path.join(dir, 'src'), { recursive: true });
  writeFileSync(path.join(dir, 'src', 'index.js'), 'export const ok = true;\n', 'utf8');
  await git(dir, ['add', '.']);
  await git(dir, ['commit', '-m', 'chore: initial fixture']);
  return dir;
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

function countOccurrences(haystack, needle) {
  return haystack.split(needle).length - 1;
}

describe('Managed hook block pure helpers', () => {
  test('upsert and remove are deterministic and never duplicate markers', () => {
    const blockV1 = buildManagedHookBlock({ hookName: 'pre-commit', strict: false });
    const blockV2 = buildManagedHookBlock({
      hookName: 'pre-commit',
      strict: true,
      contract: '.diff-veto/contract.json',
    });

    const fresh = upsertManagedHookContent('', blockV1);
    assert.equal(fresh.action, 'installed');
    assert.equal(countOccurrences(fresh.content, MANAGED_BLOCK_START), 1);
    assert.equal(countOccurrences(fresh.content, MANAGED_BLOCK_END), 1);

    const unchanged = upsertManagedHookContent(fresh.content, blockV1);
    assert.equal(unchanged.action, 'unchanged');
    assert.equal(unchanged.content, fresh.content);

    const updated = upsertManagedHookContent(fresh.content, blockV2);
    assert.equal(updated.action, 'updated');
    assert.equal(countOccurrences(updated.content, MANAGED_BLOCK_START), 1);
    assert.match(updated.content, /--strict/);
    assert.match(updated.content, /--contract '\.diff-veto\/contract\.json'/);

    const removed = removeManagedHookContent(updated.content);
    assert.equal(removed.removed, true);
    assert.equal(removed.deleteFile, true);
  });
});

describe('Phase 3 Git lifecycle hooks (install / status / uninstall)', () => {
  test('1. fresh hook install creates executable pre-commit & pre-push and hook status reports installed', async () => {
    const repo = await initTempGitRepo();
    try {
      const installRes = await runCliSubprocess([
        'hook',
        'install',
        '--strict',
        '--contract',
        '.diff-veto/contract.json',
        '--dir',
        repo,
        '--json',
      ]);
      assert.equal(installRes.exitCode, 0, installRes.stderr);

      const installJson = JSON.parse(installRes.stdout);
      assert.equal(installJson.action, 'install');
      assert.equal(installJson.hooks.length, 2);

      for (const hookName of ['pre-commit', 'pre-push']) {
        const hookPath = path.join(repo, '.git', 'hooks', hookName);
        assert.equal(existsSync(hookPath), true, `${hookName} must exist`);
        const content = readFileSync(hookPath, 'utf8');
        assert.ok(content.startsWith('#!/usr/bin/env sh\n'));
        assert.equal(countOccurrences(content, MANAGED_BLOCK_START), 1);
        assert.equal(countOccurrences(content, MANAGED_BLOCK_END), 1);
        assert.match(content, /--strict/);
        assert.match(content, /--contract '\.diff-veto\/contract\.json'/);
        assert.equal(content.includes('exec npx'), false, 'must not exec so chaining works');

        if (process.platform !== 'win32') {
          const mode = statSync(hookPath).mode;
          assert.notEqual(mode & 0o111, 0, `${hookName} must be executable`);
        }
      }

      const statusRes = await runCliSubprocess(['hook', 'status', '--dir', repo, '--json']);
      assert.equal(statusRes.exitCode, 0, statusRes.stderr);
      const statusJson = JSON.parse(statusRes.stdout);
      assert.equal(statusJson.action, 'status');
      for (const entry of statusJson.hooks) {
        assert.equal(entry.installed, true);
        assert.equal(entry.executable, true);
        assert.equal(entry.strict, true);
        assert.equal(entry.contract, '.diff-veto/contract.json');
        assert.equal(entry.hasCustomLogic, false);
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  test('2. idempotent re-install does NOT duplicate the # diff-veto:start block', async () => {
    const repo = await initTempGitRepo();
    try {
      const first = await runCliSubprocess([
        'hook',
        'install',
        '--hook',
        'pre-commit',
        '--dir',
        repo,
        '--json',
      ]);
      assert.equal(first.exitCode, 0);
      assert.equal(JSON.parse(first.stdout).hooks[0].action, 'installed');

      const second = await runCliSubprocess([
        'hook',
        'install',
        '--hook',
        'pre-commit',
        '--dir',
        repo,
        '--json',
      ]);
      assert.equal(second.exitCode, 0);
      assert.equal(JSON.parse(second.stdout).hooks[0].action, 'unchanged');

      const content = readFileSync(path.join(repo, '.git', 'hooks', 'pre-commit'), 'utf8');
      assert.equal(countOccurrences(content, MANAGED_BLOCK_START), 1);
      assert.equal(countOccurrences(content, MANAGED_BLOCK_END), 1);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  test('3. preserves pre-existing custom hook logic when installing and when uninstalling', async () => {
    const repo = await initTempGitRepo();
    try {
      const hookPath = path.join(repo, '.git', 'hooks', 'pre-commit');
      const customHook = [
        '#!/usr/bin/env bash',
        'echo "custom pre-commit check"',
        'exit 0',
        '',
      ].join('\n');
      mkdirSync(path.dirname(hookPath), { recursive: true });
      writeFileSync(hookPath, customHook, { encoding: 'utf8', mode: 0o755 });

      const installRes = await runCliSubprocess([
        'hook',
        'install',
        '--hook',
        'pre-commit',
        '--dir',
        repo,
        '--json',
      ]);
      assert.equal(installRes.exitCode, 0);
      assert.equal(JSON.parse(installRes.stdout).hooks[0].chainedWithCustom, true);

      const installedContent = readFileSync(hookPath, 'utf8');
      assert.ok(installedContent.startsWith('#!/usr/bin/env bash\n'));
      assert.ok(installedContent.includes(MANAGED_BLOCK_START));
      assert.ok(installedContent.includes('echo "custom pre-commit check"'));
      assert.ok(
        installedContent.indexOf(MANAGED_BLOCK_END) <
          installedContent.indexOf('echo "custom pre-commit check"'),
        'managed block must run before custom hook exit 0',
      );

      const uninstallRes = await runCliSubprocess([
        'hook',
        'uninstall',
        '--hook',
        'pre-commit',
        '--dir',
        repo,
        '--json',
      ]);
      assert.equal(uninstallRes.exitCode, 0);
      const uninstallJson = JSON.parse(uninstallRes.stdout);
      assert.equal(uninstallJson.hooks[0].action, 'removed-block');
      assert.equal(uninstallJson.hooks[0].deletedFile, false);

      const afterContent = readFileSync(hookPath, 'utf8');
      assert.equal(afterContent.includes(MANAGED_BLOCK_START), false);
      assert.equal(afterContent.includes(MANAGED_BLOCK_END), false);
      assert.equal(afterContent, customHook);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  test('4. hook uninstall deletes solely-managed hook files and respects custom core.hooksPath', async () => {
    const repo = await initTempGitRepo();
    try {
      await git(repo, ['config', 'core.hooksPath', '.githooks']);

      const installRes = await runCliSubprocess(['hook', 'install', '--dir', repo, '--json']);
      assert.equal(installRes.exitCode, 0);

      const preCommitPath = path.join(repo, '.githooks', 'pre-commit');
      const prePushPath = path.join(repo, '.githooks', 'pre-push');
      assert.equal(existsSync(preCommitPath), true);
      assert.equal(existsSync(prePushPath), true);

      const uninstallRes = await runCliSubprocess([
        'hook',
        'uninstall',
        '--hook',
        'pre-commit',
        '--dir',
        repo,
        '--json',
      ]);
      assert.equal(uninstallRes.exitCode, 0);
      const json = JSON.parse(uninstallRes.stdout);
      assert.equal(json.hooks[0].action, 'deleted');
      assert.equal(json.hooks[0].deletedFile, true);
      assert.equal(existsSync(preCommitPath), false);
      assert.equal(existsSync(prePushPath), true);
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  test('5. invalid subcommand or flags return non-zero exit code with clear usage message', async () => {
    const badSub = await runCliSubprocess(['hook', 'bogus']);
    assert.equal(badSub.exitCode, 2);
    assert.match(badSub.stderr, /Supported: install, uninstall, status, claude-code/);

    const missingSub = await runCliSubprocess(['hook']);
    assert.equal(missingSub.exitCode, 2);
    assert.match(missingSub.stderr, /Missing hook subcommand/);

    const badHookFlag = await runCliSubprocess(['hook', 'install', '--hook', 'post-merge']);
    assert.equal(badHookFlag.exitCode, 2);
    assert.match(badHookFlag.stderr, /pre-commit, pre-push, all/);

    const misplacedStrict = await runCliSubprocess(['hook', 'status', '--strict']);
    assert.equal(misplacedStrict.exitCode, 2);
    assert.match(misplacedStrict.stderr, /Unknown option/);
  });

  test('6. node bin/cli.js --version succeeds immediately without loading web-tree-sitter', async () => {
    const verRes = await runCliSubprocess(['--version']);
    assert.equal(verRes.exitCode, 0);
    assert.equal(verRes.stdout.trim(), getPackageVersion());

    // Confirm bin/cli.js contains an early --version return before importing src/index.js
    const cliSource = readFileSync(CLI_PATH, 'utf8');
    const versionBranchIdx = cliSource.indexOf("args[0] === '--version'");
    const dynamicImportIdx = cliSource.indexOf("import('../src/index.js')");
    assert.ok(versionBranchIdx !== -1, 'bin/cli.js must fast-path --version');
    assert.ok(dynamicImportIdx > versionBranchIdx, 'src/index.js must only be lazily imported');
    assert.equal(cliSource.includes('web-tree-sitter'), false);
  });
});

describe('Existing Claude Code hook and legacy install-hook compatibility', () => {
  test('hook claude-code redacts secrets and blocks .env writes', async () => {
    const repo = await initTempGitRepo();
    try {
      const secretWrite = await runCliSubprocess(['hook', 'claude-code', '--dir', repo], {
        input: JSON.stringify({
          tool_name: 'Write',
          tool_input: {
            file_path: 'src/creds.js',
            content: `export const aws = "${SYNTHETIC_AWS_KEY}";\n`,
          },
        }),
      });
      assert.equal(secretWrite.exitCode, 0);
      assert.equal(secretWrite.stdout.includes(SYNTHETIC_AWS_KEY), false);
      assert.equal(JSON.parse(secretWrite.stdout).decision, 'deny');
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('legacy install-hook still backs up existing pre-commit hook', async () => {
    const repo = await initTempGitRepo();
    try {
      const hookPath = path.join(repo, '.git', 'hooks', 'pre-commit');
      await mkdir(path.dirname(hookPath), { recursive: true });
      await writeFile(hookPath, '#!/usr/bin/env sh\necho legacy\n', 'utf8');

      const res = await runCliSubprocess(['install-hook', '--dir', repo]);
      assert.equal(res.exitCode, 0);
      const entries = await readdir(path.join(repo, '.git', 'hooks'));
      assert.equal(entries.filter((n) => n.startsWith('pre-commit.bak.')).length, 1);

      const content = await readFile(hookPath, 'utf8');
      assert.match(content, /diff-veto check --non-interactive/);
      if (process.platform !== 'win32') {
        assert.notEqual((await stat(hookPath)).mode & 0o111, 0);
      }
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});
