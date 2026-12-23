import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { execGit } from '../src/git.js';
import { validateScanTarget } from '../src/sandboxScanner.js';

function makeTempGitRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'diff-veto-git-test-'));
  execFileSync('git', ['init', '-q'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'test@example.com'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Test User'], { cwd: dir });
  fs.writeFileSync(path.join(dir, 'README.md'), 'hello\n');
  execFileSync('git', ['add', 'README.md'], { cwd: dir });
  execFileSync('git', ['commit', '-q', '-m', 'init'], { cwd: dir });
  return dir;
}

test('execGit strips blocked GIT_* env vars including config, index, and proxy overrides', async () => {
  const repo = makeTempGitRepo();
  const prev = {
    GIT_CONFIG: process.env.GIT_CONFIG,
    GIT_CONFIG_GLOBAL: process.env.GIT_CONFIG_GLOBAL,
    GIT_INDEX_FILE: process.env.GIT_INDEX_FILE,
    GIT_PROXY_COMMAND: process.env.GIT_PROXY_COMMAND,
    GIT_SSH_COMMAND: process.env.GIT_SSH_COMMAND,
  };

  process.env.GIT_CONFIG = '/nonexistent/blocked.gitconfig';
  process.env.GIT_CONFIG_GLOBAL = '/nonexistent/blocked-global.gitconfig';
  process.env.GIT_INDEX_FILE = '/nonexistent/blocked-index';
  process.env.GIT_PROXY_COMMAND = '/nonexistent/blocked-proxy.sh';
  process.env.GIT_SSH_COMMAND = '/nonexistent/blocked-ssh.sh';

  try {
    const res = await execGit(['rev-parse', '--show-toplevel'], { cwd: repo });
    const actualTop = fs.realpathSync(res.stdout.trim());
    const expectedTop = fs.realpathSync(repo);
    const normalizePath = (p) => (process.platform === 'win32' ? p.toLowerCase() : p);
    assert.equal(normalizePath(actualTop), normalizePath(expectedTop));
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test('validateScanTarget rejects path traversal outside allowedBaseDir', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'diff-veto-sb-'));
  const base = path.join(root, 'base');
  fs.mkdirSync(base);

  try {
    assert.throws(
      () => validateScanTarget('../outside', { cwd: base, allowedBaseDir: base }),
      (err) => err?.code === 'SANDBOX_PATH_TRAVERSAL',
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
