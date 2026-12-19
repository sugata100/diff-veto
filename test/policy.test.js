import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  CliArgsError,
  createDefaultPolicy,
  evaluatePolicy,
  findMatchingPattern,
  getPackageVersion,
  matchGlob,
  normalizePath,
  parseCliArgs,
  PolicyError,
  runCli,
  validatePolicy,
} from '../src/index.js';
import { parseNumstatZ, parsePorcelainZ } from '../src/git.js';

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

async function createTempDir(prefix = 'diff-veto-test-') {
  return mkdtemp(path.join(os.tmpdir(), prefix));
}

async function createTempGitRepo({ withInitialCommit = true } = {}) {
  const dir = await createTempDir('diff-veto-repo-');
  await git(dir, ['init']);
  await git(dir, ['config', 'user.name', 'Test User']);
  await git(dir, ['config', 'user.email', 'test@example.com']);

  if (withInitialCommit) {
    await writeFile(path.join(dir, 'README.md'), '# Test Repo\n', 'utf8');
    await writeFile(path.join(dir, 'package.json'), '{\n  "name": "fixture"\n}\n', 'utf8');
    await mkdir(path.join(dir, 'src', 'auth'), { recursive: true });
    await writeFile(path.join(dir, 'src', 'index.js'), 'export const ok = true;\n', 'utf8');
    await writeFile(path.join(dir, 'src', 'auth', 'login.js'), 'export function login() {}\n', 'utf8');
    await git(dir, ['add', '.']);
    await git(dir, ['commit', '-m', 'chore: initial commit']);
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

describe('src/glob.js', () => {
  test('normalizes Windows and POSIX paths', () => {
    assert.equal(normalizePath('apps\\api\\.env.local'), 'apps/api/.env.local');
    assert.equal(normalizePath('./src//auth///login.js'), 'src/auth/login.js');
    assert.equal(normalizePath('/.github/workflows/ci.yml'), '.github/workflows/ci.yml');
  });

  test('matches single wildcard *, globstar **, and ?', () => {
    assert.equal(matchGlob('.env', '.env'), true);
    assert.equal(matchGlob('.env.local', '.env'), false);
    assert.equal(matchGlob('.env.local', '.env.*'), true);
    assert.equal(matchGlob('apps/.env.local', '.env.*'), false);

    assert.equal(matchGlob('.env', '**/.env*'), true);
    assert.equal(matchGlob('.env.production', '**/.env*'), true);
    assert.equal(matchGlob('apps/api/.env', '**/.env*'), true);
    assert.equal(matchGlob('apps\\api\\.env.local', '**/.env*'), true);
    assert.equal(matchGlob('apps/api/my.env', '**/.env*'), false);

    assert.equal(matchGlob('migrations/001_init.sql', 'migrations/**'), true);
    assert.equal(matchGlob('migrations/sub/002.sql', 'migrations/**'), true);
    assert.equal(matchGlob('migrations-old/001.sql', 'migrations/**'), false);

    assert.equal(matchGlob('.github/workflows/ci.yml', '.github/workflows/**'), true);

    assert.equal(matchGlob('auth/login.js', '**/auth/**'), true);
    assert.equal(matchGlob('src/auth/login.js', '**/auth/**'), true);
    assert.equal(matchGlob('src/auth/oauth/google.js', '**/auth/**'), true);
    assert.equal(matchGlob('src/author/bio.js', '**/auth/**'), false);

    assert.equal(matchGlob('package.json', '**/package.json'), true);
    assert.equal(matchGlob('apps/api/package.json', '**/package.json'), true);
    assert.equal(matchGlob('src/index.js', 'src/**/*.js'), true);
    assert.equal(matchGlob('src/a/b/index.js', 'src/**/*.js'), true);
    assert.equal(matchGlob('src/a.js', 'src/?.js'), true);
    assert.equal(matchGlob('src/ab.js', 'src/?.js'), false);
  });

  test('escapes regex metacharacters and handles repeated **/**', () => {
    assert.equal(matchGlob('src/routes/[id]+(1).js', 'src/routes/[id]+(1).js'), true);
    assert.equal(matchGlob('src/routes/i+(1).js', 'src/routes/[id]+(1).js'), false);
    assert.equal(matchGlob('a/b/c/file.ts', 'a/**/**/file.ts'), true);
    assert.equal(
      findMatchingPattern('src/payments/stripe.js', ['**/package.json', '**/payments/**']),
      '**/payments/**',
    );
  });
});

describe('src/git.js parsers', () => {
  test('parses porcelain v1 -z output including renames and untracked files', () => {
    const raw = 'M  src/a.js\0 M src/b.js\0?? apps/api/.env\0R  new/file.js\0old/file.js\0';
    const entries = parsePorcelainZ(raw);
    assert.equal(entries.length, 4);
    assert.deepEqual(entries[0], {
      path: 'src/a.js',
      origPath: null,
      indexStatus: 'M',
      worktreeStatus: ' ',
      staged: true,
      unstaged: false,
      untracked: false,
    });
    assert.deepEqual(entries[2], {
      path: 'apps/api/.env',
      origPath: null,
      indexStatus: '?',
      worktreeStatus: '?',
      staged: false,
      unstaged: false,
      untracked: true,
    });
    assert.deepEqual(entries[3], {
      path: 'new/file.js',
      origPath: 'old/file.js',
      indexStatus: 'R',
      worktreeStatus: ' ',
      staged: true,
      unstaged: false,
      untracked: false,
    });
  });

  test('parses diff --numstat -z output including binaries and renames', () => {
    const raw = '12\t4\tsrc/index.js\0-\t-\tassets/logo.png\u00003\t1\t\0old/name.js\0new/name.js\0';
    const entries = parseNumstatZ(raw);
    assert.equal(entries.length, 3);
    assert.deepEqual(entries[0], {
      path: 'src/index.js',
      origPath: null,
      added: 12,
      deleted: 4,
      binary: false,
    });
    assert.deepEqual(entries[1], {
      path: 'assets/logo.png',
      origPath: null,
      added: 0,
      deleted: 0,
      binary: true,
    });
    assert.deepEqual(entries[2], {
      path: 'new/name.js',
      origPath: 'old/name.js',
      added: 3,
      deleted: 1,
      binary: false,
    });
  });
});

describe('src/policy.js unit tests', () => {
  test('creates exact default policy with allow list and monorepo requireApproval patterns', () => {
    const def = createDefaultPolicy();
    assert.deepEqual(def, {
      allow: [
        '.env.example',
        '.env.sample',
        '.env.template',
        '**/.env.example',
        '**/.env.sample',
        '**/.env.template',
      ],
      deny: ['.env', '.env.*', '**/.env*', 'migrations/**', '.github/workflows/**'],
      requireApproval: [
        '**/package.json',
        '**/package-lock.json',
        '**/Dockerfile',
        '**/auth/**',
        '**/payments/**',
      ],
      limits: {
        maxFilesChanged: 15,
        maxLinesChanged: 500,
        maxLinesDeleted: 200,
      },
      disabledRules: [],
    });

    const partial = validatePolicy({ limits: { maxFilesChanged: 3 } });
    assert.equal(partial.limits.maxFilesChanged, 3);
    assert.equal(partial.limits.maxLinesChanged, 500);
    assert.deepEqual(partial.allow, def.allow);
    assert.deepEqual(partial.deny, def.deny);
  });

  test('rejects invalid policy shapes and values', () => {
    assert.throws(() => validatePolicy(null), PolicyError);
    assert.throws(() => validatePolicy([]), PolicyError);
    assert.throws(() => validatePolicy({ unknownKey: [] }), PolicyError);
    assert.throws(() => validatePolicy({ allow: '.env.example' }), PolicyError);
    assert.throws(() => validatePolicy({ deny: '.env' }), PolicyError);
    assert.throws(() => validatePolicy({ deny: [''] }), PolicyError);
    assert.throws(() => validatePolicy({ limits: { maxFilesChanged: -1 } }), PolicyError);
    assert.throws(() => validatePolicy({ limits: { maxLinesChanged: 1.5 } }), PolicyError);
    assert.throws(() => validatePolicy({ limits: { maxLineChanged: 100 } }), PolicyError);
  });

  test('evaluates LOW, MEDIUM, HIGH, BLOCKED, allow overrides, strict mode, and disabledRules', () => {
    const policy = createDefaultPolicy();

    const baseChanges = (files, totalsOverrides = {}) => {
      const linesAdded = files.reduce((sum, f) => sum + (f.added || 0), 0);
      const linesDeleted = files.reduce((sum, f) => sum + (f.deleted || 0), 0);
      return {
        repoRoot: '/tmp/repo',
        files: files.map((f) => ({
          origPath: null,
          indexStatus: 'M',
          worktreeStatus: ' ',
          staged: true,
          unstaged: false,
          untracked: false,
          added: 1,
          deleted: 0,
          binary: false,
          ...f,
        })),
        totals: {
          filesChanged: files.length,
          stagedFiles: files.length,
          unstagedFiles: 0,
          untrackedFiles: 0,
          linesAdded,
          linesDeleted,
          linesChanged: linesAdded + linesDeleted,
          ...totalsOverrides,
        },
      };
    };

    const low = evaluatePolicy(baseChanges([{ path: 'src/util.js', added: 10, deleted: 5 }]), policy);
    assert.equal(low.risk, 'LOW');
    assert.equal(low.allowed, true);
    assert.equal(low.exitCode, 0);

    const allowedTemplate = evaluatePolicy(
      baseChanges([{ path: '.env.example', added: 2 }, { path: 'apps/api/.env.sample', added: 2 }]),
      policy,
    );
    assert.equal(allowedTemplate.risk, 'LOW');
    assert.equal(allowedTemplate.exitCode, 0);

    const monorepoPkg = evaluatePolicy(
      baseChanges([{ path: 'apps/api/package.json', added: 1 }]),
      policy,
    );
    assert.equal(monorepoPkg.risk, 'HIGH');
    assert.equal(monorepoPkg.findings[0].pattern, '**/package.json');

    const exactLimit = evaluatePolicy(
      baseChanges(
        Array.from({ length: 15 }, (_, idx) => ({ path: `src/f${idx}.js`, added: 20, deleted: 10 })),
        { filesChanged: 15, linesAdded: 300, linesDeleted: 200, linesChanged: 500 },
      ),
      policy,
    );
    assert.equal(exactLimit.risk, 'LOW');

    const overFiles = evaluatePolicy(
      baseChanges(Array.from({ length: 16 }, (_, idx) => ({ path: `src/f${idx}.js` }))),
      policy,
    );
    assert.equal(overFiles.risk, 'HIGH');
    assert.equal(overFiles.exitCode, 1);
    assert.equal(overFiles.findings[0].ruleId, 'limit.max-files-changed');

    const overLines = evaluatePolicy(
      baseChanges([{ path: 'src/big.js', added: 501, deleted: 0 }]),
      policy,
    );
    assert.equal(overLines.risk, 'HIGH');
    assert.equal(overLines.findings[0].ruleId, 'limit.max-lines-changed');

    const overDeleted = evaluatePolicy(
      baseChanges([{ path: 'src/trim.js', added: 0, deleted: 201 }]),
      policy,
    );
    assert.equal(overDeleted.risk, 'HIGH');
    assert.equal(overDeleted.findings[0].ruleId, 'limit.max-lines-deleted');

    const mediumFinding = [
      {
        ruleId: 'shortcut-empty-catch',
        severity: 'MEDIUM',
        category: 'diff',
        file: 'src/util.js',
        line: 3,
        pattern: null,
        message: 'Empty catch block added in diff',
        snippet: 'catch {}',
      },
    ];
    const mediumNonStrict = evaluatePolicy(
      baseChanges([{ path: 'src/util.js' }]),
      policy,
      { diffFindings: mediumFinding, strict: false },
    );
    assert.equal(mediumNonStrict.risk, 'MEDIUM');
    assert.equal(mediumNonStrict.allowed, true);
    assert.equal(mediumNonStrict.exitCode, 0);

    const mediumStrict = evaluatePolicy(
      baseChanges([{ path: 'src/util.js' }]),
      policy,
      { diffFindings: mediumFinding, strict: true },
    );
    assert.equal(mediumStrict.risk, 'MEDIUM');
    assert.equal(mediumStrict.allowed, false);
    assert.equal(mediumStrict.exitCode, 1);

    const blockedAndHigh = evaluatePolicy(
      baseChanges([
        { path: 'package.json', added: 1, deleted: 1 },
        { path: 'apps/api/.env.local', added: 2, deleted: 0 },
      ]),
      policy,
    );
    assert.equal(blockedAndHigh.risk, 'BLOCKED');
    assert.equal(blockedAndHigh.allowed, false);
    assert.equal(blockedAndHigh.exitCode, 1);
    assert.equal(blockedAndHigh.summary.blockedCount, 1);
    assert.equal(blockedAndHigh.summary.highCount, 1);

    const disabledLimit = evaluatePolicy(
      baseChanges([{ path: 'src/big.js', added: 600, deleted: 0 }]),
      { ...policy, disabledRules: ['limit.max-lines-changed'] },
    );
    assert.equal(disabledLimit.risk, 'LOW');
  });
});

describe('src/args.js unit tests', () => {
  test('parses valid commands and flags including --strict', () => {
    assert.equal(parseCliArgs([]).help, true);
    assert.equal(parseCliArgs(['--help']).help, true);
    assert.equal(parseCliArgs(['--version']).version, true);

    assert.deepEqual(parseCliArgs(['init', '--dir', './repo', '--force']), {
      command: 'init',
      help: false,
      version: false,
      options: { dir: './repo', force: true },
    });

    assert.deepEqual(
      parseCliArgs(['check', '--dir=./repo', '--policy', 'custom.json', '--json', '--strict']),
      {
        command: 'check',
        help: false,
        version: false,
        options: {
          dir: './repo',
          policy: 'custom.json',
          contract: null,
          json: true,
          strict: true,
        },
      },
    );
  });

  test('rejects bad commands, unknown flags, and missing flag values', () => {
    assert.throws(() => parseCliArgs(['bogus']), CliArgsError);
    assert.throws(() => parseCliArgs(['--bogus']), CliArgsError);
    assert.throws(() => parseCliArgs(['init', '--json']), CliArgsError);
    assert.throws(() => parseCliArgs(['init', '--strict']), CliArgsError);
    assert.throws(() => parseCliArgs(['check', '--force']), CliArgsError);
    assert.throws(() => parseCliArgs(['check', '--dir']), CliArgsError);
    assert.throws(() => parseCliArgs(['check', '--policy=']), CliArgsError);
    assert.throws(() => parseCliArgs(['check', '--json=true']), CliArgsError);
    assert.throws(() => parseCliArgs(['check', '--strict=true']), CliArgsError);
    assert.throws(() => parseCliArgs(['check', 'extra']), CliArgsError);
  });
});

describe('Git repository integration tests', () => {
  test('init creates diff-veto.json, refuses overwrite without --force, overwrites with --force', async () => {
    const repo = await createTempGitRepo();
    try {
      const first = await invokeCli(['init', '--dir', repo]);
      assert.equal(first.exitCode, 0);
      assert.match(first.stdout, /Created policy file/);

      const policyPath = path.join(repo, 'diff-veto.json');
      const written = JSON.parse(await readFile(policyPath, 'utf8'));
      assert.deepEqual(written, createDefaultPolicy());

      await writeFile(policyPath, JSON.stringify({ ...written, limits: { maxFilesChanged: 2 } }, null, 2));

      const second = await invokeCli(['init', '--dir', repo]);
      assert.equal(second.exitCode, 2);
      assert.match(second.stderr, /already exists/i);

      const preserved = JSON.parse(await readFile(policyPath, 'utf8'));
      assert.equal(preserved.limits.maxFilesChanged, 2);

      const forced = await invokeCli(['init', '--dir', repo, '--force']);
      assert.equal(forced.exitCode, 0);
      assert.match(forced.stdout, /Overwrote policy file/);

      const reset = JSON.parse(await readFile(policyPath, 'utf8'));
      assert.equal(reset.limits.maxFilesChanged, 15);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('clean repo and small safe edits return LOW (exit 0)', async () => {
    const repo = await createTempGitRepo();
    try {
      const clean = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(clean.exitCode, 0);
      const cleanJson = JSON.parse(clean.stdout);
      assert.equal(cleanJson.risk, 'LOW');
      assert.equal(cleanJson.allowed, true);
      assert.equal(cleanJson.summary.filesChanged, 0);
      assert.equal(cleanJson.policySource, 'default');

      await writeFile(path.join(repo, 'src', 'index.js'), 'export const ok = true;\nexport const v = 2;\n');
      const safeEdit = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(safeEdit.exitCode, 0);
      const editJson = JSON.parse(safeEdit.stdout);
      assert.equal(editJson.risk, 'LOW');
      assert.equal(editJson.summary.filesChanged, 1);
      assert.equal(editJson.summary.linesAdded, 1);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('detects BLOCKED on untracked nested .env and staged migrations', async () => {
    const repo = await createTempGitRepo();
    try {
      await invokeCli(['init', '--dir', repo]);

      await mkdir(path.join(repo, 'apps', 'api'), { recursive: true });
      await writeFile(path.join(repo, 'apps', 'api', '.env.local'), 'SECRET=123\n');

      await mkdir(path.join(repo, 'migrations'), { recursive: true });
      await writeFile(path.join(repo, 'migrations', '001_init.sql'), 'CREATE TABLE t (id INT);\n');
      await git(repo, ['add', 'migrations/001_init.sql']);

      const res = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(res.exitCode, 1);
      const report = JSON.parse(res.stdout);
      assert.equal(report.risk, 'BLOCKED');
      assert.equal(report.policySource, 'file');
      assert.equal(report.summary.blockedCount, 2);

      const deniedFiles = report.findings
        .filter((f) => f.ruleId === 'path.deny')
        .map((f) => f.file)
        .sort();
      assert.deepEqual(deniedFiles, ['apps/api/.env.local', 'migrations/001_init.sql']);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('detects HIGH on requireApproval paths, renames, and exceeded line limits', async () => {
    const repo = await createTempGitRepo();
    try {
      await writeFile(path.join(repo, 'src', 'auth', 'login.js'), 'export function login() { return 1; }\n');
      await git(repo, ['mv', 'package.json', 'package.backup.json']);

      const res = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(res.exitCode, 1);
      const report = JSON.parse(res.stdout);
      assert.equal(report.risk, 'HIGH');
      assert.equal(report.summary.highCount, 2);
      assert.ok(report.findings.some((f) => f.file === 'src/auth/login.js' && f.pattern === '**/auth/**'));
      assert.ok(
        report.findings.some(
          (f) => f.file === 'package.backup.json' && f.pattern === '**/package.json',
        ),
      );

      const bigLines = Array.from({ length: 510 }, (_, idx) => `line ${idx + 1}`).join('\n') + '\n';
      await writeFile(path.join(repo, 'src', 'generated.txt'), bigLines, 'utf8');

      const limitRes = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(limitRes.exitCode, 1);
      const limitReport = JSON.parse(limitRes.stdout);
      assert.ok(limitReport.findings.some((f) => f.ruleId === 'limit.max-lines-changed'));
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('supports subdirectory --dir, custom --policy, and unborn HEAD repos', async () => {
    const repo = await createTempGitRepo();
    const unbornRepo = await createTempGitRepo({ withInitialCommit: false });
    const policyDir = await createTempDir('diff-veto-policy-');

    try {
      const customPolicyPath = path.join(policyDir, 'strict.json');
      await writeFile(
        customPolicyPath,
        JSON.stringify({ deny: ['src/**'], requireApproval: [], limits: { maxFilesChanged: 5 } }, null, 2),
      );

      await writeFile(path.join(repo, 'src', 'index.js'), 'export const ok = false;\n');

      const subDirRes = await invokeCli(
        ['check', '--dir', path.join(repo, 'src'), '--policy', customPolicyPath, '--json'],
        repo,
      );
      assert.equal(subDirRes.exitCode, 1);
      const report = JSON.parse(subDirRes.stdout);
      assert.equal(report.risk, 'BLOCKED');
      assert.equal(await realpath(report.repoRoot), await realpath(repo));

      await writeFile(path.join(unbornRepo, 'Dockerfile'), 'FROM node:20\n');
      await git(unbornRepo, ['add', 'Dockerfile']);

      const unbornRes = await invokeCli(['check', '--dir', unbornRepo, '--json']);
      assert.equal(unbornRes.exitCode, 1);
      const unbornReport = JSON.parse(unbornRes.stdout);
      assert.equal(unbornReport.risk, 'HIGH');
      assert.equal(unbornReport.summary.linesAdded, 1);
    } finally {
      await rm(repo, { recursive: true, force: true });
      await rm(unbornRepo, { recursive: true, force: true });
      await rm(policyDir, { recursive: true, force: true });
    }
  });

  test('returns exit code 2 on non-Git directory, invalid JSON, and invalid schema', async () => {
    const nonGitDir = await createTempDir('diff-veto-nongit-');
    const repo = await createTempGitRepo();

    try {
      const nonGitRes = await invokeCli(['check', '--dir', nonGitDir]);
      assert.equal(nonGitRes.exitCode, 2);
      assert.match(nonGitRes.stderr, /not a Git repository/i);

      await writeFile(path.join(repo, 'diff-veto.json'), '{ invalid json');
      const badJsonRes = await invokeCli(['check', '--dir', repo]);
      assert.equal(badJsonRes.exitCode, 2);
      assert.match(badJsonRes.stderr, /Invalid JSON/i);

      await writeFile(path.join(repo, 'diff-veto.json'), JSON.stringify({ limits: { maxFilesChanged: -5 } }));
      const badSchemaRes = await invokeCli(['check', '--dir', repo]);
      assert.equal(badSchemaRes.exitCode, 2);
      assert.match(badSchemaRes.stderr, /non-negative integer/i);
    } finally {
      await rm(nonGitDir, { recursive: true, force: true });
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('executes bin/cli.js end-to-end via node subprocess', async () => {
    const repo = await createTempGitRepo();
    try {
      const ver = await execFileAsync(process.execPath, [CLI_PATH, '--version'], {
        encoding: 'utf8',
        windowsHide: true,
      });
      assert.equal(ver.stdout.trim(), getPackageVersion());

      const help = await execFileAsync(process.execPath, [CLI_PATH, '--help'], {
        encoding: 'utf8',
        windowsHide: true,
      });
      assert.match(help.stdout, /diff-veto check/);
      assert.match(help.stdout, /--strict/);

      const checkOk = await execFileAsync(
        process.execPath,
        [CLI_PATH, 'check', '--dir', repo, '--json'],
        { encoding: 'utf8', windowsHide: true },
      );
      assert.equal(JSON.parse(checkOk.stdout).risk, 'LOW');

      await assert.rejects(
        execFileAsync(process.execPath, [CLI_PATH, '--unknown-flag'], {
          encoding: 'utf8',
          windowsHide: true,
        }),
        (err) => err.code === 2,
      );
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });
});
