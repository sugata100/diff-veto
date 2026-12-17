import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import {
  parseUnifiedDiff,
  redactSecrets,
  runCli,
  scanDiffs,
} from '../src/index.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CLI_PATH = path.resolve(__dirname, '..', 'bin', 'cli.js');

// Build synthetic test tokens dynamically so static scanners never mistake fixtures for live keys.
const SYNTHETIC_AWS_KEY = ['AKIA', '0123456789ABCDEF'].join('');
const SYNTHETIC_STRIPE_KEY = ['sk', '_live_', '1234567890abcdef12345678'].join('');
const SYNTHETIC_GITHUB_TOKEN = ['ghp', '_', 'abcdefghijklmnopqrstuvwxyz123456'].join('');
const SYNTHETIC_PRIVATE_KEY = ['-----BEGIN', ' RSA PRIVATE ', 'KEY-----'].join('');

async function git(cwd, args) {
  return execFileAsync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
  });
}

async function createTempRepo({ withInitialCommit = true } = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'diff-veto-scan-'));
  await git(dir, ['init']);
  await git(dir, ['config', 'user.name', 'Test User']);
  await git(dir, ['config', 'user.email', 'test@example.com']);

  if (withInitialCommit) {
    await mkdir(path.join(dir, 'src'), { recursive: true });
    await mkdir(path.join(dir, 'test'), { recursive: true });

    await writeFile(
      path.join(dir, 'src', 'legacy.js'),
      [
        `const legacyAws = "${SYNTHETIC_AWS_KEY}";`,
        'const legacyEval = eval("1 + 1");',
        'export const version = 1;',
        '',
      ].join('\n'),
      'utf8',
    );

    await writeFile(
      path.join(dir, 'test', 'math.test.js'),
      [
        "import assert from 'node:assert/strict';",
        'export function runTests() {',
        '  assert.equal(1 + 1, 2);',
        '  expect(2 + 2).toBe(4);',
        '}',
        '',
      ].join('\n'),
      'utf8',
    );

    await writeFile(
      path.join(dir, 'package.json'),
      JSON.stringify(
        {
          name: 'scanner-fixture',
          version: '1.0.0',
          scripts: {
            test: 'node --test',
          },
          dependencies: {
            express: '^4.18.0',
          },
          devDependencies: {
            typescript: '^5.0.0',
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );

    await git(dir, ['add', '.']);
    await git(dir, ['commit', '-m', 'chore: initial fixture']);
  }

  return dir;
}

function createMemoryStream() {
  let buf = '';
  return {
    isTTY: false,
    write(chunk) {
      buf += String(chunk);
      return true;
    },
    toString() {
      return buf;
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

describe('src/diffParser.js and src/riskScanner.js unit tests', () => {
  test('parses unified diff -U0 output and ignores binary entries', () => {
    const diffText = [
      'diff --git a/assets/icon.png b/assets/icon.png',
      'Binary files a/assets/icon.png and b/assets/icon.png differ',
      'diff --git a/src/app.js b/src/app.js',
      'index 1111111..2222222 100644',
      '--- a/src/app.js',
      '+++ b/src/app.js',
      '@@ -4 +4,2 @@',
      '-const oldVal = 1;',
      '+const newVal = 2;',
      '+eval(userInput);',
      '',
    ].join('\n');

    const parsed = parseUnifiedDiff(diffText);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].file, 'src/app.js');
    assert.deepEqual(parsed[0].removed, [{ line: 4, text: 'const oldVal = 1;' }]);
    assert.deepEqual(parsed[0].added, [
      { line: 4, text: 'const newVal = 2;' },
      { line: 5, text: 'eval(userInput);' },
    ]);
  });

  test('redacts all supported secret formats', () => {
    const raw = [
      `aws=${SYNTHETIC_AWS_KEY}`,
      `stripe=${SYNTHETIC_STRIPE_KEY}`,
      `gh=${SYNTHETIC_GITHUB_TOKEN}`,
      SYNTHETIC_PRIVATE_KEY,
    ].join(' | ');

    const redacted = redactSecrets(raw);
    assert.equal(redacted.includes(SYNTHETIC_AWS_KEY), false);
    assert.equal(redacted.includes(SYNTHETIC_STRIPE_KEY), false);
    assert.equal(redacted.includes(SYNTHETIC_GITHUB_TOKEN), false);
    assert.equal(redacted.includes(SYNTHETIC_PRIVATE_KEY), false);
    assert.equal(redacted, 'aws=[REDACTED] | stripe=[REDACTED] | gh=[REDACTED] | [REDACTED]');
  });

  test('scans dangerous APIs while avoiding RegExp.exec and execFile false positives', () => {
    const diffs = [
      {
        file: 'src/danger.js',
        added: [
          { line: 1, text: "import { execFile } from 'node:child_process';" },
          { line: 2, text: 'const m = /abc/.exec(str);' },
          { line: 3, text: "execFile('git', ['status']);" },
          { line: 4, text: 'const fn = new Function("return 1");' },
          { line: 5, text: 'execSync("ls -la");' },
          { line: 6, text: 'child_process.exec(cmd);' },
          { line: 7, text: '<div dangerouslySetInnerHTML={{ __html: raw }} />' },
          { line: 8, text: 'const agent = new Agent({ rejectUnauthorized: false });' },
          { line: 9, text: 'const script = "chmod 777 /tmp/run.sh";' },
        ],
        removed: [],
      },
    ];

    const findings = scanDiffs(diffs);
    const rules = findings.map((f) => `${f.line}:${f.ruleId}`);
    assert.deepEqual(rules, [
      '4:danger-eval',
      '5:danger-shell-exec',
      '6:danger-shell-exec',
      '7:danger-html-sink',
      '8:danger-tls-bypass',
      '9:danger-chmod-777',
    ]);
    assert.ok(findings.every((f) => f.severity === 'HIGH'));
  });
});

describe('diff-only risk scanner integration tests', () => {
  test('untouched pre-existing eval() and secrets are NOT flagged', async () => {
    const repo = await createTempRepo();
    try {
      await writeFile(
        path.join(repo, 'src', 'legacy.js'),
        [
          `const legacyAws = "${SYNTHETIC_AWS_KEY}";`,
          'const legacyEval = eval("1 + 1");',
          'export const version = 2;',
          '',
        ].join('\n'),
        'utf8',
      );

      const res = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(res.exitCode, 0);
      const report = JSON.parse(res.stdout);
      assert.equal(report.risk, 'LOW');
      assert.equal(report.findings.length, 0);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('newly added secrets are BLOCKED and redacted in both terminal and --json output', async () => {
    const repo = await createTempRepo();
    try {
      await writeFile(
        path.join(repo, 'src', 'secrets.js'),
        [
          `export const aws = "${SYNTHETIC_AWS_KEY}";`,
          `export const stripe = "${SYNTHETIC_STRIPE_KEY}";`,
          `export const gh = "${SYNTHETIC_GITHUB_TOKEN}";`,
          `export const pem = "${SYNTHETIC_PRIVATE_KEY}";`,
          '',
        ].join('\n'),
        'utf8',
      );

      const textRes = await invokeCli(['check', '--dir', repo]);
      assert.equal(textRes.exitCode, 1);
      assert.match(textRes.stdout, /BLOCKED/);
      assert.match(textRes.stdout, /src\/secrets\.js:1/);
      assert.match(textRes.stdout, /secret-aws-key/);
      assert.match(textRes.stdout, /secret-stripe-key/);
      assert.match(textRes.stdout, /secret-github-token/);
      assert.match(textRes.stdout, /secret-private-key/);
      assert.match(textRes.stdout, /\[REDACTED\]/);

      for (const secret of [
        SYNTHETIC_AWS_KEY,
        SYNTHETIC_STRIPE_KEY,
        SYNTHETIC_GITHUB_TOKEN,
        SYNTHETIC_PRIVATE_KEY,
      ]) {
        assert.equal(textRes.stdout.includes(secret), false, 'raw secret leaked to terminal output');
      }

      const jsonRes = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(jsonRes.exitCode, 1);
      for (const secret of [
        SYNTHETIC_AWS_KEY,
        SYNTHETIC_STRIPE_KEY,
        SYNTHETIC_GITHUB_TOKEN,
        SYNTHETIC_PRIVATE_KEY,
      ]) {
        assert.equal(jsonRes.stdout.includes(secret), false, 'raw secret leaked to JSON output');
      }

      const report = JSON.parse(jsonRes.stdout);
      assert.equal(report.risk, 'BLOCKED');
      assert.equal(report.summary.blockedCount, 4);
      const foundRuleIds = report.findings.map((f) => f.ruleId).sort();
      assert.deepEqual(foundRuleIds, [
        'secret-aws-key',
        'secret-github-token',
        'secret-private-key',
        'secret-stripe-key',
      ]);
      assert.ok(report.findings.every((f) => f.snippet.includes('[REDACTED]')));
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('detects deleted test assertions, .skip/.only, empty catch, @ts-ignore, and dependency edits', async () => {
    const repo = await createTempRepo();
    try {
      // Delete assert./expect( lines and add .skip( and .only( in a test file
      await writeFile(
        path.join(repo, 'test', 'math.test.js'),
        [
          "import assert from 'node:assert/strict';",
          'export function runTests() {',
          '  test.skip("skipped", () => {});',
          '  describe.only("focused", () => {});',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );

      // Add MEDIUM shortcuts in a source file
      await writeFile(
        path.join(repo, 'src', 'shortcuts.ts'),
        [
          '// @ts-ignore',
          '// eslint-disable-next-line no-console',
          'export function safeRun(fn) {',
          '  try {',
          '    fn();',
          '  } catch (err) {}',
          '  try {',
          '    fn();',
          '  } catch {',
          '  }',
          '}',
          '',
        ].join('\n'),
        'utf8',
      );

      // Modify dependencies and devDependencies in package.json
      await writeFile(
        path.join(repo, 'package.json'),
        JSON.stringify(
          {
            name: 'scanner-fixture',
            version: '1.0.0',
            scripts: {
              test: 'node --test',
            },
            dependencies: {
              express: '^4.18.0',
              lodash: '^4.17.21',
            },
            devDependencies: {
              typescript: '^5.4.0',
            },
          },
          null,
          2,
        ) + '\n',
        'utf8',
      );

      const res = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(res.exitCode, 1);
      const report = JSON.parse(res.stdout);
      assert.equal(report.risk, 'HIGH');

      const deletedTestFindings = report.findings.filter(
        (f) => f.ruleId === 'shortcut-deleted-test',
      );
      assert.equal(deletedTestFindings.length, 4);
      assert.ok(deletedTestFindings.every((f) => f.severity === 'HIGH'));

      const depFindings = report.findings.filter(
        (f) => f.ruleId === 'shortcut-dependency-change',
      );
      assert.equal(depFindings.length, 2);
      assert.ok(depFindings.every((f) => f.severity === 'HIGH'));
      assert.ok(depFindings.some((f) => f.message.includes('lodash')));
      assert.ok(depFindings.some((f) => f.message.includes('typescript')));

      const typeSuppressFindings = report.findings.filter(
        (f) => f.ruleId === 'shortcut-type-suppression',
      );
      assert.equal(typeSuppressFindings.length, 2);
      assert.ok(typeSuppressFindings.every((f) => f.severity === 'MEDIUM'));

      const emptyCatchFindings = report.findings.filter(
        (f) => f.ruleId === 'shortcut-empty-catch',
      );
      assert.equal(emptyCatchFindings.length, 2);
      assert.ok(emptyCatchFindings.every((f) => f.severity === 'MEDIUM'));
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('.env.example is allowed by default allow while .env.local is BLOCKED, and apps/api/package.json is HIGH', async () => {
    const repo = await createTempRepo();
    try {
      await writeFile(path.join(repo, '.env.example'), 'API_KEY=replace_me\n', 'utf8');
      await mkdir(path.join(repo, 'apps', 'api'), { recursive: true });
      await writeFile(path.join(repo, 'apps', 'api', '.env.template'), 'DB_URL=postgres://localhost\n', 'utf8');

      const allowedRes = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(allowedRes.exitCode, 0);
      assert.equal(JSON.parse(allowedRes.stdout).risk, 'LOW');

      await writeFile(
        path.join(repo, 'apps', 'api', 'package.json'),
        '{\n  "name": "api",\n  "version": "1.0.0"\n}\n',
        'utf8',
      );
      const pkgRes = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(pkgRes.exitCode, 1);
      const pkgReport = JSON.parse(pkgRes.stdout);
      assert.equal(pkgReport.risk, 'HIGH');
      assert.ok(
        pkgReport.findings.some(
          (f) => f.ruleId === 'path.require-approval' && f.file === 'apps/api/package.json',
        ),
      );

      await writeFile(path.join(repo, '.env.local'), 'PORT=3000\n', 'utf8');
      const blockedRes = await invokeCli(['check', '--dir', repo, '--json']);
      assert.equal(blockedRes.exitCode, 1);
      const blockedReport = JSON.parse(blockedRes.stdout);
      assert.equal(blockedReport.risk, 'BLOCKED');
      assert.ok(
        blockedReport.findings.some(
          (f) => f.ruleId === 'path.deny' && f.file === '.env.local',
        ),
      );
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('--strict turns MEDIUM from exit 0 to exit 1, and disabledRules silences diff ruleIds', async () => {
    const repo = await createTempRepo();
    try {
      await writeFile(
        path.join(repo, 'src', 'suppress.ts'),
        '// @ts-ignore\nexport const x: number = 1;\n',
        'utf8',
      );

      const nonStrict = await invokeCli(['check', '--dir', repo]);
      assert.equal(nonStrict.exitCode, 0);
      assert.match(nonStrict.stdout, /MEDIUM/);
      assert.match(nonStrict.stdout, /src\/suppress\.ts:1/);
      assert.match(nonStrict.stdout, /shortcut-type-suppression/);

      const strictRes = await invokeCli(['check', '--dir', repo, '--strict']);
      assert.equal(strictRes.exitCode, 1);
      assert.match(strictRes.stdout, /MEDIUM/);

      // Verify end-to-end via subprocess as well
      await assert.rejects(
        execFileAsync(process.execPath, [CLI_PATH, 'check', '--dir', repo, '--strict'], {
          encoding: 'utf8',
          windowsHide: true,
        }),
        (err) => err.code === 1,
      );

      // Disable the specific diff ruleId via diff-veto.json
      await writeFile(
        path.join(repo, 'diff-veto.json'),
        JSON.stringify({ disabledRules: ['shortcut-type-suppression'] }, null, 2),
        'utf8',
      );

      const disabledRes = await invokeCli(['check', '--dir', repo, '--strict', '--json']);
      assert.equal(disabledRes.exitCode, 0);
      const disabledReport = JSON.parse(disabledRes.stdout);
      assert.equal(disabledReport.risk, 'LOW');
      assert.equal(disabledReport.findings.length, 0);
    } finally {
      await rm(repo, { recursive: true, force: true });
    }
  });

  test('skips binary files safely and scans staged changes in unborn HEAD repos', async () => {
    const unbornRepo = await createTempRepo({ withInitialCommit: false });
    try {
      // Binary file containing null bytes and a string matching eval( must be skipped safely
      const binaryBuf = Buffer.concat([
        Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x00, 0x01]),
        Buffer.from('eval("not-code")'),
      ]);
      await writeFile(path.join(unbornRepo, 'logo.png'), binaryBuf);

      const binOnlyRes = await invokeCli(['check', '--dir', unbornRepo, '--json']);
      assert.equal(binOnlyRes.exitCode, 0);
      assert.equal(JSON.parse(binOnlyRes.stdout).risk, 'LOW');

      // Stage a file containing a secret before the repo has any commits
      await writeFile(
        path.join(unbornRepo, 'config.js'),
        `export const key = "${SYNTHETIC_AWS_KEY}";\n`,
        'utf8',
      );
      await git(unbornRepo, ['add', 'config.js']);

      const stagedRes = await invokeCli(['check', '--dir', unbornRepo, '--json']);
      assert.equal(stagedRes.exitCode, 1);
      assert.equal(stagedRes.stdout.includes(SYNTHETIC_AWS_KEY), false);
      const stagedReport = JSON.parse(stagedRes.stdout);
      assert.equal(stagedReport.risk, 'BLOCKED');
      assert.ok(
        stagedReport.findings.some((f) => f.ruleId === 'secret-aws-key' && f.file === 'config.js' && f.line === 1),
      );
    } finally {
      await rm(unbornRepo, { recursive: true, force: true });
    }
  });
});
