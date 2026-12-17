import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatApprovalSummary,
  runApprovalGate,
  shouldPromptForApproval,
} from './approval.js';
import { CliArgsError, getHelpText, parseCliArgs } from './args.js';
import {
  collectGitDiffs,
  findPackageJsonDependencyRanges,
  parseUnifiedDiff,
} from './diffParser.js';
import { assertGitRepo, collectGitChanges, GitError, isGitRepo } from './git.js';
import {
  findMatchingPattern,
  globToRegExp,
  matchAnyGlob,
  matchGlob,
  normalizePath,
} from './glob.js';
import {
  evaluateClaudeCodeHook,
  HookError,
  installPreCommitHook,
  parseHookPayload,
  readStdinText,
} from './hooks.js';
import {
  createDefaultPolicy,
  DEFAULT_POLICY,
  DEFAULT_POLICY_FILENAME,
  evaluatePolicy,
  initPolicy,
  loadPolicy,
  PolicyError,
  validatePolicy,
} from './policy.js';
import {
  formatApprovalOutcome,
  formatCheckReport,
  formatError,
  formatInitReport,
  formatInstallHookReport,
} from './reporter.js';
import { redactSecrets, scanDiffs, SCANNER_RULES } from './riskScanner.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PACKAGE_JSON_PATH = path.resolve(__dirname, '..', 'package.json');

let cachedVersion = null;

/**
 * Read the package version from `package.json` using `readFileSync`
 * (cross-platform, no JSON import assertions).
 *
 * @returns {string}
 */
export function getPackageVersion() {
  if (cachedVersion === null) {
    const raw = readFileSync(PACKAGE_JSON_PATH, 'utf8');
    const pkg = JSON.parse(raw);
    cachedVersion = pkg.version;
  }
  return cachedVersion;
}

/**
 * Run a full Git repository policy and diff risk scan programmatically.
 *
 * @param {{ dir?: string, policyPath?: string | null, cwd?: string, strict?: boolean }} [options]
 */
export async function checkRepository({
  dir = process.cwd(),
  policyPath = null,
  cwd = process.cwd(),
  strict = false,
} = {}) {
  const resolvedDir = path.resolve(cwd, dir);
  const gitChanges = await collectGitChanges(resolvedDir);
  const loaded = await loadPolicy({
    repoRoot: gitChanges.repoRoot,
    dir: resolvedDir,
    policyPath,
    cwd,
  });
  const diffs = await collectGitDiffs(gitChanges.repoRoot, { gitChanges });
  const diffFindings = scanDiffs(diffs, loaded.policy);
  const evaluation = evaluatePolicy(gitChanges, loaded.policy, {
    diffFindings,
    strict,
  });

  return {
    version: getPackageVersion(),
    repoRoot: gitChanges.repoRoot,
    policySource: loaded.source,
    policyPath: loaded.policyPath,
    ...evaluation,
  };
}

/**
 * Execute the `diff-veto` CLI and return the numeric exit code (0, 1, or 2).
 *
 * @param {string[]} [argv]
 * @param {{
 *   stdin?: NodeJS.ReadableStream & { isTTY?: boolean },
 *   stdout?: { write: (chunk: string) => unknown, isTTY?: boolean },
 *   stderr?: { write: (chunk: string) => unknown, isTTY?: boolean },
 *   cwd?: string,
 *   env?: NodeJS.ProcessEnv,
 *   promptFn?: (question: string) => Promise<string> | string
 * }} [io]
 * @returns {Promise<number>}
 */
export async function runCli(argv = process.argv.slice(2), io = {}) {
  const stdin = io.stdin || process.stdin;
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  const cwd = io.cwd || process.cwd();
  const env = io.env || process.env;
  const promptFn = typeof io.promptFn === 'function' ? io.promptFn : null;
  const version = getPackageVersion();

  let parsed;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    stderr.write(`${formatError(err)}\n`);
    return 2;
  }

  if (parsed.help) {
    const topic =
      parsed.command === 'init' ||
      parsed.command === 'check' ||
      parsed.command === 'hook' ||
      parsed.command === 'install-hook'
        ? parsed.command
        : 'help';
    stdout.write(`${getHelpText(version, topic)}\n`);
    return 0;
  }

  if (parsed.version) {
    stdout.write(`${version}\n`);
    return 0;
  }

  try {
    if (parsed.command === 'init') {
      const targetDir = parsed.options.dir ? path.resolve(cwd, parsed.options.dir) : cwd;
      const result = await initPolicy(targetDir, { force: Boolean(parsed.options.force) });
      stdout.write(`${formatInitReport(result)}\n`);
      return 0;
    }

    if (parsed.command === 'check') {
      const targetDir = parsed.options.dir ? path.resolve(cwd, parsed.options.dir) : cwd;
      const report = await checkRepository({
        dir: targetDir,
        policyPath: parsed.options.policy,
        cwd,
        strict: Boolean(parsed.options.strict),
      });
      const isJson = Boolean(parsed.options.json);
      const color = Boolean(stdout.isTTY && !env.NO_COLOR && !isJson);
      stdout.write(`${formatCheckReport(report, { json: isJson, color })}\n`);

      if (report.exitCode === 0) {
        return 0;
      }

      const gateResult = await runApprovalGate(report, {
        allowOverride: Boolean(parsed.options.allowOverride),
        nonInteractive: Boolean(parsed.options.nonInteractive),
        json: isJson,
        stdin,
        stdout,
        promptFn,
      });

      if (gateResult.prompted) {
        stdout.write(`${formatApprovalOutcome(gateResult, { color })}\n`);
        return gateResult.approved ? 0 : 1;
      }

      return report.exitCode;
    }

    if (parsed.command === 'hook') {
      const targetDir = parsed.options.dir ? path.resolve(cwd, parsed.options.dir) : cwd;
      const rawStdin = await readStdinText(stdin);
      const payload = parseHookPayload(rawStdin);
      const response = await evaluateClaudeCodeHook(payload, {
        dir: targetDir,
        policyPath: parsed.options.policy,
        cwd,
      });
      stdout.write(`${JSON.stringify(response, null, 2)}\n`);
      return 0;
    }

    if (parsed.command === 'install-hook') {
      const targetDir = parsed.options.dir ? path.resolve(cwd, parsed.options.dir) : cwd;
      const result = await installPreCommitHook(targetDir);
      stdout.write(`${formatInstallHookReport(result)}\n`);
      return 0;
    }

    stderr.write(`${formatError(new CliArgsError(`Unknown command: ${parsed.command}`))}\n`);
    return 2;
  } catch (err) {
    stderr.write(`${formatError(err)}\n`);
    return 2;
  }
}

export {
  assertGitRepo,
  CliArgsError,
  collectGitChanges,
  collectGitDiffs,
  createDefaultPolicy,
  DEFAULT_POLICY,
  DEFAULT_POLICY_FILENAME,
  evaluateClaudeCodeHook,
  evaluatePolicy,
  findMatchingPattern,
  findPackageJsonDependencyRanges,
  formatApprovalSummary,
  getHelpText,
  GitError,
  globToRegExp,
  HookError,
  initPolicy,
  installPreCommitHook,
  isGitRepo,
  loadPolicy,
  matchAnyGlob,
  matchGlob,
  normalizePath,
  parseCliArgs,
  parseHookPayload,
  parseUnifiedDiff,
  PolicyError,
  readStdinText,
  redactSecrets,
  runApprovalGate,
  scanDiffs,
  SCANNER_RULES,
  shouldPromptForApproval,
  validatePolicy,
};
