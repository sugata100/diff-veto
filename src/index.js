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
  analyzeAstDiff,
  AST_RULES,
  detectAstLanguage,
  getAstAnalyzerStats,
} from './astAnalyzer.js';
import {
  appendAuditEntry,
  AUDIT_DIRNAME,
  AUDIT_FILENAME,
  AuditError,
  formatAuditTimestamp,
  generateAuditId,
  getAuditLogPath,
  getLatestCheckpointId,
  readAuditEntries,
  resolveAuditEntry,
} from './audit.js';
import {
  CheckpointError,
  createCheckpoint,
  generateCheckpointId,
  rollbackCheckpoint,
} from './checkpoint.js';
import {
  collectGitDiffs,
  findPackageJsonDependencyRanges,
  parseUnifiedDiff,
} from './diffParser.js';
import { assertGitRepo, collectGitChanges, GitError, hasHeadCommit, isGitRepo } from './git.js';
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
  formatCheckpointReport,
  formatError,
  formatExplainReport,
  formatInitReport,
  formatInstallHookReport,
  formatRollbackReport,
} from './reporter.js';
import {
  redactSecrets,
  scanAstDiffs,
  scanDiffs,
  SCANNER_RULES,
  scanRepositoryDiffs,
} from './riskScanner.js';
import { buildSpawnSpec, RunnerError, runWrappedCommand } from './runner.js';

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
 * Run a full Git repository policy, line-diff, and Tree-sitter AST risk scan programmatically.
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
  const diffFindings = await scanRepositoryDiffs({
    repoRoot: gitChanges.repoRoot,
    diffs,
    files: gitChanges.files,
    policy: loaded.policy,
  });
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
    const helpTopics = new Set([
      'init',
      'check',
      'run',
      'hook',
      'install-hook',
      'checkpoint',
      'rollback',
      'explain',
    ]);
    const topic = helpTopics.has(parsed.command) ? parsed.command : 'help';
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

      let finalExitCode = report.exitCode;
      let gateResult = { prompted: false, approved: false, note: '', overridden: false };

      if (report.exitCode !== 0) {
        gateResult = await runApprovalGate(report, {
          allowOverride: Boolean(parsed.options.allowOverride),
          nonInteractive: Boolean(parsed.options.nonInteractive),
          json: isJson,
          stdin,
          stdout,
          promptFn,
        });

        if (gateResult.prompted) {
          stdout.write(`${formatApprovalOutcome(gateResult, { color })}\n`);
          finalExitCode = gateResult.approved ? 0 : 1;
        }
      }

      const decision = gateResult.prompted
        ? gateResult.approved
          ? gateResult.overridden
            ? 'overridden'
            : 'approved'
          : 'denied'
        : finalExitCode === 0
          ? 'allow'
          : 'deny';

      const latestCheckpointId = await getLatestCheckpointId(report.repoRoot);
      await appendAuditEntry(report.repoRoot, {
        action: 'check',
        agent: parsed.options.agent || null,
        reason: parsed.options.reason || null,
        checkpointId: latestCheckpointId,
        tier: report.risk,
        decision,
        approvalNote: gateResult.note || null,
        files: report.files.map((file) => file.path),
        findings: report.findings,
      });

      return finalExitCode;
    }

    if (parsed.command === 'run') {
      const result = await runWrappedCommand({
        commandArgs: parsed.commandArgs,
        reason: parsed.options.reason,
        agent: parsed.options.agent,
        autoRollback: Boolean(parsed.options.autoRollback),
        strict: Boolean(parsed.options.strict),
        nonInteractive: Boolean(parsed.options.nonInteractive),
        allowOverride: Boolean(parsed.options.allowOverride),
        dir: parsed.options.dir,
        policyPath: parsed.options.policy,
        version,
        cwd,
        env,
        stdin,
        stdout,
        promptFn,
      });
      return result.exitCode;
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

    if (parsed.command === 'checkpoint') {
      const targetDir = parsed.options.dir ? path.resolve(cwd, parsed.options.dir) : cwd;
      const result = await createCheckpoint(targetDir, {
        reason: parsed.options.reason || null,
        agent: parsed.options.agent || null,
      });
      stdout.write(`${formatCheckpointReport(result)}\n`);
      return 0;
    }

    if (parsed.command === 'rollback') {
      const targetDir = parsed.options.dir ? path.resolve(cwd, parsed.options.dir) : cwd;
      const fileResolveCwd = parsed.options.dir ? targetDir : cwd;
      const result = await rollbackCheckpoint(parsed.checkpointId, {
        dir: targetDir,
        file: parsed.options.file || null,
        cwd: fileResolveCwd,
      });
      stdout.write(`${formatRollbackReport(result)}\n`);
      return 0;
    }

    if (parsed.command === 'explain') {
      const targetDir = parsed.options.dir ? path.resolve(cwd, parsed.options.dir) : cwd;
      const { repoRoot } = await assertGitRepo(targetDir);
      const entry = await resolveAuditEntry(repoRoot, parsed.id || null);
      const isJson = Boolean(parsed.options.json);
      const color = Boolean(stdout.isTTY && !env.NO_COLOR && !isJson);
      stdout.write(`${formatExplainReport(entry, { json: isJson, color })}\n`);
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
  analyzeAstDiff,
  appendAuditEntry,
  assertGitRepo,
  AST_RULES,
  AUDIT_DIRNAME,
  AUDIT_FILENAME,
  AuditError,
  buildSpawnSpec,
  CheckpointError,
  CliArgsError,
  collectGitChanges,
  collectGitDiffs,
  createCheckpoint,
  createDefaultPolicy,
  DEFAULT_POLICY,
  DEFAULT_POLICY_FILENAME,
  detectAstLanguage,
  evaluateClaudeCodeHook,
  evaluatePolicy,
  findMatchingPattern,
  findPackageJsonDependencyRanges,
  formatApprovalSummary,
  formatAuditTimestamp,
  generateAuditId,
  generateCheckpointId,
  getAstAnalyzerStats,
  getAuditLogPath,
  getHelpText,
  getLatestCheckpointId,
  GitError,
  globToRegExp,
  hasHeadCommit,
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
  readAuditEntries,
  readStdinText,
  redactSecrets,
  resolveAuditEntry,
  rollbackCheckpoint,
  runApprovalGate,
  RunnerError,
  runWrappedCommand,
  scanAstDiffs,
  scanDiffs,
  SCANNER_RULES,
  scanRepositoryDiffs,
  shouldPromptForApproval,
  validatePolicy,
};
