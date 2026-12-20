import { spawn } from 'node:child_process';
import path from 'node:path';
import { createInterface } from 'node:readline/promises';
import { analyzeAiGuardDiff } from './aiGuard.js';
import { runApprovalGate } from './approval.js';
import { appendAuditEntry } from './audit.js';
import { createCheckpoint, rollbackCheckpoint } from './checkpoint.js';
import { collectGitDiffs } from './diffParser.js';
import { assertGitRepo, collectGitChanges } from './git.js';
import { evaluatePolicy, loadPolicy } from './policy.js';
import { formatApprovalOutcome, formatCheckReport } from './reporter.js';
import { redactSecrets, scanRepositoryDiffs } from './riskScanner.js';

export class RunnerError extends Error {
  constructor(message, { cause, code } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'RunnerError';
    this.code = code || 'RUNNER_ERROR';
  }
}

function toAiGuardFindings(diffs) {
  const entries = diffs.map((entry) => ({
    filePath: entry.file,
    addedLines: (entry.added || []).map((item) => ({
      lineNumber: item.line,
      content: item.text,
    })),
  }));

  return analyzeAiGuardDiff(entries).map((finding) => ({
    ruleId: finding.ruleId,
    severity:
      finding.severity === 'high'
        ? 'HIGH'
        : finding.severity === 'medium'
          ? 'MEDIUM'
          : 'LOW',
    aiGuardSeverity: finding.severity,
    category: 'ai-guard',
    file: finding.filePath,
    filePath: finding.filePath,
    line: finding.lineNumber,
    lineNumber: finding.lineNumber,
    pattern: null,
    message: finding.message,
    snippet: finding.snippet,
    evidence: finding.evidence,
  }));
}

/**
 * Build a cross-platform `spawn` command specification without shell string interpolation.
 * On Windows, `.cmd` and `.bat` scripts are launched safely via `cmd.exe /d /s /c` with an argument array.
 *
 * @param {string[]} commandArgs
 * @param {NodeJS.Platform} [platform]
 */
export function buildSpawnSpec(commandArgs, platform = process.platform) {
  const [cmd, ...args] = commandArgs;
  if (platform === 'win32' && /\.(?:cmd|bat)$/i.test(cmd)) {
    const comspec = process.env.ComSpec || 'cmd.exe';
    return {
      file: comspec,
      args: ['/d', '/s', '/c', cmd, ...args],
    };
  }
  return {
    file: cmd,
    args,
  };
}

function spawnChildCommand(commandArgs, { cwd, env, stdio = 'inherit' }) {
  const spec = buildSpawnSpec(commandArgs);

  return new Promise((resolve, reject) => {
    const child = spawn(spec.file, spec.args, {
      cwd,
      stdio,
      windowsHide: true,
      env,
    });

    child.on('error', (err) => {
      reject(
        new RunnerError(`Failed to spawn command "${commandArgs[0]}": ${err.message}`, {
          cause: err,
          code: err?.code === 'ENOENT' ? 'RUNNER_CMD_NOT_FOUND' : 'RUNNER_SPAWN_ERROR',
        }),
      );
    });

    child.on('close', (code) => {
      resolve(typeof code === 'number' ? code : 0);
    });
  });
}

function isRollbackConfirmed(answer) {
  const normalized = String(answer ?? '').trim().toLowerCase();
  if (normalized === '' || normalized === 'y' || normalized === 'yes') {
    return true;
  }
  if (normalized === 'n' || normalized === 'no') {
    return false;
  }
  return false;
}

async function promptForRollback(checkpointId, { stdin, stdout, promptFn }) {
  const question = `Roll back changes to checkpoint ${checkpointId}? [Y/n] `;

  if (typeof promptFn === 'function') {
    try {
      const answer = await promptFn(question);
      return isRollbackConfirmed(answer);
    } catch {
      return false;
    }
  }

  const rl = createInterface({
    input: stdin,
    output: stdout,
  });

  try {
    const answer = await rl.question(question);
    return isRollbackConfirmed(answer);
  } catch {
    return false;
  } finally {
    rl.close();
  }
}

/**
 * Execute an arbitrary command inside a pre-run Git checkpoint and post-run risk firewall gate.
 *
 * @param {{
 *   commandArgs: string[],
 *   reason: string,
 *   agent?: string | null,
 *   autoRollback?: boolean,
 *   strict?: boolean,
 *   aiGuard?: boolean,
 *   nonInteractive?: boolean,
 *   allowOverride?: boolean,
 *   dir?: string | null,
 *   policyPath?: string | null,
 *   version: string,
 *   cwd?: string,
 *   env?: NodeJS.ProcessEnv,
 *   stdin?: NodeJS.ReadableStream & { isTTY?: boolean },
 *   stdout?: { write: (chunk: string) => unknown, isTTY?: boolean },
 *   promptFn?: ((question: string) => Promise<string> | string) | null
 * }} options
 */
export async function runWrappedCommand(options) {
  const {
    commandArgs,
    reason,
    agent = null,
    autoRollback = false,
    strict = false,
    aiGuard = false,
    nonInteractive = false,
    allowOverride = false,
    dir = null,
    policyPath = null,
    version,
    cwd = process.cwd(),
    env = process.env,
    stdin = process.stdin,
    stdout = process.stdout,
    promptFn = null,
  } = options;

  if (typeof reason !== 'string' || reason.trim().length === 0) {
    throw new RunnerError('Option --reason is required for "run".', {
      code: 'RUNNER_MISSING_REASON',
    });
  }

  if (!Array.isArray(commandArgs) || commandArgs.length === 0 || !commandArgs[0]) {
    throw new RunnerError('Missing command after "--".', {
      code: 'RUNNER_MISSING_COMMAND',
    });
  }

  const targetDir = dir ? path.resolve(cwd, dir) : cwd;
  const { repoRoot } = await assertGitRepo(targetDir);
  const loadedPolicy = await loadPolicy({
    repoRoot,
    dir: targetDir,
    policyPath,
    cwd,
  });

  const safeReason = redactSecrets(reason.trim());
  const safeAgent =
    typeof agent === 'string' && agent.trim().length > 0 ? redactSecrets(agent.trim()) : null;

  const checkpoint = await createCheckpoint(repoRoot, {
    reason: safeReason,
    agent: safeAgent,
  });
  const { checkpointId } = checkpoint;

  stdout.write(`Created pre-run checkpoint: ${checkpointId}\n`);

  const childExitCode = await spawnChildCommand(commandArgs, {
    cwd: targetDir,
    env,
    stdio: 'inherit',
  });

  const gitChanges = await collectGitChanges(repoRoot);
  const diffs = await collectGitDiffs(repoRoot, { gitChanges });
  const diffFindings = await scanRepositoryDiffs({
    repoRoot,
    diffs,
    files: gitChanges.files,
    policy: loadedPolicy.policy,
  });

  if (aiGuard) {
    diffFindings.push(...toAiGuardFindings(diffs));
  }

  const evaluation = evaluatePolicy(gitChanges, loadedPolicy.policy, {
    diffFindings,
    strict: Boolean(strict),
  });

  const report = {
    version,
    repoRoot,
    policySource: loadedPolicy.source,
    policyPath: loadedPolicy.policyPath,
    ...evaluation,
  };
  if (aiGuard) {
    report.aiGuard = true;
  }

  const color = Boolean(stdout.isTTY && !env.NO_COLOR);
  stdout.write(`${formatCheckReport(report, { json: false, color })}\n`);

  const changedFilePaths = gitChanges.files.map((file) => file.path);

  if (evaluation.exitCode === 0) {
    await appendAuditEntry(repoRoot, {
      action: 'run',
      agent: safeAgent,
      reason: safeReason,
      checkpointId,
      tier: evaluation.risk,
      decision: 'allow',
      approvalNote: null,
      rolledBack: false,
      files: changedFilePaths,
      findings: evaluation.findings,
    });

    return {
      exitCode: childExitCode,
      childExitCode,
      checkpointId,
      report,
      decision: 'allow',
      rolledBack: false,
    };
  }

  const isInteractive = Boolean(stdin?.isTTY && stdout?.isTTY && !nonInteractive);

  const gateResult = await runApprovalGate(report, {
    allowOverride: Boolean(allowOverride),
    nonInteractive: Boolean(nonInteractive),
    json: false,
    stdin,
    stdout,
    promptFn,
  });

  if (gateResult.prompted) {
    stdout.write(`${formatApprovalOutcome(gateResult, { color })}\n`);
    if (gateResult.approved) {
      const approvedDecision = gateResult.overridden ? 'overridden' : 'approved';
      await appendAuditEntry(repoRoot, {
        action: 'run',
        agent: safeAgent,
        reason: safeReason,
        checkpointId,
        tier: evaluation.risk,
        decision: approvedDecision,
        approvalNote: gateResult.note || null,
        rolledBack: false,
        files: changedFilePaths,
        findings: evaluation.findings,
      });

      return {
        exitCode: childExitCode,
        childExitCode,
        checkpointId,
        report,
        decision: approvedDecision,
        approvalNote: gateResult.note,
        rolledBack: false,
      };
    }
  }

  let rolledBack = false;
  if (autoRollback) {
    await rollbackCheckpoint(checkpointId, { dir: repoRoot });
    rolledBack = true;
    stdout.write(`Auto-rolled back changes to checkpoint: ${checkpointId}\n`);
  } else if (isInteractive) {
    const confirmed = await promptForRollback(checkpointId, { stdin, stdout, promptFn });
    if (confirmed) {
      await rollbackCheckpoint(checkpointId, { dir: repoRoot });
      rolledBack = true;
      stdout.write(`Rolled back changes to checkpoint: ${checkpointId}\n`);
    }
  }

  const finalDecision = rolledBack
    ? 'rolled-back'
    : evaluation.risk === 'BLOCKED'
      ? 'blocked'
      : 'rejected';

  await appendAuditEntry(repoRoot, {
    action: 'run',
    agent: safeAgent,
    reason: safeReason,
    checkpointId,
    tier: evaluation.risk,
    decision: finalDecision,
    approvalNote: null,
    rolledBack,
    files: changedFilePaths,
    findings: evaluation.findings,
  });

  return {
    exitCode: 1,
    childExitCode,
    checkpointId,
    report,
    decision: finalDecision,
    rolledBack,
  };
}
