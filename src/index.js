import { readFileSync } from 'node:fs';
import { analyzeReachability, detectReachabilityLanguage, getReachabilityStats } from './reachability.js';
import { formatSandboxScanReport } from './reporter.js';
import { buildSanitizedGitEnv, runSandboxScan, SandboxError, validateScanTarget } from './sandboxScanner.js';
import { scanRepositoryTarget } from './repoScanner.js';
import { adjudicateSliceWithModel, buildAttackSurfaceSlice, collectReachabilityHints } from './deepAdjudicator.js';
import { scanSupplyChainDiffs } from './supplyChain.js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeAiGuardDiff } from './aiGuard.js';
import { computeFindingFingerprint } from './baseline.js';
import { runPrecheckOnRepo } from './precheckAdapter.js';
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
  extractChangedSymbols,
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
  CONTRACT_FILENAME,
  CONTRACT_RULES,
  CONTRACT_SCHEMA_VERSION,
  ContractError,
  createExecutionContract,
  DEFAULT_CONTRACT_LIMITS,
  DEFAULT_ZONES,
  evaluateExecutionContract,
  getContractPath,
  loadExecutionContract,
  saveExecutionContract,
  validateExecutionContract,
} from './contract.js';
import {
  collectGitDiffs,
  findPackageJsonDependencyRanges,
  parseUnifiedDiff,
} from './diffParser.js';
import { assertGitRepo, collectGitChanges, GitError, hasHeadCommit, isGitRepo, collectGitRangeChanges } from './git.js';
import {
  findMatchingPattern,
  globToRegExp,
  matchAnyGlob,
  matchGlob,
  normalizePath,
} from './glob.js';
import {
  buildManagedHookBlock,
  evaluateClaudeCodeHook,
  getGitHooksStatus,
  HookError,
  inspectManagedHookContent,
  installGitHooks,
  installPreCommitHook,
  MANAGED_BLOCK_END,
  MANAGED_BLOCK_START,
  normalizeHookNames,
  parseHookPayload,
  readStdinText,
  removeManagedHookContent,
  resolveHooksDirectory,
  SUPPORTED_GIT_HOOKS,
  uninstallGitHooks,
  upsertManagedHookContent,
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
  formatContractInitReport,
  formatContractStatusReport,
  formatContractVerifyReport,
  formatError,
  formatExplainReport,
  formatHookInstallReport,
  formatHookStatusReport,
  formatHookUninstallReport,
  formatInitReport,
  formatInstallHookReport,
  formatRollbackReport,
} from './reporter.js';
import {
  redactSecrets,
  scanAstDiffs,
  scanChangedSymbols,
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
 * Run a full Git repository policy, line-diff, AST, optional AI Guard, and
 * optional execution-contract scan.
 *
 * @param {{
 *   dir?: string,
 *   policyPath?: string | null,
 *   contractPath?: string | null,
 *   cwd?: string,
 *   strict?: boolean,
 *   aiGuard?: boolean,
 *   sessionState?: object | null
 * }} [options]
 */
export async function checkRepository({
  dir = process.cwd(),
  policyPath = null,
  contractPath = null,
  range = null,
  commit = null,
  cwd = process.cwd(),
  strict = false,
  aiGuard = false,
  precheck = false,
  sessionState = null,
} = {}) {
  const resolvedDir = path.resolve(cwd, dir);
  const gitChanges =
    range || commit
      ? await collectGitRangeChanges(resolvedDir, { range, commit })
      : await collectGitChanges(resolvedDir);
  const loaded = await loadPolicy({
    repoRoot: gitChanges.repoRoot,
    dir: resolvedDir,
    policyPath,
    cwd,
  });
  const diffs = await collectGitDiffs(gitChanges.repoRoot, { gitChanges });
  const supplyChainFindings = scanSupplyChainDiffs({ diffs, files: gitChanges.files });
  const diffFindings = [
    ...supplyChainFindings,
    ...(await scanRepositoryDiffs({
    repoRoot: gitChanges.repoRoot,
    diffs,
    files: gitChanges.files,
    policy: loaded.policy,
  })),
  ];

  if (aiGuard) {
    diffFindings.push(...toAiGuardFindings(diffs));
  }

  let precheckSarif = null;
  if (precheck) {
    const precheckResult = runPrecheckOnRepo({
      dir: gitChanges.repoRoot,
      aiGuard,
      strict,
      toolVersion: getPackageVersion(),
    });
    precheckSarif = precheckResult.sarif ?? null;
    const seen = new Set(diffFindings.map((f) => computeFindingFingerprint(f)));
    for (const finding of precheckResult.findings) {
      const normalized = {
        ...finding,
        category: finding.category ?? "precheck",
      };
      const fp = computeFindingFingerprint(normalized);
      if (!seen.has(fp)) {
        seen.add(fp);
        diffFindings.push(normalized);
      }
    }
  }

  const contract = await loadExecutionContract(gitChanges.repoRoot, {
    contractPath,
    cwd,
  });

  let contractResult = null;
  if (contract) {
    const astFindings = diffFindings.filter((f) => f.category === 'ast');
    const changedSymbols =
      contract.frozenSymbols.length > 0
        ? await scanChangedSymbols({
            repoRoot: gitChanges.repoRoot,
            files: gitChanges.files,
          })
        : [];
    contractResult = evaluateExecutionContract({
      contract,
      gitChanges,
      astFindings,
      changedSymbols,
      sessionState,
    });
  }

  const evaluation = evaluatePolicy(gitChanges, loaded.policy, {
    diffFindings,
    contractResult,
    strict,
  });

  const report = {
    ...(gitChanges.diffSource ? { diffSource: gitChanges.diffSource } : {}),
    version: getPackageVersion(),
    repoRoot: gitChanges.repoRoot,
    policySource: loaded.source,
    policyPath: loaded.policyPath,
    ...evaluation,
  };
  if (aiGuard) {
    report.aiGuard = true;
  }
  if (precheck) {
    report.precheck = true;
    if (precheckSarif) {
      report.precheckSarif = precheckSarif;
    }
  }

  return report;
}

/**
 * Verify current repository changes against the active (or explicit) execution contract.
 *
 * @param {{
 *   dir?: string,
 *   contractPath?: string | null,
 *   policyPath?: string | null,
 *   cwd?: string,
 *   sessionState?: object | null
 * }} [options]
 */
export async function verifyContractRepository({
  dir = process.cwd(),
  contractPath = null,
  policyPath = null,
  cwd = process.cwd(),
  sessionState = null,
} = {}) {
  const resolvedDir = path.resolve(cwd, dir);
  const gitChanges = await collectGitChanges(resolvedDir);
  const resolvedContractPath = contractPath
    ? path.resolve(cwd, contractPath)
    : getContractPath(gitChanges.repoRoot);
  const contract = await loadExecutionContract(gitChanges.repoRoot, {
    contractPath,
    cwd,
  });

  if (!contract) {
    throw new ContractError(
      `No active execution contract found at ${resolvedContractPath}. Run "diff-veto contract init" first.`,
      { code: 'CONTRACT_NOT_FOUND' },
    );
  }

  const loadedPolicy = await loadPolicy({
    repoRoot: gitChanges.repoRoot,
    dir: resolvedDir,
    policyPath,
    cwd,
  });

  const astFindings = await scanAstDiffs({
    repoRoot: gitChanges.repoRoot,
    files: gitChanges.files,
    policy: loadedPolicy.policy,
  });

  const changedSymbols =
    contract.frozenSymbols.length > 0
      ? await scanChangedSymbols({
          repoRoot: gitChanges.repoRoot,
          files: gitChanges.files,
        })
      : [];

  const evaluation = evaluateExecutionContract({
    contract,
    gitChanges,
    astFindings,
    changedSymbols,
    sessionState,
  });

  return {
    version: getPackageVersion(),
    repoRoot: gitChanges.repoRoot,
    contractPath: resolvedContractPath,
    ...evaluation,
  };
}

function generateDefaultTaskId() {
  const stamp = formatAuditTimestamp().replace(/[^0-9]/g, '').slice(0, 14);
  return `task_${stamp}`;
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
 */
export async function scanRepositorySandbox(target, options = {}) {
  return runSandboxScan({
    ...options,
    target,
    version: getPackageVersion(),
  });
}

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
      'contract',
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

    if (parsed.command === 'scan') {
      const baseReport = await scanRepositorySandbox(parsed.target, {
        policyPath: parsed.options.policy,
        cwd,
        strict: Boolean(parsed.options.strict),
        aiGuard: Boolean(parsed.options.aiGuard),
        keepSandbox: Boolean(parsed.options.keepSandbox),
        depth: parsed.options.depth,
        maxFiles: parsed.options.maxFiles,
      });
      const vulnScan = await scanRepositoryTarget(parsed.target, { cwd });
      let deepAdjudication = null;
      if (parsed.options.deep) {
        let reachabilityHints = [];
        try {
          const files = Array.isArray(vulnScan?.files) ? vulnScan.files : [];
          const findings = Array.isArray(vulnScan?.findings) ? vulnScan.findings : [];
          const slice = buildAttackSurfaceSlice(cwd, files, findings);
          reachabilityHints = await collectReachabilityHints(cwd, files);
          deepAdjudication = await adjudicateSliceWithModel(slice, {
            provider: parsed.options.provider || 'openrouter',
            model: parsed.options.model, reachabilityHints });
        } catch (err) {
          deepAdjudication = {
            reachabilityHints,
            provider: parsed.options.provider || 'openrouter',
            model: parsed.options.model || null,
            error: err instanceof Error ? err.message : String(err),
          };
        }
      }
      const report = { ...baseReport, vulnScan, deepAdjudication };
      const isJson = Boolean(parsed.options.json);
      const color = Boolean(stdout.isTTY && !env.NO_COLOR && !isJson);
      stdout.write(`${formatSandboxScanReport(report, { json: isJson, color })}\n`);
      return baseReport.exitCode;
    }

    if (parsed.command === 'check') {
      const targetDir = parsed.options.dir ? path.resolve(cwd, parsed.options.dir) : cwd;
      const report = await checkRepository({
        dir: targetDir,
        policyPath: parsed.options.policy,
        contractPath: parsed.options.contract || null,
        range: parsed.options.range || null,
        commit: parsed.options.commit || null,
        cwd,
        strict: Boolean(parsed.options.strict),
        aiGuard: Boolean(parsed.options.aiGuard),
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

    if (parsed.command === 'contract') {
      const targetDir = parsed.options.dir ? path.resolve(cwd, parsed.options.dir) : cwd;
      const isJson = Boolean(parsed.options.json);
      const color = Boolean(stdout.isTTY && !env.NO_COLOR && !isJson);

      if (parsed.subcommand === 'init') {
        const { repoRoot } = await assertGitRepo(targetDir);
        const contract = createExecutionContract({
          taskId: parsed.options.taskId || generateDefaultTaskId(),
          goal: parsed.options.goal || 'Scoped task execution',
          allowedFiles: parsed.options.allowedFiles,
          frozenSymbols: parsed.options.frozenSymbols,
          allowLockedOverride: Boolean(parsed.options.allowLockedOverride),
          limits: parsed.options.limits,
        });
        const saved = await saveExecutionContract(repoRoot, contract, {
          force: Boolean(parsed.options.force),
        });
        stdout.write(`${formatContractInitReport(saved, { json: isJson })}\n`);
        return 0;
      }

      if (parsed.subcommand === 'status') {
        const { repoRoot } = await assertGitRepo(targetDir);
        const contractPath = parsed.options.contract
          ? path.resolve(cwd, parsed.options.contract)
          : getContractPath(repoRoot);
        const contract = await loadExecutionContract(repoRoot, {
          contractPath: parsed.options.contract,
          cwd,
        });
        const statusResult = {
          active: contract !== null,
          contractPath: contract ? contractPath : null,
          contract,
        };
        stdout.write(`${formatContractStatusReport(statusResult, { json: isJson, color })}\n`);
        return 0;
      }

      if (parsed.subcommand === 'verify') {
        const report = await verifyContractRepository({
          dir: targetDir,
          contractPath: parsed.options.contract,
          policyPath: parsed.options.policy,
          cwd,
        });
        stdout.write(`${formatContractVerifyReport(report, { json: isJson, color })}\n`);
        return report.exitCode;
      }
    }

    if (parsed.command === 'run') {
      const result = await runWrappedCommand({
        commandArgs: parsed.commandArgs,
        reason: parsed.options.reason,
        agent: parsed.options.agent,
        autoRollback: Boolean(parsed.options.autoRollback),
        strict: Boolean(parsed.options.strict),
        aiGuard: Boolean(parsed.options.aiGuard),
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
      const isJson = Boolean(parsed.options.json);

      if (parsed.adapter === 'install') {
        const result = await installGitHooks({
          dir: targetDir,
          hooks: parsed.options.hooks,
          strict: Boolean(parsed.options.strict),
          aiGuard: Boolean(parsed.options.aiGuard),
          contract: parsed.options.contract || null,
        });
        stdout.write(`${formatHookInstallReport(result, { json: isJson })}\n`);
        return 0;
      }

      if (parsed.adapter === 'uninstall') {
        const result = await uninstallGitHooks({
          dir: targetDir,
          hooks: parsed.options.hooks,
        });
        stdout.write(`${formatHookUninstallReport(result, { json: isJson })}\n`);
        return 0;
      }

      if (parsed.adapter === 'status') {
        const result = await getGitHooksStatus({
          dir: targetDir,
          hooks: parsed.options.hooks,
        });
        stdout.write(`${formatHookStatusReport(result, { json: isJson })}\n`);
        return 0;
      }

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
  analyzeAiGuardDiff,
  analyzeAstDiff,
  appendAuditEntry,
  assertGitRepo,
  AST_RULES,
  AUDIT_DIRNAME,
  AUDIT_FILENAME,
  AuditError,
  buildManagedHookBlock,
  buildSpawnSpec,
  CheckpointError,
  CliArgsError,
  collectGitChanges,
  collectGitRangeChanges,
  collectGitDiffs,
  CONTRACT_FILENAME,
  CONTRACT_RULES,
  CONTRACT_SCHEMA_VERSION,
  ContractError,
  createCheckpoint,
  createDefaultPolicy,
  createExecutionContract,
  DEFAULT_CONTRACT_LIMITS,
  DEFAULT_POLICY,
  DEFAULT_POLICY_FILENAME,
  DEFAULT_ZONES,
  detectAstLanguage,
  evaluateClaudeCodeHook,
  evaluateExecutionContract,
  evaluatePolicy,
  extractChangedSymbols,
  findMatchingPattern,
  findPackageJsonDependencyRanges,
  formatApprovalSummary,
  formatAuditTimestamp,
  generateAuditId,
  generateCheckpointId,
  getAstAnalyzerStats,
  getAuditLogPath,
  getContractPath,
  getGitHooksStatus,
  getHelpText,
  getLatestCheckpointId,
  GitError,
  globToRegExp,
  hasHeadCommit,
  HookError,
  initPolicy,
  inspectManagedHookContent,
  installGitHooks,
  installPreCommitHook,
  isGitRepo,
  loadExecutionContract,
  loadPolicy,
  MANAGED_BLOCK_END,
  MANAGED_BLOCK_START,
  matchAnyGlob,
  matchGlob,
  normalizeHookNames,
  normalizePath,
  parseCliArgs,
  parseHookPayload,
  parseUnifiedDiff,
  PolicyError,
  readAuditEntries,
  readStdinText,
  redactSecrets,
  removeManagedHookContent,
  resolveAuditEntry,
  resolveHooksDirectory,
  rollbackCheckpoint,
  runApprovalGate,
  RunnerError,
  runWrappedCommand,
  saveExecutionContract,
  scanAstDiffs,
  scanChangedSymbols,
  scanDiffs,
  SCANNER_RULES,
  scanRepositoryDiffs,
  shouldPromptForApproval,
  SUPPORTED_GIT_HOOKS,
  uninstallGitHooks,
  upsertManagedHookContent,
  validateExecutionContract,
  validatePolicy,
  analyzeReachability,
  buildSanitizedGitEnv,
  detectReachabilityLanguage,
  getReachabilityStats,
  runSandboxScan,
  SandboxError,
  validateScanTarget
};
