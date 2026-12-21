import { maskComments } from './precheck/comment-mask.mjs';
import { scanRepo } from './precheck/engine-fast.mjs';
import { toSarif } from './precheck/format-sarif.mjs';

const ENGINE_TO_LEDGER_RULE_ID = {
  AI_GUARD_BASE64_RECONSTRUCT: "PRECHECK_BASE64_RECONSTRUCT",
  AI_GUARD_DEFINE_PROPERTY: "PRECHECK_DEFINE_PROPERTY",
  AI_GUARD_FAIL_OPEN_CATCH: "PRECHECK_FAIL_OPEN_CATCH",
  AI_GUARD_TAUTOLOGY_ASSERT: "PRECHECK_TAUTOLOGY_ASSERT",
  AI_GUARD_WEAK_HASH: "PRECHECK_WEAK_HASH",
};

export function runPrecheckOnRepo({ dir, aiGuard = false, strict = false, toolVersion = '1.3.0' }) {
  if (!dir) {
    return { report: null, findings: [], sarif: null };
  }

  try {
    const report = scanRepo({ dir, aiGuard, strict });
    const rawFindings = Array.isArray(report?.findings) ? report.findings : [];

    const findings = rawFindings.map((f) => ({
      ruleId: ENGINE_TO_LEDGER_RULE_ID[f.ruleId] ?? f.ruleId ?? 'PRECHECK_UNKNOWN',
      severity: f.severity ?? 'MEDIUM',
      filePath: f.filePath ?? f.file ?? '<repo>',
      line: f.line ?? 1,
      message: f.message ?? 'Precheck heuristic triggered',
      source: 'precheck',
      fixability: f.fixability ?? 'guided-diff'
    }));

    return {
      report,
      findings,
      sarif: toSarif({ ...report, findings: findings.map((f) => ({ ...f, file: f.filePath })) }, toolVersion)
    };
  } catch (err) {
    return {
      report: null,
      findings: [],
      sarif: null,
      error: err?.message ?? String(err)
    };
  }
}

export { maskComments, scanRepo, toSarif };
