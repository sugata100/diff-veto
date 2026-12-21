import { maskComments } from './precheck/comment-mask.mjs';
import { scanRepo } from './precheck/engine-fast.mjs';
import { toSarif } from './precheck/format-sarif.mjs';

export function runPrecheckOnRepo({ dir, aiGuard = false, strict = false, toolVersion = '1.3.0' }) {
  if (!dir) {
    return { report: null, findings: [], sarif: null };
  }

  try {
    const report = scanRepo({ dir, aiGuard, strict });
    const rawFindings = Array.isArray(report?.findings) ? report.findings : [];

    const findings = rawFindings.map((f) => ({
      ruleId: f.ruleId ?? 'PRECHECK_UNKNOWN',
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
      sarif: toSarif(report, toolVersion)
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
