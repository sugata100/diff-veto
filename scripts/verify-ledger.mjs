import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const LEDGER_PATH = path.resolve('artifacts/problem-ledger.json');
const EVIDENCE_PATH = path.resolve('artifacts/rule-evidence.jsonl');
const TEST_DIR = path.resolve('test');

function collectTestFiles(dir) {
  if (!existsSync(dir)) return [];
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectTestFiles(full));
    else if (/\.(?:test|spec)\.(?:js|mjs|cjs|ts)$/.test(entry.name)) out.push(full);
  }
  return out;
}

function readEvidence(filePath) {
  if (!existsSync(filePath)) return [];
  return readFileSync(filePath, 'utf8')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l, idx) => {
      try {
        return JSON.parse(l);
      } catch (err) {
        throw new Error(`Invalid JSON in ${filePath}:${idx + 1}: ${err.message}`);
      }
    });
}

function getHeadSha() {
  return execFileSync('git', ['rev-parse', 'HEAD'], {
    encoding: 'utf8',
    windowsHide: true,
  }).trim();
}

export function auditLedger({
  ledger = JSON.parse(readFileSync(LEDGER_PATH, 'utf8')),
  evidence = readEvidence(EVIDENCE_PATH),
  testCorpus = collectTestFiles(TEST_DIR).map((f) => readFileSync(f, 'utf8')).join('\n'),
  headSha = getHeadSha(),
  strictHead = process.env.VERIFY_STRICT_HEAD === '1',
} = {}) {
  const byRule = new Map();
  for (const item of ledger.problems ?? ledger.entries ?? []) {
    const id = item.ruleId;
    byRule.set(id, (byRule.get(id) || 0) + 1);
  }

  const evidenceByRule = new Map();
  for (const rec of evidence) {
    if (rec.source !== 'checkRepository' || rec.sarifSchemaVersion !== '2.1.0') continue;
    if (strictHead && rec.gitHead !== headSha) continue;
    const list = evidenceByRule.get(rec.ruleId) || [];
    list.push(rec);
    evidenceByRule.set(rec.ruleId, list);
  }

  const report = [];
  let verifiedCount = 0;
  let referencedOnlyCount = 0;
  let unreferencedCount = 0;

  for (const [ruleId, problemCount] of byRule.entries()) {
    const referencedInTests = testCorpus.includes(ruleId);
    const records = evidenceByRule.get(ruleId) || [];

    const hasPositive = records.some(
      (r) =>
        r.caseType === 'positive' &&
        r.expectedTriggered === true &&
        r.actualTriggered === true &&
        r.sarifMatched === true &&
        r.passed === true,
    );
    const hasNegative = records.some(
      (r) =>
        r.caseType === 'negative' &&
        r.expectedTriggered === false &&
        r.actualTriggered === false &&
        r.passed === true,
    );
    const hasFailure = records.some((r) => r.passed === false);

    const behaviorallyVerified = hasPositive && hasNegative && !hasFailure;

    let status = 'unreferenced';
    if (behaviorallyVerified) {
      status = 'behaviorallyVerified';
      verifiedCount += problemCount;
    } else if (referencedInTests) {
      status = 'referencedInTests';
      referencedOnlyCount += problemCount;
    } else {
      unreferencedCount += problemCount;
    }

    report.push({
      ruleId,
      problemCount,
      referencedInTests,
      behaviorallyVerified,
      hasPositive,
      hasNegative,
      evidenceCount: records.length,
      status,
    });
  }

  return {
    headSha,
    totalProblems: verifiedCount + referencedOnlyCount + unreferencedCount,
    verifiedCount,
    referencedOnlyCount,
    unreferencedCount,
    rules: report,
  };
}

const isMain =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const result = auditLedger();
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  if (result.unreferencedCount > 0 || result.referencedOnlyCount > 0) {
    process.exitCode = 1;
  }
}
