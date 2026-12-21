# Wave 2 Termux Handoff Checklist (`feat/ledger-wave-2`)

> **Scope note:** Confirm exact `src/precheck.js`, `src/sarif.js`, `scripts/build-ledger.mjs`, and `artifacts/problem-ledger.json` exports/keys in `v1.3.0` (`4df2812`) before running tests.

## 1. Branch & Baseline Check
```bash
git checkout main && git pull --ff-only
git checkout -b feat/ledger-wave-2
git rev-parse --short HEAD          # confirm 4df2812
node bin/cli.js --version           # confirm v1.3.0
```

## 2. Pre-flight Inspection
- `src/precheck.js`: confirm exact rule IDs & severities for all 5 `PRECHECK_*` rules.
- `src/sarif.js`: confirm serializer export name (defaulted to `formatSarifReport` in `test/precheck/rules.test.mjs`).
- `scripts/build-ledger.mjs` & `artifacts/problem-ledger.json`: confirm JSON array key (`problems` or `entries`) and integrate `auditLedger()` output (`referencedOnlyCount` alongside `verifiedCount`).

## 3. Extract Only Target Paths
- `test/precheck/rules.test.mjs`
- `scripts/verify-ledger.mjs`
- `benchmark/rule-map.json`
- `benchmark/BENCHMARK_MATRIX.md`
- `docs/WAVE2_HANDOFF.md`

## 4. Verification Loop
```bash
export NODE_OPTIONS="--max-old-space-size=2048"
export DIFF_VETO_WRITE_EVIDENCE=1
export VERIFY_STRICT_HEAD=1

node scripts/build-ledger.mjs
npm test
node scripts/verify-ledger.mjs
```
Use `VERIFY_STRICT_HEAD=0` during pre-commit iteration and `VERIFY_STRICT_HEAD=1` post-commit.

## 5. Acceptance Gates
- `npm test` passes (89 existing + new paired positive/negative cases; `0` failures).
- `node scripts/verify-ledger.mjs` exits `0` with `verifiedCount === 466`, `referencedOnlyCount === 0`, `unreferencedCount === 0`.
- `git diff --stat` confirms zero edits to `package.json` dependencies, `src/astAnalyzer.js`, or `src/contract.js`.
- No raw synthetic secrets or real tokens in `artifacts/rule-evidence.jsonl` or `artifacts/problem-ledger.json`.
- Suggested commit message: `test: add paired positive/negative fixtures and behavioral ledger verification (wave 2)`.
