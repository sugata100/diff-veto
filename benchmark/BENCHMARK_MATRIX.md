# Enterprise Bug-Finding Benchmark Matrix

Legend: **YES** = native out-of-box · **PARTIAL** = heuristic/limited scope · **CUSTOM** = requires author-maintained rule/QL · **NO** = blind spot

| Rule / Gap | Semgrep Pro / Enterprise | Snyk Code | Checkmarx One | Veracode | GitHub Code Security / CodeQL | Endor Labs |
|---|---|---|---|---|---|---|
| `PRECHECK_WEAK_HASH` | **YES** | **YES** | **YES** | **YES** | **YES** (`js/weak-cryptographic-algorithm`) | **YES** (SAST) |
| `PRECHECK_FAIL_OPEN_CATCH` | **CUSTOM** (structural rule) | **PARTIAL** (empty catch only) | **PARTIAL** / **CUSTOM** | **PARTIAL** (CWE-755/396) | **PARTIAL** (CWE-396/636 queries; auth intent needs QL) | **CUSTOM** |
| `PRECHECK_BASE64_RECONSTRUCT` | **PARTIAL** (taint `Buffer.from`→sink; split needs Pro intra/interproc) | **PARTIAL** (ML taint on exec sinks) | **PARTIAL** (dataflow if sink tainted) | **PARTIAL** (stronger on compiled JVM/.NET than JS) | **YES** (interproc taint to `eval`/cmd sink) | **PARTIAL** |
| `PRECHECK_DEFINE_PROPERTY` | **PARTIAL** (proto-pollution rules) | **YES** (proto pollution) | **YES** (proto pollution) | **PARTIAL** (JS coverage lags binary languages) | **YES** (`js/prototype-polluting-assignment`) | **PARTIAL** |
| `PRECHECK_TAUTOLOGY_ASSERT` | **CUSTOM** (AST rule on `test/**`) | **NO** (skips tests by default) | **NO** (prod code focus) | **NO** (prod/binary focus) | **CUSTOM** (excluded by default test filters) | **NO** |
| `AST_TRY_CATCH_REMOVED` | **NO** (single-snapshot, not diff-AST) | **NO** (no before/after AST diff) | **NO** (no before/after AST diff) | **NO** (no before/after AST diff) | **NO** (single-commit DB, not diff-AST) | **NO** |
| `AI_PROMPT_INJECTION` / `AI_HIDDEN_INSTRUCTION` / `AI_AGENT_CONFIG_DANGER` | **CUSTOM** (text/YAML/MD; bidi needs regex rule) | **NO** (no `CLAUDE.md`/`.mcp.json` policy) | **NO** (no agent instruction policy) | **NO** | **PARTIAL** (secret scanning + custom QL; no agent-config rules) | **NO** |
| Intent-Locked Contracts (`CONTRACT_*`, scope drift, frozen symbols) | **NO** | **NO** | **NO** | **NO** | **NO** | **NO** |
| Runtime auth / RLS omissions (dropped tenant filter / RLS policy) | **CUSTOM** (per-framework rule; can't diff removed guard) | **PARTIAL** (missing auth heuristics) | **PARTIAL** (CxQuery custom) | **NO** (cannot infer missing RLS policy) | **CUSTOM** (no before/after guard diff) | **NO** |

## Zero-Leak Trial & SARIF Normalization Strategy

1. **Zero private code egress:** Build a standalone synthetic micro-repo (`benchmark/corpus/`) generated exclusively from positive/negative fixtures. Never upload real repos or `artifacts/problem-ledger.json` source snippets to SaaS trials.
2. **Execution modes:**
   - Local-first: `semgrep --metrics=off --sarif`, `codeql database create` + `analyze --format=sarif-latest`.
   - SaaS trials: scan only the synthetic throwaway corpus repo.
3. **Fairness normalization (`diff-hunk` intersection):** Filter commercial whole-file SARIF 2.1.0 findings to changed lines when computing delta recall against `diff-veto`.
4. **Metrics to record per tool:** Recall (in diff hunk), Precision / FP rate, Median cold & warm runtime, Zero-config vs custom-rule effort, and `snippetLeakedSecret` count (must be `0`).
