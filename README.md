# @sugata100/diff-veto

[![npm version](https://img.shields.io/npm/v/@sugata100/diff-veto)](https://www.npmjs.com/package/@sugata100/diff-veto)
[![CI](https://github.com/sugata100/diff-veto/actions/workflows/ci.yml/badge.svg)](https://github.com/sugata100/diff-veto/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/sugata100/diff-veto/blob/main/LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](https://www.npmjs.com/package/@sugata100/diff-veto)
[![Node >= 18](https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen.svg)](https://nodejs.org)

`@sugata100/diff-veto` is a zero-dependency Git diff risk firewall and policy gate for AI coding agents and developers. It inspects staged, unstaged, and untracked changes against local path rules, diff-only secret and anti-shortcut scanners, tiered approval gates, and non-destructive Git checkpoints.

## Quick Start

Initialize a `diff-veto.json` policy file (and add `.diff-veto/` to `.gitignore`):

```bash
npx @sugata100/diff-veto init
```

Check your current Git working tree and staged index:

```bash
npx @sugata100/diff-veto check
```

## Example Output

```text
diff-veto v1.0.0
Repository: /workspace/my-app
Policy:     /workspace/my-app/diff-veto.json

Status:  BLOCKED (DENIED)
Changes: 2 files (+18 / -2, 20 total lines) [staged: 0, unstaged: 1, untracked: 1]

Findings (3):
  [BLOCKED] .env.local (path.deny: "**/.env*")
            File ".env.local" matches deny pattern "**/.env*"
  [BLOCKED] src/config.js:4 (secret-aws-key)
            Potential AWS Access Key ID added in diff
            > export const awsKey = "[REDACTED]";
  [HIGH]    test/auth.test.js:19 (shortcut-deleted-test)
            Test assertion (expect / assert) removed in test file
            > assert.equal(session.valid, true);
```

## Commands

| Command | Description |
| --- | --- |
| `diff-veto init [--dir <path>] [--force]` | Create a default `diff-veto.json` policy and add `.diff-veto/` to `.gitignore`. |
| `diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict] [--non-interactive] [--allow-override]` | Evaluate staged, unstaged, and untracked changes against path, limit, and diff rules. |
| `diff-veto run --reason "<why>" [--agent "<name>"] [--auto-rollback] [--strict] [--non-interactive] [--allow-override] [--dir <path>] [--policy <path>] -- <command...>` | Snapshot a pre-run checkpoint, execute `<command...>`, check resulting diffs, and optionally roll back. |
| `diff-veto checkpoint [--dir <path>] [--reason "<intent>"] [--agent "<name>"]` | Snapshot tracked and untracked files under `refs/diff-veto/<id>` without touching `HEAD`, branches, index, or stash. |
| `diff-veto rollback <checkpoint-id> [--file <path>] [--dir <path>]` | Restore a single file (or the entire working tree and index) to a saved checkpoint while preserving `.git/` and `.diff-veto/`. |
| `diff-veto explain [id] [--dir <path>] [--json]` | Print the recorded audit timeline from `.diff-veto/audit.jsonl` including intent, redacted findings, and rollback command. |
| `diff-veto hook claude-code [--dir <path>] [--policy <path>]` | Read a Claude Code JSON tool-call payload from `stdin` and return a pre-write JSON decision (`allow`, `ask`, or `deny`). |
| `diff-veto install-hook [--dir <path>]` | Install a portable POSIX Git `pre-commit` hook (backing up any existing `pre-commit` file first). |

## Policy File (`diff-veto.json`)

```json
{
  "allow": [
    ".env.example",
    ".env.sample",
    ".env.template",
    "**/.env.example",
    "**/.env.sample",
    "**/.env.template"
  ],
  "deny": [
    ".env",
    ".env.*",
    "**/.env*",
    "migrations/**",
    ".github/workflows/**"
  ],
  "requireApproval": [
    "**/package.json",
    "**/package-lock.json",
    "**/Dockerfile",
    "**/auth/**",
    "**/payments/**"
  ],
  "limits": {
    "maxFilesChanged": 15,
    "maxLinesChanged": 500,
    "maxLinesDeleted": 200
  },
  "disabledRules": []
}
```

## Everyday Workflows

### 1. Wrap an AI agent with `diff-veto run`

Create an automatic checkpoint before running an agent and roll back immediately if the agent violates a `BLOCKED` or `HIGH` rule:

```bash
npx @sugata100/diff-veto run \
  --reason "Implement retry backoff in HTTP client" \
  --agent "claude-code" \
  --auto-rollback \
  -- claude -p "Add exponential backoff to src/http.js"
```

### 2. Claude Code `PreToolUse` hook

Add a hook entry to `.claude/settings.json` to block secret writes, `.env` edits, deleted test assertions, and unsafe `Bash` commands before they hit disk:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write|Edit|MultiEdit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "npx --no-install diff-veto hook claude-code"
          }
        ]
      }
    ]
  }
}
```

### 3. GitHub Actions CI gate

```yaml
- name: Run diff-veto policy check
  run: npx @sugata100/diff-veto check --non-interactive --strict
```

### 4. Inspect audit history and roll back

```bash
npx @sugata100/diff-veto explain
npx @sugata100/diff-veto rollback chk_20260319_120000_a1b2 --file src/config.js
npx @sugata100/diff-veto rollback chk_20260319_120000_a1b2
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | `LOW` risk, `MEDIUM` risk without `--strict`, approved interactively, or valid `hook claude-code` evaluation. |
| `1` | `HIGH` or `BLOCKED` risk (or `MEDIUM` risk when `--strict` is set), or rejected/auto-rolled-back run. |
| `2` | Invalid CLI flags, invalid policy or `stdin` JSON, missing checkpoint ID, or target is not a Git repository. |

## Security & Privacy Guarantee

- **100% local execution:** Runs entirely on your machine using only Node.js 18+ built-ins and your local `git` CLI. No telemetry, no network calls.
- **Zero dependencies:** Zero runtime dependencies and zero dev dependencies.
- **Secret redaction by default:** Every detected secret (AWS keys, Stripe keys, GitHub tokens, private key headers) is masked as `[REDACTED]` in terminal output, `--json`, hook responses, and `.diff-veto/audit.jsonl`.

## License

MIT © [Sugata Patra](https://github.com/sugata100)

## Limitations & Scope

- **Deterministic heuristics, not AI:** The fast pre-check runs local regex and string-normalization checks on git diffs; it does not call an LLM or guarantee zero vulnerabilities.
- **Corpus-bound metrics:** Benchmark numbers (such as Youden 100.00 on the 20-file suite) reflect a frozen test set, not all real-world repositories.
- **Noise and bypasses:** Novel obfuscation can evade checks, and strict mode can veto benign diffs; treat findings as a signal to review alongside deeper checks.
- **Line and cache approximations:** Hit lines are approximated from masked diff hunks, and optional SQLite WAL caching or L7 probes are best-effort helpers rather than formal proof.
