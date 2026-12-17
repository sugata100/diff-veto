# @sugata100/diff-veto

Zero-dependency Git diff risk firewall and policy gate for Node.js (`>=18`).

`diff-veto` inspects staged, unstaged, and untracked Git changes against a local `diff-veto.json` policy file and classifies risk as `LOW`, `HIGH`, or `BLOCKED`.

## Quick Start

Initialize a default `diff-veto.json` policy in your repository:

```bash
npx @sugata100/diff-veto init
```

Check your current Git working tree and index:

```bash
npx @sugata100/diff-veto check
```

Output machine-readable JSON:

```bash
npx @sugata100/diff-veto check --json
```

## CLI Commands

- `diff-veto init [--dir <path>] [--force]` — Create a default `diff-veto.json` policy file.
- `diff-veto check [--dir <path>] [--policy <path>] [--json]` — Evaluate Git changes against the policy.
- `diff-veto --help` — Show usage help.
- `diff-veto --version` — Print the installed version.

## Exit Codes

- `0` — `LOW` risk (changes allowed).
- `1` — `HIGH` or `BLOCKED` risk (approval required or denied path matched).
- `2` — Invalid CLI flags, invalid policy JSON/schema, or target is not a Git repository.

## Requirements

- Node.js `>=18.0.0`
- Local `git` CLI in `PATH`

## License

MIT © Sugata Patra
