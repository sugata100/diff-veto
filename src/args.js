export class CliArgsError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CliArgsError';
    this.code = 'CLI_ARGS_ERROR';
  }
}

const VALID_COMMANDS = new Set([
  'init',
  'check',
  'run',
  'hook',
  'install-hook',
  'checkpoint',
  'rollback',
  'explain',
]);
const VALID_HOOK_ADAPTERS = new Set(['claude-code']);

/**
 * Parse CLI arguments for `diff-veto`.
 *
 * Supported forms:
 * - `diff-veto --help | -h | help [command]`
 * - `diff-veto --version | -v | -V`
 * - `diff-veto init [--dir <path>] [--force]`
 * - `diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict] [--non-interactive] [--allow-override] [--reason <intent>] [--agent <name>]`
 * - `diff-veto run --reason "<why>" [--agent "<name>"] [--auto-rollback] [--strict] [--non-interactive] [--allow-override] [--dir <path>] [--policy <path>] -- <command...>`
 * - `diff-veto hook claude-code [--dir <path>] [--policy <path>]`
 * - `diff-veto install-hook [--dir <path>]`
 * - `diff-veto checkpoint [--dir <path>] [--reason <intent>] [--agent <name>]`
 * - `diff-veto rollback <checkpoint-id> [--file <path>] [--dir <path>]`
 * - `diff-veto explain [id] [--dir <path>] [--json]`
 *
 * @param {string[]} [argv]
 */
export function parseCliArgs(argv = []) {
  if (!Array.isArray(argv)) {
    throw new CliArgsError('CLI arguments must be an array.');
  }

  if (argv.length === 0) {
    return { command: 'help', help: true, version: false, options: {} };
  }

  const first = argv[0];

  if (first === '--help' || first === '-h' || first === 'help') {
    if (first === 'help' && argv.length > 1) {
      const sub = argv[1];
      if (VALID_COMMANDS.has(sub)) {
        return { command: sub, help: true, version: false, options: {} };
      }
      throw new CliArgsError(`Unknown command: ${sub}`);
    }
    return { command: 'help', help: true, version: false, options: {} };
  }

  if (first === '--version' || first === '-v' || first === '-V') {
    if (argv.length > 1) {
      throw new CliArgsError(`Unexpected argument after ${first}: ${argv[1]}`);
    }
    return { command: 'version', help: false, version: true, options: {} };
  }

  if (first.startsWith('-')) {
    throw new CliArgsError(`Unknown option: ${first}`);
  }

  if (!VALID_COMMANDS.has(first)) {
    throw new CliArgsError(`Unknown command: ${first}`);
  }

  const command = first;
  let adapter = null;
  let startIndex = 1;

  if (command === 'hook') {
    const nextToken = argv[1];
    if (nextToken === '--help' || nextToken === '-h') {
      return { command: 'hook', help: true, version: false, options: {} };
    }
    if (!nextToken || nextToken.startsWith('-')) {
      throw new CliArgsError('Missing hook adapter name. Supported adapters: claude-code');
    }
    if (!VALID_HOOK_ADAPTERS.has(nextToken)) {
      throw new CliArgsError(
        `Unknown hook adapter: ${nextToken}. Supported adapters: claude-code`,
      );
    }
    adapter = nextToken;
    startIndex = 2;
  }

  let options;
  if (command === 'init') {
    options = { dir: null, force: false };
  } else if (command === 'check') {
    options = { dir: null, policy: null, json: false, strict: false };
  } else if (command === 'run') {
    options = {
      dir: null,
      policy: null,
      reason: null,
      agent: null,
      autoRollback: false,
      strict: false,
      nonInteractive: false,
      allowOverride: false,
    };
  } else if (command === 'hook') {
    options = { dir: null, policy: null };
  } else if (command === 'checkpoint') {
    options = { dir: null, reason: null, agent: null };
  } else if (command === 'rollback') {
    options = { dir: null, file: null };
  } else if (command === 'explain') {
    options = { dir: null, json: false };
  } else {
    options = { dir: null };
  }

  const positionals = [];
  let commandArgs = [];
  let sawDoubleDash = false;
  let i = startIndex;

  while (i < argv.length) {
    const token = argv[i];

    if (token === '--help' || token === '-h') {
      const helpResult = { command, help: true, version: false, options };
      if (adapter) {
        helpResult.adapter = adapter;
      }
      return helpResult;
    }

    if (token === '--') {
      sawDoubleDash = true;
      if (command === 'run') {
        commandArgs = argv.slice(i + 1);
      } else {
        for (let j = i + 1; j < argv.length; j += 1) {
          positionals.push(argv[j]);
        }
      }
      break;
    }

    if (!token.startsWith('-')) {
      if (command === 'rollback' || command === 'explain') {
        if (positionals.length >= 1) {
          throw new CliArgsError(`Unexpected argument: ${token}`);
        }
        positionals.push(token);
        i += 1;
        continue;
      }
      if (command === 'run') {
        throw new CliArgsError(
          `Unexpected argument before "--": ${token}. Put "--" before the command to run.`,
        );
      }
      throw new CliArgsError(`Unexpected argument: ${token}`);
    }

    const eqIndex = token.indexOf('=');
    const flag = eqIndex === -1 ? token : token.slice(0, eqIndex);
    const inlineValue = eqIndex === -1 ? null : token.slice(eqIndex + 1);

    const readValue = () => {
      if (inlineValue !== null) {
        if (inlineValue.length === 0) {
          throw new CliArgsError(`Option ${flag} requires a non-empty value.`);
        }
        return inlineValue;
      }

      const next = argv[i + 1];
      if (next === undefined || next.startsWith('-')) {
        throw new CliArgsError(`Option ${flag} requires a value.`);
      }

      i += 1;
      return next;
    };

    const assertNoValue = () => {
      if (inlineValue !== null) {
        throw new CliArgsError(`Option ${flag} does not accept a value.`);
      }
    };

    if (flag === '--dir') {
      options.dir = readValue();
    } else if (command === 'init' && flag === '--force') {
      assertNoValue();
      options.force = true;
    } else if ((command === 'check' || command === 'hook' || command === 'run') && flag === '--policy') {
      options.policy = readValue();
    } else if ((command === 'check' || command === 'explain') && flag === '--json') {
      assertNoValue();
      options.json = true;
    } else if ((command === 'check' || command === 'run') && flag === '--strict') {
      assertNoValue();
      options.strict = true;
    } else if ((command === 'check' || command === 'run') && flag === '--non-interactive') {
      assertNoValue();
      options.nonInteractive = true;
    } else if ((command === 'check' || command === 'run') && flag === '--allow-override') {
      assertNoValue();
      options.allowOverride = true;
    } else if (command === 'run' && flag === '--auto-rollback') {
      assertNoValue();
      options.autoRollback = true;
    } else if ((command === 'checkpoint' || command === 'check' || command === 'run') && flag === '--reason') {
      options.reason = readValue();
    } else if ((command === 'checkpoint' || command === 'check' || command === 'run') && flag === '--agent') {
      options.agent = readValue();
    } else if (command === 'rollback' && flag === '--file') {
      options.file = readValue();
    } else {
      throw new CliArgsError(`Unknown option for "${command}": ${flag}`);
    }

    i += 1;
  }

  if (command === 'run') {
    if (!options.reason || options.reason.trim().length === 0) {
      throw new CliArgsError(
        'Option --reason is required for "run". Usage: diff-veto run --reason "<why>" [options] -- <command...>',
      );
    }
    if (!sawDoubleDash || commandArgs.length === 0) {
      throw new CliArgsError(
        'Missing command after "--". Usage: diff-veto run --reason "<why>" [options] -- <command...>',
      );
    }
    return {
      command: 'run',
      commandArgs,
      help: false,
      version: false,
      options,
    };
  }

  if (command !== 'rollback' && command !== 'explain' && positionals.length > 0) {
    throw new CliArgsError(`Unexpected argument: ${positionals[0]}`);
  }

  if (command === 'rollback') {
    if (positionals.length === 0) {
      throw new CliArgsError(
        'Missing checkpoint ID. Usage: diff-veto rollback <checkpoint-id> [--file <path>] [--dir <path>]',
      );
    }
    if (positionals.length > 1) {
      throw new CliArgsError(`Unexpected argument: ${positionals[1]}`);
    }
    return {
      command: 'rollback',
      checkpointId: positionals[0],
      help: false,
      version: false,
      options,
    };
  }

  if (command === 'explain') {
    if (positionals.length > 1) {
      throw new CliArgsError(`Unexpected argument: ${positionals[1]}`);
    }
    return {
      command: 'explain',
      id: positionals[0] || null,
      help: false,
      version: false,
      options,
    };
  }

  const result = { command, help: false, version: false, options };
  if (adapter) {
    result.adapter = adapter;
  }
  return result;
}

/**
 * Return formatted CLI help text.
 *
 * @param {string} version
 * @param {'help' | 'init' | 'check' | 'run' | 'hook' | 'install-hook' | 'checkpoint' | 'rollback' | 'explain'} [command]
 * @returns {string}
 */
export function getHelpText(version, command = 'help') {
  if (command === 'init') {
    return [
      `diff-veto v${version} - initialize policy configuration`,
      '',
      'Usage:',
      '  diff-veto init [--dir <path>] [--force]',
      '',
      'Options:',
      '  --dir <path>   Target directory for diff-veto.json (default: current directory)',
      '  --force        Overwrite an existing diff-veto.json file',
      '  -h, --help     Show help',
    ].join('\n');
  }

  if (command === 'check') {
    return [
      `diff-veto v${version} - evaluate Git changes against diff-veto policy`,
      '',
      'Usage:',
      '  diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict] [--non-interactive] [--allow-override] [--reason <intent>] [--agent <name>]',
      '',
      'Options:',
      '  --dir <path>       Target Git repository directory (default: current directory)',
      '  --policy <path>    Path to a custom policy JSON file',
      '  --json             Output evaluation result as JSON (non-interactive)',
      '  --strict           Treat MEDIUM risk findings as failures (exit 1)',
      '  --non-interactive  Fail closed without prompting on HIGH/BLOCKED findings',
      '  --allow-override   Allow interactive TTY override prompt on BLOCKED findings',
      '  --reason <intent>  Optional intent/reason recorded in .diff-veto/audit.jsonl',
      '  --agent <name>     Optional agent name recorded in .diff-veto/audit.jsonl',
      '  -h, --help         Show help',
      '',
      'Exit codes:',
      '  0  LOW risk (or MEDIUM without --strict, or approved via interactive gate)',
      '  1  HIGH or BLOCKED risk (or MEDIUM with --strict)',
      '  2  Invalid flags, invalid policy JSON/schema, or non-Git directory',
    ].join('\n');
  }

  if (command === 'run') {
    return [
      `diff-veto v${version} - wrap a command with pre-run checkpoint and post-run policy gate`,
      '',
      'Usage:',
      '  diff-veto run --reason "<why>" [--agent "<name>"] [--auto-rollback] [--strict] [--non-interactive] [--allow-override] [--dir <path>] [--policy <path>] -- <command...>',
      '',
      'Options:',
      '  --reason <why>     Required intent description recorded with the checkpoint and audit log',
      '  --agent <name>     Optional agent or actor name recorded in the audit log',
      '  --auto-rollback    Automatically roll back to the pre-run checkpoint if blocked or rejected',
      '  --strict           Treat MEDIUM risk findings as failures (exit 1)',
      '  --non-interactive  Fail closed without prompting on HIGH/BLOCKED findings',
      '  --allow-override   Allow interactive TTY override prompt on BLOCKED findings',
      '  --dir <path>       Target Git repository directory (default: current directory)',
      '  --policy <path>    Path to a custom policy JSON file',
      '  -h, --help         Show help',
      '',
      'Exit codes:',
      '  0  Policy allowed (or approved) and wrapped command exited 0',
      '  1  Policy blocked/rejected (or wrapped command exited 1)',
      '  2  Invalid flags, invalid policy JSON/schema, missing command, or non-Git directory',
    ].join('\n');
  }

  if (command === 'hook') {
    return [
      `diff-veto v${version} - pre-write / pre-execution tool hook adapters`,
      '',
      'Usage:',
      '  diff-veto hook claude-code [--dir <path>] [--policy <path>]',
      '',
      'Adapters:',
      '  claude-code      Read Claude Code JSON tool-call payload from stdin and emit JSON decision',
      '',
      'Options:',
      '  --dir <path>     Target Git repository directory (default: current directory)',
      '  --policy <path>  Path to a custom policy JSON file',
      '  -h, --help       Show help',
      '',
      'Exit codes:',
      '  0  Valid hook evaluation completed (decision written to stdout as JSON)',
      '  2  Invalid flags, invalid/empty stdin JSON, invalid policy, or non-Git directory',
    ].join('\n');
  }

  if (command === 'install-hook') {
    return [
      `diff-veto v${version} - install Git pre-commit hook`,
      '',
      'Usage:',
      '  diff-veto install-hook [--dir <path>]',
      '',
      'Options:',
      '  --dir <path>   Target Git repository directory (default: current directory)',
      '  -h, --help     Show help',
    ].join('\n');
  }

  if (command === 'checkpoint') {
    return [
      `diff-veto v${version} - create a non-destructive Git snapshot checkpoint`,
      '',
      'Usage:',
      '  diff-veto checkpoint [--dir <path>] [--reason "<intent>"] [--agent "<name>"]',
      '',
      'Options:',
      '  --dir <path>       Target Git repository directory (default: current directory)',
      '  --reason <intent>  Intent or description recorded with the checkpoint',
      '  --agent <name>     Agent or actor name recorded in the audit log',
      '  -h, --help         Show help',
    ].join('\n');
  }

  if (command === 'rollback') {
    return [
      `diff-veto v${version} - restore working tree or a single file to a checkpoint`,
      '',
      'Usage:',
      '  diff-veto rollback <checkpoint-id> [--file <path>] [--dir <path>]',
      '',
      'Options:',
      '  --file <path>  Restore or remove only the specified file relative to repo root',
      '  --dir <path>   Target Git repository directory (default: current directory)',
      '  -h, --help     Show help',
    ].join('\n');
  }

  if (command === 'explain') {
    return [
      `diff-veto v${version} - inspect recorded diff-veto audit timeline entries`,
      '',
      'Usage:',
      '  diff-veto explain [id] [--dir <path>] [--json]',
      '',
      'Options:',
      '  --dir <path>   Target Git repository directory (default: current directory)',
      '  --json         Output matching audit entry as JSON',
      '  -h, --help     Show help',
    ].join('\n');
  }

  return [
    `diff-veto v${version} - Git diff risk firewall and policy gate`,
    '',
    'Usage:',
    '  diff-veto init [--dir <path>] [--force]',
    '  diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict] [--non-interactive] [--allow-override]',
    '  diff-veto run --reason "<why>" [--agent "<name>"] [--auto-rollback] [--strict] [--non-interactive] [--allow-override] [--dir <path>] [--policy <path>] -- <command...>',
    '  diff-veto hook claude-code [--dir <path>] [--policy <path>]',
    '  diff-veto install-hook [--dir <path>]',
    '  diff-veto checkpoint [--dir <path>] [--reason "<intent>"] [--agent "<name>"]',
    '  diff-veto rollback <checkpoint-id> [--file <path>] [--dir <path>]',
    '  diff-veto explain [id] [--dir <path>] [--json]',
    '  diff-veto --help',
    '  diff-veto --version',
    '',
    'Commands:',
    '  init          Create a default diff-veto.json policy file and ignore .diff-veto/',
    '  check         Inspect staged, unstaged, and untracked Git changes against policy',
    '  run           Checkpoint, run a command/agent, evaluate diffs, and optionally roll back',
    '  hook          Evaluate AI agent tool-call JSON payloads before disk writes',
    '  install-hook  Install a portable Git pre-commit hook (backing up any existing hook)',
    '  checkpoint    Snapshot tracked + untracked files under refs/diff-veto/<id>',
    '  rollback      Restore a single file or entire working tree to a checkpoint',
    '  explain       Show human-readable or JSON timeline from .diff-veto/audit.jsonl',
    '',
    'Global Options:',
    '  -h, --help     Show help',
    '  -v, --version  Show version number',
    '',
    'Exit codes:',
    '  0  Success / LOW risk (or MEDIUM without --strict, or approved interactively)',
    '  1  HIGH or BLOCKED risk (or MEDIUM with --strict)',
    '  2  Invalid flags, invalid policy/stdin JSON, missing checkpoint, or non-Git directory',
  ].join('\n');
}
