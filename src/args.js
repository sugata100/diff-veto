export class CliArgsError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CliArgsError';
    this.code = 'CLI_ARGS_ERROR';
  }
}

const VALID_COMMANDS = new Set(['init', 'check', 'hook', 'install-hook']);
const VALID_HOOK_ADAPTERS = new Set(['claude-code']);

/**
 * Parse CLI arguments for `diff-veto`.
 *
 * Supported forms:
 * - `diff-veto --help | -h | help [command]`
 * - `diff-veto --version | -v | -V`
 * - `diff-veto init [--dir <path>] [--force]`
 * - `diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict] [--non-interactive] [--allow-override]`
 * - `diff-veto hook claude-code [--dir <path>] [--policy <path>]`
 * - `diff-veto install-hook [--dir <path>]`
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
  } else if (command === 'hook') {
    options = { dir: null, policy: null };
  } else {
    options = { dir: null };
  }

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
      if (i + 1 < argv.length) {
        throw new CliArgsError(`Unexpected argument: ${argv[i + 1]}`);
      }
      break;
    }

    if (!token.startsWith('-')) {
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
    } else if ((command === 'check' || command === 'hook') && flag === '--policy') {
      options.policy = readValue();
    } else if (command === 'check' && flag === '--json') {
      assertNoValue();
      options.json = true;
    } else if (command === 'check' && flag === '--strict') {
      assertNoValue();
      options.strict = true;
    } else if (command === 'check' && flag === '--non-interactive') {
      assertNoValue();
      options.nonInteractive = true;
    } else if (command === 'check' && flag === '--allow-override') {
      assertNoValue();
      options.allowOverride = true;
    } else {
      throw new CliArgsError(`Unknown option for "${command}": ${flag}`);
    }

    i += 1;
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
 * @param {'help' | 'init' | 'check' | 'hook' | 'install-hook'} [command]
 * @returns {string}
 */
export function getHelpText(version, command = 'help') {
  if (command === 'init') {
    return [
      `diff-veto v${version} — initialize policy configuration`,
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
      `diff-veto v${version} — evaluate Git changes against diff-veto policy`,
      '',
      'Usage:',
      '  diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict] [--non-interactive] [--allow-override]',
      '',
      'Options:',
      '  --dir <path>       Target Git repository directory (default: current directory)',
      '  --policy <path>    Path to a custom policy JSON file',
      '  --json             Output evaluation result as JSON (non-interactive)',
      '  --strict           Treat MEDIUM risk findings as failures (exit 1)',
      '  --non-interactive  Fail closed without prompting on HIGH/BLOCKED findings',
      '  --allow-override   Allow interactive TTY override prompt on BLOCKED findings',
      '  -h, --help         Show help',
      '',
      'Exit codes:',
      '  0  LOW risk (or MEDIUM without --strict, or approved via interactive gate)',
      '  1  HIGH or BLOCKED risk (or MEDIUM with --strict)',
      '  2  Invalid flags, invalid policy JSON/schema, or non-Git directory',
    ].join('\n');
  }

  if (command === 'hook') {
    return [
      `diff-veto v${version} — pre-write / pre-execution tool hook adapters`,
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
      `diff-veto v${version} — install Git pre-commit hook`,
      '',
      'Usage:',
      '  diff-veto install-hook [--dir <path>]',
      '',
      'Options:',
      '  --dir <path>   Target Git repository directory (default: current directory)',
      '  -h, --help     Show help',
    ].join('\n');
  }

  return [
    `diff-veto v${version} — Git diff risk firewall and policy gate`,
    '',
    'Usage:',
    '  diff-veto init [--dir <path>] [--force]',
    '  diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict] [--non-interactive] [--allow-override]',
    '  diff-veto hook claude-code [--dir <path>] [--policy <path>]',
    '  diff-veto install-hook [--dir <path>]',
    '  diff-veto --help',
    '  diff-veto --version',
    '',
    'Commands:',
    '  init          Create a default diff-veto.json policy file',
    '  check         Inspect staged, unstaged, and untracked Git changes against policy',
    '  hook          Evaluate AI agent tool-call JSON payloads before disk writes',
    '  install-hook  Install a portable Git pre-commit hook (backing up any existing hook)',
    '',
    'Global Options:',
    '  -h, --help     Show help',
    '  -v, --version  Show version number',
    '',
    'Exit codes:',
    '  0  LOW risk (or MEDIUM without --strict, or approved via interactive gate)',
    '  1  HIGH or BLOCKED risk (or MEDIUM with --strict)',
    '  2  Invalid flags, invalid policy/stdin JSON, or non-Git directory',
  ].join('\n');
}
