export class CliArgsError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CliArgsError';
    this.code = 'CLI_ARGS_ERROR';
  }
}

/**
 * Parse CLI arguments for `diff-veto`.
 *
 * Supported forms:
 * - `diff-veto --help | -h | help`
 * - `diff-veto --version | -v | -V`
 * - `diff-veto init [--dir <path>] [--force]`
 * - `diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict]`
 *
 * @param {string[]} [argv]
 * @returns {{
 *   command: 'help' | 'version' | 'init' | 'check',
 *   help: boolean,
 *   version: boolean,
 *   options: {
 *     dir?: string | null,
 *     force?: boolean,
 *     policy?: string | null,
 *     json?: boolean,
 *     strict?: boolean
 *   }
 * }}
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
      if (sub === 'init' || sub === 'check') {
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

  if (first !== 'init' && first !== 'check') {
    throw new CliArgsError(`Unknown command: ${first}`);
  }

  const command = first;
  const options =
    command === 'init'
      ? { dir: null, force: false }
      : { dir: null, policy: null, json: false, strict: false };

  let i = 1;
  while (i < argv.length) {
    const token = argv[i];

    if (token === '--help' || token === '-h') {
      return { command, help: true, version: false, options };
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
    } else if (command === 'check' && flag === '--policy') {
      options.policy = readValue();
    } else if (command === 'check' && flag === '--json') {
      assertNoValue();
      options.json = true;
    } else if (command === 'check' && flag === '--strict') {
      assertNoValue();
      options.strict = true;
    } else {
      throw new CliArgsError(`Unknown option for "${command}": ${flag}`);
    }

    i += 1;
  }

  return { command, help: false, version: false, options };
}

/**
 * Return formatted CLI help text.
 *
 * @param {string} version
 * @param {'help' | 'init' | 'check'} [command]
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
      '  diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict]',
      '',
      'Options:',
      '  --dir <path>     Target Git repository directory (default: current directory)',
      '  --policy <path>  Path to a custom policy JSON file',
      '  --json           Output evaluation result as JSON',
      '  --strict         Treat MEDIUM risk findings as failures (exit 1)',
      '  -h, --help       Show help',
      '',
      'Exit codes:',
      '  0  LOW risk (or MEDIUM without --strict)',
      '  1  HIGH or BLOCKED risk (or MEDIUM with --strict)',
      '  2  Invalid flags, invalid policy JSON/schema, or non-Git directory',
    ].join('\n');
  }

  return [
    `diff-veto v${version} — Git diff risk firewall and policy gate`,
    '',
    'Usage:',
    '  diff-veto init [--dir <path>] [--force]',
    '  diff-veto check [--dir <path>] [--policy <path>] [--json] [--strict]',
    '  diff-veto --help',
    '  diff-veto --version',
    '',
    'Commands:',
    '  init   Create a default diff-veto.json policy file',
    '  check  Inspect staged, unstaged, and untracked Git changes against policy',
    '',
    'Global Options:',
    '  -h, --help     Show help',
    '  -v, --version  Show version number',
    '',
    'Exit codes:',
    '  0  LOW risk (or MEDIUM without --strict)',
    '  1  HIGH or BLOCKED risk (or MEDIUM with --strict)',
    '  2  Invalid flags, invalid policy JSON/schema, or non-Git directory',
  ].join('\n');
}
