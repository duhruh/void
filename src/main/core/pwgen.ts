import { randomInt } from 'crypto';
import { PASSPHRASE_WORDLIST } from './wordlist';

export { PASSPHRASE_WORDLIST };

const LOWER_CHARS = 'abcdefghijklmnopqrstuvwxyz';
const UPPER_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const DIGIT_CHARS = '0123456789';
const SYMBOL_CHARS = '!@#$%^&*()-_=+[]{};:,.<>?/';
const AMBIGUOUS_REGEX = /[lI1O0|`'"]/g;

const DEFAULT_LENGTH = 20;
const DEFAULT_WORD_COUNT = 5;
const DEFAULT_COUNT = 1;
const MIN_LENGTH = 1;
const MAX_LENGTH = 256;
const MIN_WORD_COUNT = 1;
const MAX_WORD_COUNT = 32;
const MAX_COUNT = 50;

export interface PasswordOptions {
  length?: number;
  useLower?: boolean;
  useUpper?: boolean;
  useDigits?: boolean;
  useSymbols?: boolean;
  avoidAmbiguous?: boolean;
  excludedChars?: string;
  allowedSymbols?: string;
}

export interface PassphraseOptions {
  wordCount?: number;
  separator?: string;
  capitalize?: boolean;
  includeNumber?: boolean;
}

export interface ParsedPwgenArgs {
  mode: 'password' | 'passphrase';
  length: number;
  wordCount: number;
  count: number;
  onePerLine: boolean;
  useUpper: boolean;
  useDigits: boolean;
  useSymbols: boolean;
  avoidAmbiguous: boolean;
  separator: string;
  capitalize: boolean;
  includeNumber: boolean;
}

function clampInt(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(value)));
}

function stripAmbiguous(chars: string): string {
  return chars.replace(AMBIGUOUS_REGEX, '');
}

function fisherYatesShuffle<T>(items: T[]): T[] {
  for (let i = items.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    const tmp = items[i];
    items[i] = items[j];
    items[j] = tmp;
  }
  return items;
}

/**
 * Generate a cryptographically secure random password using Node's crypto.randomInt.
 * Guarantees at least one character from each enabled character class when length allows.
 */
export function generateCsprngPassword(options: PasswordOptions = {}): string {
  const length = clampInt(options.length ?? DEFAULT_LENGTH, MIN_LENGTH, MAX_LENGTH, DEFAULT_LENGTH);
  const avoidAmbiguous = Boolean(options.avoidAmbiguous);
  const hasExplicitExclusions =
    typeof options.excludedChars === 'string' && options.excludedChars.length > 0;
  const excludedSet = hasExplicitExclusions ? new Set(options.excludedChars!.split('')) : null;
  const symbolPool =
    typeof options.allowedSymbols === 'string' ? options.allowedSymbols : SYMBOL_CHARS;

  const filter = (s: string) => {
    let out = avoidAmbiguous ? stripAmbiguous(s) : s;
    if (excludedSet) {
      out = out
        .split('')
        .filter((ch) => !excludedSet.has(ch))
        .join('');
    }
    return out;
  };

  const classes: string[] = [];
  if (options.useLower !== false) classes.push(filter(LOWER_CHARS));
  if (options.useUpper !== false) classes.push(filter(UPPER_CHARS));
  if (options.useDigits !== false) classes.push(filter(DIGIT_CHARS));
  if (options.useSymbols === true) classes.push(filter(symbolPool));

  const validClasses = classes.filter((c) => c.length > 0);
  if (validClasses.length === 0) {
    if (hasExplicitExclusions || typeof options.allowedSymbols === 'string') {
      throw new Error('Password constraints leave no available character classes.');
    }
    validClasses.push(filter(LOWER_CHARS) || LOWER_CHARS);
  }

  const alphabet = validClasses.join('');
  const chars: string[] = [];

  // Guarantee at least one char from each enabled class when length permits
  if (length >= validClasses.length) {
    for (const cls of validClasses) {
      chars.push(cls[randomInt(cls.length)]);
    }
  }

  while (chars.length < length) {
    chars.push(alphabet[randomInt(alphabet.length)]);
  }

  return fisherYatesShuffle(chars).join('');
}

/**
 * Generate a cryptographically secure diceware / xkcd passphrase using crypto.randomInt.
 */
export function generatePassphrase(options: PassphraseOptions = {}): string {
  const wordCount = clampInt(
    options.wordCount ?? DEFAULT_WORD_COUNT,
    MIN_WORD_COUNT,
    MAX_WORD_COUNT,
    DEFAULT_WORD_COUNT
  );
  const separator = options.separator ?? '-';
  const words: string[] = [];

  for (let i = 0; i < wordCount; i++) {
    let word = PASSPHRASE_WORDLIST[randomInt(PASSPHRASE_WORDLIST.length)];
    if (options.capitalize) {
      word = word.charAt(0).toUpperCase() + word.slice(1);
    }
    words.push(word);
  }

  let result = words.join(separator);
  if (options.includeNumber) {
    result += `${separator}${randomInt(10)}`;
  }
  return result;
}

/**
 * Split an argument string into tokens while preserving single- or double-quoted values
 * (e.g., `--sep " "` -> `['--sep', ' ']`, `--sep=" "` -> `['--sep= ']`).
 */
export function tokenizePwgenArgs(input: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;
  let tokenStarted = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];

    if (quote !== null) {
      if (ch === '\\' && i + 1 < input.length && (input[i + 1] === quote || input[i + 1] === '\\')) {
        current += input[++i];
      } else if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      tokenStarted = true;
      continue;
    }

    if (/\s/.test(ch)) {
      if (tokenStarted) {
        tokens.push(current);
        current = '';
        tokenStarted = false;
      }
      continue;
    }

    current += ch;
    tokenStarted = true;
  }

  if (tokenStarted) {
    tokens.push(current);
  }
  return tokens;
}

/**
 * Parse Void / gopass pwgen argument tokens into structured options.
 */
export function parsePwgenArgs(args: string[]): ParsedPwgenArgs {
  const parsed: ParsedPwgenArgs = {
    mode: 'password',
    length: DEFAULT_LENGTH,
    wordCount: DEFAULT_WORD_COUNT,
    count: DEFAULT_COUNT,
    onePerLine: false,
    useUpper: true,
    useDigits: true,
    useSymbols: false,
    avoidAmbiguous: false,
    separator: '-',
    capitalize: false,
    includeNumber: false,
  };

  const positionals: number[] = [];
  let stopFlags = false;

  const sepPrefixes = ['--sep=', '--xkcdsep=', '--xkcd-sep=', '--separator=', '--xs='];
  const langPrefixes = ['--lang=', '--xkcdlang=', '--xkcd-lang=', '--xl='];

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (!token) continue;

    if (!stopFlags && token === '--') {
      stopFlags = true;
      continue;
    }

    if (!stopFlags && token.startsWith('--')) {
      const matchedSepPrefix = sepPrefixes.find((prefix) => token.startsWith(prefix));
      const matchedLangPrefix = langPrefixes.find((prefix) => token.startsWith(prefix));

      if (token === '--symbols' || token === '--secure') {
        parsed.useSymbols = true;
      } else if (token === '--no-numerals' || token === '--no-digits') {
        parsed.useDigits = false;
      } else if (token === '--numerals' || token === '--digits') {
        parsed.useDigits = true;
      } else if (token === '--no-capitalize' || token === '--no-caps') {
        parsed.useUpper = false;
      } else if (token === '--capitalize') {
        parsed.useUpper = true;
        parsed.capitalize = true;
      } else if (token === '--ambiguous' || token === '--no-ambiguous') {
        parsed.avoidAmbiguous = true;
      } else if (token === '--xkcd' || token === '--passphrase') {
        parsed.mode = 'passphrase';
      } else if (token === '--one-per-line') {
        parsed.onePerLine = true;
      } else if (matchedSepPrefix) {
        parsed.mode = 'passphrase';
        parsed.separator = token.slice(matchedSepPrefix.length);
      } else if (
        token === '--sep' ||
        token === '--xkcdsep' ||
        token === '--xkcd-sep' ||
        token === '--separator' ||
        token === '--xs'
      ) {
        parsed.mode = 'passphrase';
        if (i + 1 < args.length) {
          parsed.separator = args[++i];
        }
      } else if (token === '--xkcdcapitalize' || token === '--xkcd-capitalize' || token === '--xc') {
        parsed.mode = 'passphrase';
        parsed.capitalize = true;
      } else if (token === '--xkcdnumbers' || token === '--xkcd-numbers' || token === '--xn') {
        parsed.mode = 'passphrase';
        parsed.includeNumber = true;
      } else if (matchedLangPrefix) {
        parsed.mode = 'passphrase';
        // Gracefully accept language flag; built-in list is English.
      } else if (
        token === '--lang' ||
        token === '--xkcdlang' ||
        token === '--xkcd-lang' ||
        token === '--xl'
      ) {
        parsed.mode = 'passphrase';
        if (i + 1 < args.length) {
          i++; // skip unsupported language value gracefully
        }
      }
      continue;
    }

    if (!stopFlags && token.startsWith('-') && token.length > 1) {
      // Support bundled short flags like `-1yB`, `-0A`, or `-x`
      const flags = token.slice(1);
      for (const ch of flags) {
        if (ch === '1') {
          parsed.onePerLine = true;
        } else if (ch === 'y' || ch === 's') {
          parsed.useSymbols = true;
        } else if (ch === '0') {
          parsed.useDigits = false;
        } else if (ch === 'n') {
          // Preserve alphanumeric numerals with no symbols
          parsed.useDigits = true;
          parsed.useSymbols = false;
        } else if (ch === 'A') {
          parsed.useUpper = false;
        } else if (ch === 'B') {
          parsed.avoidAmbiguous = true;
        } else if (ch === 'c') {
          parsed.useUpper = true;
        } else if (ch === 'x') {
          parsed.mode = 'passphrase';
        }
      }
      continue;
    }

    if (/^\d+$/.test(token)) {
      const num = parseInt(token, 10);
      if (num > 0) {
        positionals.push(num);
      }
    }
  }

  if (parsed.mode === 'passphrase') {
    if (positionals.length >= 1) {
      parsed.wordCount = clampInt(positionals[0], MIN_WORD_COUNT, MAX_WORD_COUNT, DEFAULT_WORD_COUNT);
    }
    if (positionals.length >= 2) {
      parsed.count = clampInt(positionals[1], 1, MAX_COUNT, DEFAULT_COUNT);
    }
  } else {
    if (positionals.length >= 1) {
      parsed.length = clampInt(positionals[0], MIN_LENGTH, MAX_LENGTH, DEFAULT_LENGTH);
    }
    if (positionals.length >= 2) {
      parsed.count = clampInt(positionals[1], 1, MAX_COUNT, DEFAULT_COUNT);
    }
  }

  return parsed;
}

/**
 * Generate one or more passwords/passphrases from a Void / gopass pwgen argument string or array.
 * Requires zero external CLI binaries.
 */
export function generatePasswordFromArgs(argsOrStr: string | string[] = ''): string {
  const args = Array.isArray(argsOrStr)
    ? argsOrStr
    : tokenizePwgenArgs(argsOrStr);

  const opts = parsePwgenArgs(args);
  const results: string[] = [];

  for (let i = 0; i < opts.count; i++) {
    if (opts.mode === 'passphrase') {
      results.push(
        generatePassphrase({
          wordCount: opts.wordCount,
          separator: opts.separator,
          capitalize: opts.capitalize,
          includeNumber: opts.includeNumber,
        })
      );
    } else {
      results.push(
        generateCsprngPassword({
          length: opts.length,
          useUpper: opts.useUpper,
          useDigits: opts.useDigits,
          useSymbols: opts.useSymbols,
          avoidAmbiguous: opts.avoidAmbiguous,
        })
      );
    }
  }

  const delimiter = opts.onePerLine || opts.mode === 'passphrase' ? '\n' : ' ';
  return results.join(delimiter);
}
