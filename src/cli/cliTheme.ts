import boxen from 'boxen';
import chalk from 'chalk';
import figlet from 'figlet';
import figures from 'figures';

type GradientFn = { (text: string): string; multiline: (text: string) => string };
// eslint-disable-next-line @typescript-eslint/no-var-requires
const gradient = require('gradient-string') as (colors: string[]) => GradientFn;

// Pre-register importable figlet fonts so bundling via esbuild needs zero runtime filesystem reads.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const ansiShadowFontModule = require('figlet/importable-fonts/ANSI Shadow.js');
// eslint-disable-next-line @typescript-eslint/no-var-requires
const standardFontModule = require('figlet/importable-fonts/Standard.js');

const ansiShadowFont: string =
  typeof ansiShadowFontModule === 'string'
    ? ansiShadowFontModule
    : ansiShadowFontModule.default;
const standardFont: string =
  typeof standardFontModule === 'string'
    ? standardFontModule
    : standardFontModule.default;

figlet.parseFont('ANSI Shadow', ansiShadowFont);
figlet.parseFont('Standard', standardFont);

export interface CliThemeOptions {
  color?: boolean;
  ascii?: boolean;
}

const VOID_GRADIENT = gradient(['#C084FC', '#818CF8', '#22D3EE']);

export function supportsColor(stream: { isTTY?: boolean } | undefined = process.stderr): boolean {
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') {
    return true;
  }
  if (process.env.NO_COLOR !== undefined) {
    return false;
  }
  return Boolean(stream?.isTTY);
}

export function symbols(ascii = false) {
  if (ascii) {
    return {
      dot: '*',
      online: '+',
      offline: 'o',
      bullet: '-',
      pointer: '>',
      arrowRight: '->',
      warning: '!',
      error: 'x',
      corner: '+',
      sep: '|',
      check: '+',
    };
  }
  return {
    dot: '◆',
    online: '●',
    offline: '○',
    bullet: '•',
    pointer: '▸',
    arrowRight: '→',
    warning: '▲',
    error: figures.cross,
    corner: '└',
    sep: '·',
    check: figures.tick,
  };
}

export function style(enabled: boolean) {
  const c = new chalk.Instance({ level: enabled ? 3 : 0 });
  return {
    bold: (s: string) => c.bold(s),
    dim: (s: string) => c.dim(s),
    violet: (s: string) => c.hex('#B599FF')(s),
    cyan: (s: string) => c.hex('#38BDF8')(s),
    emerald: (s: string) => c.hex('#34D399')(s),
    amber: (s: string) => c.hex('#FBBF24')(s),
    rose: (s: string) => c.hex('#FB7185')(s),
    silver: (s: string) => c.hex('#CBD5E1')(s),
    gradient: (s: string) => (enabled ? VOID_GRADIENT.multiline(s) : s),
  };
}

export function renderVoidBanner(opts: {
  version?: string;
  subtitle?: string;
  color?: boolean;
  ascii?: boolean;
} = {}): string {
  const color = opts.color ?? supportsColor(process.stdout);
  const ascii = opts.ascii ?? false;
  const s = style(color);
  const sym = symbols(ascii);

  const fontName = ascii ? 'Standard' : 'ANSI Shadow';
  const rawArt = figlet.textSync('VOID', { font: fontName });
  const trimmedLines = rawArt.split('\n').filter((line) => line.trimEnd().length > 0);
  const indentedArt = trimmedLines.map((line) => `  ${line.trimEnd()}`).join('\n');
  const styledArt = color && !ascii ? VOID_GRADIENT.multiline(indentedArt) : s.bold(indentedArt);

  const tagline = opts.subtitle ?? 'Local-first, post-quantum secrets broker';
  const versionPart = opts.version ? `v${opts.version} ${sym.sep} ` : '';
  const meta = `  ${s.violet(s.bold(sym.dot))} ${s.silver(`${versionPart}${tagline}`)}`;

  return `\n${styledArt}\n\n${meta}\n`;
}

export function renderCard(
  title: string,
  bodyLines: string[],
  opts: {
    color: boolean;
    ascii?: boolean;
    accent?: 'violet' | 'emerald' | 'amber' | 'cyan';
  }
): string {
  const s = style(opts.color);
  const accent = opts.accent ?? 'violet';
  const titleStyled =
    accent === 'emerald'
      ? s.emerald(s.bold(title))
      : accent === 'amber'
        ? s.amber(s.bold(title))
        : accent === 'cyan'
          ? s.cyan(s.bold(title))
          : s.violet(s.bold(title));

  const content = [titleStyled, ...bodyLines].join('\n');
  if (opts.ascii) {
    const border = '+' + '-'.repeat(60) + '+';
    const wrapped = [title, ...bodyLines].map((l) => `  ${l}`);
    return [`  ${border}`, ...wrapped.map((l) => `  | ${l}`), `  ${border}`].join('\n');
  }

  const borderColor =
    accent === 'emerald'
      ? '#10B981'
      : accent === 'amber'
        ? '#F59E0B'
        : accent === 'cyan'
          ? '#38BDF8'
          : '#7C3AED';

  const boxed = boxen(content, {
    padding: { top: 0, bottom: 0, left: 1, right: 1 },
    margin: { top: 0, bottom: 0, left: 2, right: 0 },
    borderStyle: 'round',
    borderColor: opts.color ? borderColor : undefined,
  });
  return boxed;
}

export function renderCompactHeader(opts: {
  title?: string;
  color?: boolean;
  ascii?: boolean;
} = {}): string {
  const color = opts.color ?? supportsColor(process.stderr);
  const ascii = opts.ascii ?? false;
  const s = style(color);
  const sym = symbols(ascii);
  const mark = s.gradient(`${sym.dot} void`);
  if (!opts.title) {
    return mark;
  }
  return `${mark} ${s.dim(sym.sep)} ${s.silver(opts.title)}`;
}
