export interface CliThemeOptions {
  color?: boolean;
  ascii?: boolean;
}

const ANSI_RESET = '\x1b[0m';
const ANSI_BOLD = '\x1b[1m';
const ANSI_DIM = '\x1b[2m';

// Obsidian / Spectral Light truecolor accents
const GRADIENT_STOPS: ReadonlyArray<readonly [number, number, number]> = [
  [124, 58, 237],   // #7C3AED Deep Violet
  [167, 139, 250],  // #A78BFA Soft Violet
  [181, 153, 255],  // #B599FF Spectral Lavender
  [56, 189, 248],   // #38BDF8 Horizon Cyan
  [60, 211, 193],   // #3CD3C1 Singularity Teal
];

export function supportsColor(stream: { isTTY?: boolean } | undefined = process.stderr): boolean {
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') {
    return true;
  }
  if (process.env.NO_COLOR !== undefined) {
    return false;
  }
  return Boolean(stream?.isTTY);
}

function rgb(r: number, g: number, b: number, text: string, enabled: boolean): string {
  if (!enabled) return text;
  return `\x1b[38;2;${r};${g};${b}m${text}${ANSI_RESET}`;
}

function interpolateGradient(t: number): readonly [number, number, number] {
  const clamped = Math.max(0, Math.min(1, t));
  const scaled = clamped * (GRADIENT_STOPS.length - 1);
  const idx = Math.min(GRADIENT_STOPS.length - 2, Math.floor(scaled));
  const frac = scaled - idx;
  const [r1, g1, b1] = GRADIENT_STOPS[idx];
  const [r2, g2, b2] = GRADIENT_STOPS[idx + 1];
  return [
    Math.round(r1 + (r2 - r1) * frac),
    Math.round(g1 + (g2 - g1) * frac),
    Math.round(b1 + (b2 - b1) * frac),
  ];
}

export function gradientLine(line: string, enabled: boolean): string {
  if (!enabled || line.length === 0) return line;
  const len = Math.max(1, line.length - 1);
  let out = '';
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === ' ') {
      out += ch;
      continue;
    }
    const [r, g, b] = interpolateGradient(i / len);
    out += `\x1b[38;2;${r};${g};${b}m${ch}`;
  }
  return `${out}${ANSI_RESET}`;
}

export function style(enabled: boolean) {
  return {
    bold: (s: string) => (enabled ? `${ANSI_BOLD}${s}${ANSI_RESET}` : s),
    dim: (s: string) => (enabled ? `${ANSI_DIM}${s}${ANSI_RESET}` : s),
    violet: (s: string) => rgb(181, 153, 255, s, enabled),
    cyan: (s: string) => rgb(56, 189, 248, s, enabled),
    emerald: (s: string) => rgb(52, 211, 153, s, enabled),
    amber: (s: string) => rgb(251, 191, 36, s, enabled),
    rose: (s: string) => rgb(251, 113, 133, s, enabled),
    silver: (s: string) => rgb(203, 213, 225, s, enabled),
    gradient: (s: string) => gradientLine(s, enabled),
  };
}

const SINGULARITY_BANNER_UNICODE: readonly string[] = [
  '      .::++++::.        ██╗   ██╗ ██████╗ ██╗██████╗ ',
  '    .++        ++.      ██║   ██║██╔═══██╗██║██╔══██╗',
  '   :+    .::.    +:     ██║   ██║██║   ██║██║██║  ██║',
  '   +:   :(◉):    :+     ╚██╗ ██╔╝██║   ██║██║██║  ██║',
  '   :+    \'::\'    +:      ╚████╔╝ ╚██████╔╝██║██████╔╝',
  '    .++        ++.        ╚═══╝   ╚═════╝ ╚═╝╚═════╝ ',
  '      \'::++++::\'',
];

const SINGULARITY_BANNER_ASCII: readonly string[] = [
  '      .::++++::.        __     __   ___   ___  ____  ',
  '    .++        ++.      \\ \\   / /  / _ \\ |_ _||  _ \\ ',
  '   :+    .::.    +:      \\ \\ / /  | | | | | | | | | |',
  '   +:   :(o):    :+       \\ V /   | |_| | | | | |_| |',
  '   :+    \'::\'    +:        \\_/     \\___/ |___||____/ ',
  '    .++        ++.                                   ',
  '      \'::++++::\'',
];

export function renderVoidBanner(opts: {
  version?: string;
  subtitle?: string;
  color?: boolean;
  ascii?: boolean;
} = {}): string {
  const color = opts.color ?? supportsColor(process.stdout);
  const s = style(color);
  const art = opts.ascii ? SINGULARITY_BANNER_ASCII : SINGULARITY_BANNER_UNICODE;
  const lines = art.map((line) => s.gradient(line));
  const versionTag = opts.version ? `v${opts.version}` : '';
  const tagline =
    opts.subtitle ??
    'Local-first secrets vault · Zero-exposure runtime · AI agent broker';
  const metaLine = versionTag
    ? `  ${s.dim('──────────────────────────────────────────────────────────')}\n  ${s.violet(s.bold('◉'))} ${s.silver(tagline)} ${s.dim(versionTag)}`
    : `  ${s.dim('──────────────────────────────────────────────────────────')}\n  ${s.violet(s.bold('◉'))} ${s.silver(tagline)}`;

  return `\n${lines.join('\n')}\n${metaLine}\n`;
}

export function renderCompactHeader(opts: {
  title?: string;
  color?: boolean;
} = {}): string {
  const color = opts.color ?? supportsColor(process.stderr);
  const s = style(color);
  const mark = s.gradient('◉ VOID');
  if (!opts.title) {
    return mark;
  }
  return `${mark} ${s.dim('·')} ${s.silver(opts.title)}`;
}
