import { describe, expect, it } from 'vitest';
import { renderCard, renderCompactHeader, renderVoidBanner, style } from './cliTheme';

describe('cliTheme', () => {
  it('renders figlet Void banner with and without ANSI color', () => {
    const plain = renderVoidBanner({ version: '3.2.0', color: false, ascii: true });
    expect(plain).toContain('v3.2.0');
    expect(plain).toContain('___');
    expect(plain).not.toContain('.::++++::.');
    expect(plain).not.toContain('\x1b[');

    const colored = renderVoidBanner({ version: '3.2.0', color: true });
    expect(colored).toContain('v3.2.0');
    expect(colored).toContain('\x1b[');
    expect(colored).not.toContain('.::++++::.');
    expect(colored).toContain('◆');
  });

  it('renders rounded cards and ASCII fallback cards cleanly', () => {
    const box = renderCard('COMMANDS', ['void status'], { color: false, accent: 'violet' });
    expect(box).toContain('╭');
    expect(box).toContain('COMMANDS');
    expect(box).toContain('void status');

    const asciiBox = renderCard('COMMANDS', ['void status'], { color: false, ascii: true });
    expect(asciiBox).toContain('+---');
    expect(asciiBox).toContain('COMMANDS');
    expect(asciiBox).not.toContain('╭');
  });

  it('renders compact stderr header cleanly', () => {
    const plain = renderCompactHeader({ title: 'Injecting secrets in RAM', color: false });
    expect(plain).toBe('◆ void · Injecting secrets in RAM');
    expect(style(false).emerald('ok')).toBe('ok');
  });
});
