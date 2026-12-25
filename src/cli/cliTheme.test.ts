import { describe, expect, it } from 'vitest';
import { renderCompactHeader, renderVoidBanner, style } from './cliTheme';

describe('cliTheme', () => {
  it('renders Void Singularity ASCII art banner with and without ANSI color', () => {
    const plain = renderVoidBanner({ version: '3.2.0', color: false, ascii: true });
    expect(plain).toContain('v3.2.0');
    expect(plain).toContain(':(o):');
    expect(plain).not.toContain('\x1b[');

    const colored = renderVoidBanner({ version: '3.2.0', color: true });
    expect(colored).toContain('v3.2.0');
    expect(colored).toContain('\x1b[38;2;');
    expect(colored).toContain('◉');
  });

  it('renders compact stderr header cleanly', () => {
    const plain = renderCompactHeader({ title: 'Injecting secrets in RAM', color: false });
    expect(plain).toBe('◉ VOID · Injecting secrets in RAM');
    expect(style(false).emerald('ok')).toBe('ok');
  });
});
