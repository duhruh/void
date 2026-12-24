import { describe, it, expect } from 'vitest';
import { renderSafeMarkdown, isSafeExternalUrl, isSafeHttpsUrl } from './markdownSanitizer';

describe('renderSafeMarkdown', () => {
  it('renders safe Markdown formatting elements', () => {
    const md = [
      '# Heading 1',
      '',
      'A paragraph with **bold**, *italic*, ~~strike~~, and `inline code`.',
      '',
      '> A blockquote',
      '',
      '- Item 1',
      '- Item 2',
      '',
      '1. First',
      '2. Second',
      '',
      '```ts',
      'const x = 1;',
      '```',
      '',
      '| Col A | Col B |',
      '| --- | --- |',
      '| 1 | 2 |',
      '',
      '---',
    ].join('\n');

    const html = renderSafeMarkdown(md);
    expect(html).toContain('<h1>Heading 1</h1>');
    expect(html).toContain('<strong>bold</strong>');
    expect(html).toContain('<em>italic</em>');
    expect(html).toContain('<del>strike</del>');
    expect(html).toContain('<code>inline code</code>');
    expect(html).toContain('<blockquote>');
    expect(html).toContain('<ul>');
    expect(html).toContain('<ol>');
    expect(html).toContain('<li>Item 1</li>');
    expect(html).toContain('<pre>');
    expect(html).toContain('<table>');
    expect(html).toContain('<thead>');
    expect(html).toContain('<tbody>');
    expect(html).toContain('<hr>');
  });

  it('strips img tags with onerror XSS payloads', () => {
    const html = renderSafeMarkdown('<img src=x onerror=alert(1)>');
    expect(html).not.toContain('<img');
    expect(html).not.toContain('onerror');
    expect(html).not.toContain('alert(1)');
  });

  it('strips script tags and their content', () => {
    const html = renderSafeMarkdown('Hello <script>alert(1)</script> world');
    expect(html).not.toContain('<script');
    expect(html).not.toContain('alert(1)');
    expect(html).toContain('Hello');
    expect(html).toContain('world');
  });

  it('strips javascript:, vbscript:, and data: links', () => {
    const jsLink = renderSafeMarkdown('[click](javascript:alert(1))');
    expect(jsLink).not.toContain('javascript:');
    expect(jsLink).not.toContain('href=');

    const mixedCase = renderSafeMarkdown('[click](JaVaScRiPt:alert(1))');
    expect(mixedCase.toLowerCase()).not.toContain('javascript:');

    const vbsLink = renderSafeMarkdown('<a href="vbscript:msgbox(1)">vbs</a>');
    expect(vbsLink).not.toContain('vbscript:');
    expect(vbsLink).not.toContain('href=');

    const dataLink = renderSafeMarkdown('<a href="data:text/html,<script>alert(1)</script>">data</a>');
    expect(dataLink).not.toContain('data:');
    expect(dataLink).not.toContain('href=');
  });

  it('strips iframe, object, embed, form, style, svg, and math tags', () => {
    const payload = [
      '<iframe src="https://evil.example"></iframe>',
      '<object data="evil.swf"></object>',
      '<embed src="evil.swf">',
      '<form action="https://evil.example"><input name="pw"></form>',
      '<style>body { display: none; }</style>',
      '<svg onload=alert(1)><circle r="10"/></svg>',
      '<math><mtext>x</mtext></math>',
    ].join('\n');

    const html = renderSafeMarkdown(payload);
    expect(html).not.toMatch(/<(iframe|object|embed|form|input|style|svg|math)\b/i);
    expect(html).not.toContain('onload');
    expect(html).not.toContain('evil.example');
  });

  it('strips inline event handlers and style attributes from allowed tags', () => {
    const html = renderSafeMarkdown('<div onclick="alert(1)" style="color:red" onmouseover="alert(2)">hi</div>');
    expect(html).not.toContain('onclick');
    expect(html).not.toContain('onmouseover');
    expect(html).not.toContain('style=');
    expect(html).toContain('<div>hi</div>');
  });

  it('allows https:, http:, and mailto: links and adds rel="noopener noreferrer"', () => {
    const html = renderSafeMarkdown(
      '[Example](https://example.com/path) and [HTTP](http://example.org) and [Email](mailto:test@example.com)'
    );
    expect(html).toContain('href="https://example.com/path"');
    expect(html).toContain('href="http://example.org"');
    expect(html).toContain('href="mailto:test@example.com"');

    const container = document.createElement('div');
    container.innerHTML = html;
    const links = container.querySelectorAll('a');
    expect(links).toHaveLength(3);
    links.forEach((link) => {
      expect(link.getAttribute('rel')).toBe('noopener noreferrer');
    });
  });

  it('handles empty or whitespace input gracefully', () => {
    expect(renderSafeMarkdown('')).toBe('');
  });
});

describe('isSafeExternalUrl', () => {
  it('allows http:, https:, and mailto: URLs', () => {
    expect(isSafeExternalUrl('https://example.com')).toBe(true);
    expect(isSafeExternalUrl('http://example.com/foo?bar=1')).toBe(true);
    expect(isSafeExternalUrl('mailto:user@example.com')).toBe(true);
    expect(isSafeExternalUrl('  https://example.com  ')).toBe(true);
  });

  it('rejects non-http(s)/mailto schemes and malformed URLs', () => {
    expect(isSafeExternalUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeExternalUrl('vbscript:msgbox(1)')).toBe(false);
    expect(isSafeExternalUrl('data:text/html,hi')).toBe(false);
    expect(isSafeExternalUrl('file:///etc/passwd')).toBe(false);
    expect(isSafeExternalUrl('ms-settings:privacy')).toBe(false);
    expect(isSafeExternalUrl('')).toBe(false);
    expect(isSafeExternalUrl('not-a-url')).toBe(false);
  });
});

describe('httpsOnly mode and isSafeHttpsUrl', () => {
  it('allows strictly https: links and strips http:, mailto:, file:, javascript:, and data: hrefs', () => {
    const html = renderSafeMarkdown(
      [
        '[HTTPS](https://example.com/ok)',
        '[HTTP](http://example.com/insecure)',
        '[Mail](mailto:user@example.com)',
        '[JS](javascript:alert(1))',
        '[Data](data:text/html,hi)',
        '[File](file:///etc/passwd)',
      ].join(' '),
      { httpsOnly: true }
    );

    const container = document.createElement('div');
    container.innerHTML = html;
    const links = Array.from(container.querySelectorAll('a'));
    const hrefs = links.map((l) => l.getAttribute('href'));
    expect(hrefs).toContain('https://example.com/ok');
    expect(hrefs.filter((h) => h && h.startsWith('http://'))).toHaveLength(0);
    expect(hrefs.filter((h) => h && h.startsWith('mailto:'))).toHaveLength(0);
    expect(hrefs.filter((h) => h && h.startsWith('javascript:'))).toHaveLength(0);
    expect(hrefs.filter((h) => h && h.startsWith('data:'))).toHaveLength(0);
    expect(hrefs.filter((h) => h && h.startsWith('file:'))).toHaveLength(0);
    links.forEach((link) => {
      expect(link.getAttribute('rel')).toBe('noopener noreferrer');
    });
  });

  it('isSafeHttpsUrl accepts only https: URLs', () => {
    expect(isSafeHttpsUrl('https://example.com/path')).toBe(true);
    expect(isSafeHttpsUrl('http://example.com')).toBe(false);
    expect(isSafeHttpsUrl('mailto:user@example.com')).toBe(false);
    expect(isSafeHttpsUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeHttpsUrl('data:text/html,hi')).toBe(false);
    expect(isSafeHttpsUrl('file:///etc/passwd')).toBe(false);
    expect(isSafeHttpsUrl('')).toBe(false);
  });
});
