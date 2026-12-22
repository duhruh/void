import DOMPurify from 'dompurify';
import { marked } from 'marked';

const ALLOWED_TAGS = [
  'a',
  'p',
  'br',
  'strong',
  'em',
  'b',
  'i',
  'u',
  's',
  'del',
  'code',
  'pre',
  'blockquote',
  'ul',
  'ol',
  'li',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'hr',
  'table',
  'thead',
  'tbody',
  'tr',
  'th',
  'td',
  'span',
  'div',
];

const FORBID_TAGS = [
  'script',
  'iframe',
  'object',
  'embed',
  'form',
  'style',
  'svg',
  'math',
];

const ALLOWED_ATTR = [
  'href',
  'title',
  'rel',
  'class',
  'colspan',
  'rowspan',
  'align',
  'start',
];

const ALLOWED_URI_REGEXP = /^(?:https?:|mailto:)/i;

let hooksInstalled = false;

function ensurePurifyHooks(): void {
  if (hooksInstalled) return;
  hooksInstalled = true;

  DOMPurify.addHook('afterSanitizeAttributes', (node) => {
    if (node.tagName === 'A') {
      const href = node.getAttribute('href');
      if (href && !ALLOWED_URI_REGEXP.test(href.trim())) {
        node.removeAttribute('href');
      }
      node.setAttribute('rel', 'noopener noreferrer');
    }
  });
}

/**
 * Validates that a URL is strictly an http:, https:, or mailto: URL suitable for opening
 * externally via Electron shell.openExternal.
 */
export function isSafeExternalUrl(url: string): boolean {
  if (typeof url !== 'string' || !url.trim()) {
    return false;
  }
  try {
    const parsed = new URL(url.trim());
    return (
      parsed.protocol === 'https:' ||
      parsed.protocol === 'http:' ||
      parsed.protocol === 'mailto:'
    );
  } catch {
    return false;
  }
}

/**
 * Parses Markdown into HTML and sanitizes it with a strict DOMPurify allowlist.
 * Blocks scripts, frames, embedded objects, forms, styles, SVG/MathML, all event
 * handlers, and non-http(s)/mailto URIs. Anchor tags receive rel="noopener noreferrer".
 */
export function renderSafeMarkdown(markdown: string): string {
  ensurePurifyHooks();
  const rawHtml = marked.parse(markdown || '', { async: false }) as string;

  return DOMPurify.sanitize(rawHtml, {
    ALLOWED_TAGS,
    FORBID_TAGS,
    ALLOWED_ATTR,
    ALLOWED_URI_REGEXP,
    ALLOW_DATA_ATTR: false,
    ALLOW_ARIA_ATTR: false,
    ALLOW_UNKNOWN_PROTOCOLS: false,
    RETURN_TRUSTED_TYPE: false,
  });
}
