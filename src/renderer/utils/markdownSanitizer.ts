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
const HTTPS_ONLY_URI_REGEXP = /^https:/i;

let hooksInstalled = false;
let activeHttpsOnly = false;

function ensurePurifyHooks(): void {
  if (hooksInstalled) return;
  hooksInstalled = true;

  DOMPurify.addHook('afterSanitizeAttributes', (node) => {
    if (node.tagName === 'A') {
      const href = node.getAttribute('href');
      const allowlist = activeHttpsOnly ? HTTPS_ONLY_URI_REGEXP : ALLOWED_URI_REGEXP;
      if (href && !allowlist.test(href.trim())) {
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
 * Strictly validates that a URL uses the https: scheme only (used for Document Q&A links).
 */
export function isSafeHttpsUrl(url: string): boolean {
  if (typeof url !== 'string' || !url.trim()) {
    return false;
  }
  try {
    const parsed = new URL(url.trim());
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export interface RenderSafeMarkdownOptions {
  /** When true, strips all anchor hrefs that are not strictly https: (blocks http:, mailto:, etc.). */
  httpsOnly?: boolean;
}

/**
 * Parses Markdown into HTML and sanitizes it with a strict DOMPurify allowlist.
 * Blocks scripts, frames, embedded objects, forms, styles, SVG/MathML, all event
 * handlers, and non-http(s)/mailto URIs (or non-https: URIs when httpsOnly is true).
 * Anchor tags receive rel="noopener noreferrer".
 */
export function renderSafeMarkdown(
  markdown: string,
  options?: RenderSafeMarkdownOptions
): string {
  ensurePurifyHooks();
  const rawHtml = marked.parse(markdown || '', { async: false }) as string;
  const httpsOnly = Boolean(options?.httpsOnly);

  activeHttpsOnly = httpsOnly;
  try {
    return DOMPurify.sanitize(rawHtml, {
      ALLOWED_TAGS,
      FORBID_TAGS,
      ALLOWED_ATTR,
      ALLOWED_URI_REGEXP: httpsOnly ? HTTPS_ONLY_URI_REGEXP : ALLOWED_URI_REGEXP,
      ALLOW_DATA_ATTR: false,
      ALLOW_ARIA_ATTR: false,
      ALLOW_UNKNOWN_PROTOCOLS: false,
      RETURN_TRUSTED_TYPE: false,
    });
  } finally {
    activeHttpsOnly = false;
  }
}
