export type QuickCreateType = 'website' | 'pin' | 'generic';

export interface QuickCreateDraft {
  type?: QuickCreateType;
  domain?: string;
  username?: string;
  path?: string;
  password?: string;
  metadata?: Record<string, string>;
}

export type DashboardIntentAction =
  | {
      action: 'intent';
      intent: 'share';
      entry?: string;
      duration?: string;
      durationSeconds?: number;
      signed?: boolean;
    }
  | {
      action: 'intent';
      intent: 'lease';
      handle?: string;
      agent?: string;
      duration?: string;
      durationSeconds?: number;
    }
  | {
      action: 'intent';
      intent: 'audit';
      filter?: string;
      today?: boolean;
    }
  | {
      action: 'intent';
      intent: 'redact-drop';
      preflightScan: true;
    }
  | {
      action: 'intent';
      intent: 'ask';
      query?: string;
    }
  | {
      action: 'intent';
      intent: 'scan';
      dirPath?: string;
    }
  | {
      action: 'intent';
      intent: 'cleanup';
    }
  | {
      action: 'intent';
      intent: 'workflows';
      workflowHint?: 'email' | 'rotate' | 'pwgen' | 'pq' | 'panic';
    };

export type DashboardAction =
  | { action: 'create'; draft?: QuickCreateDraft }
  | { action: 'edit'; path: string }
  | { action: 'ask'; path: string; vaultId?: string }
  | DashboardIntentAction;

export type QuickAccessCommand =
  | {
      kind: 'open-quick-create';
      domain: string;
      username: string;
      label: string;
      description: string;
    }
  | {
      kind: 'instant-create';
      domain: string;
      url: string;
      username: string;
      path: string;
      label: string;
      description: string;
    };

export const DEFAULT_PASSWORD_LENGTH = 24;
export const DEFAULT_PIN_LENGTH = 4;

/**
 * Strip leading/trailing slashes and collapse internal slashes for a single path segment
 * so users never need to type slashes manually.
 */
export function sanitizePathSegment(segment: string): string {
  return segment
    .trim()
    .replace(/^\/+|\/+$/g, '')
    .replace(/\/+/g, '-');
}

/**
 * Normalize a website/URL input into a clean domain (for the gopass path) and URL (for metadata).
 */
export function normalizeWebsiteInput(input: string): { domain: string; url: string } {
  const trimmed = input.trim();
  if (!trimmed) {
    return { domain: '', url: '' };
  }

  const hasScheme = /^https?:\/\//i.test(trimmed);
  const candidate = hasScheme ? trimmed : `https://${trimmed}`;

  try {
    const parsed = new URL(candidate);
    let hostname = parsed.hostname.toLowerCase().trim();
    if (hostname.startsWith('www.') && hostname.indexOf('.', 4) !== -1) {
      hostname = hostname.slice(4);
    }
    const cleanDomain = hostname.replace(/[^a-z0-9._-]/gi, '').replace(/^\.+|\.+$/g, '');
    if (!cleanDomain) {
      return { domain: '', url: '' };
    }
    return {
      domain: cleanDomain,
      url: hasScheme ? trimmed : `https://${cleanDomain}`,
    };
  } catch {
    const fallback = sanitizePathSegment(trimmed.replace(/^https?:\/\//i, '').split(/[/?#]/)[0] || '').toLowerCase();
    const withoutWww = fallback.startsWith('www.') && fallback.indexOf('.', 4) !== -1 ? fallback.slice(4) : fallback;
    if (!withoutWww) {
      return { domain: '', url: '' };
    }
    return {
      domain: withoutWww,
      url: hasScheme ? trimmed : `https://${withoutWww}`,
    };
  }
}

/**
 * Build the secret path and metadata matching `gopass new` conventions.
 */
export function buildQuickCreateSecret(params: {
  type: QuickCreateType;
  store?: string;
  domain: string;
  username: string;
  genericPath?: string;
}): { path: string; metadata: Record<string, string> } {
  const storePrefix =
    params.store && params.store !== 'root' && params.store !== 'all' ? `${params.store}/` : '';

  if (params.type === 'website') {
    const { domain, url } = normalizeWebsiteInput(params.domain);
    const cleanUser = sanitizePathSegment(params.username);
    const path = domain ? `${storePrefix}websites/${domain}${cleanUser ? `/${cleanUser}` : ''}` : '';
    const metadata: Record<string, string> = {};
    if (cleanUser) metadata.username = cleanUser;
    if (url) metadata.url = url;
    return { path, metadata };
  }

  if (params.type === 'pin') {
    const authority = sanitizePathSegment(params.domain);
    const name = sanitizePathSegment(params.username);
    const path = authority ? `${storePrefix}pins/${authority}${name ? `/${name}` : ''}` : '';
    const metadata: Record<string, string> = {};
    if (authority) metadata.authority = authority;
    if (name) metadata.application = name;
    return { path, metadata };
  }

  // Generic
  const cleanPath = (params.genericPath ?? params.domain).trim().replace(/^\/+|\/+$/g, '');
  const cleanUser = params.username.trim();
  const path = cleanPath ? `${storePrefix}${cleanPath}` : '';
  const metadata: Record<string, string> = {};
  if (cleanUser) metadata.username = cleanUser;
  return { path, metadata };
}

/**
 * Build arguments string for `gopass pwgen`.
 * Symbols are OFF by default to match `gopass new`.
 * Passes `-1` and count `1` so `gopass pwgen` returns a single password instead of a grid.
 */
export function buildPwgenArgs(options: {
  length: number;
  useSymbols: boolean;
  usePassphrase: boolean;
}): string {
  if (options.usePassphrase) {
    return '-1 --xkcd 4 1';
  }
  const raw = Number.isFinite(options.length) ? Math.floor(options.length) : DEFAULT_PASSWORD_LENGTH;
  const clamped = Math.max(4, Math.min(128, raw));
  return options.useSymbols ? `-1 --symbols ${clamped} 1` : `-1 ${clamped} 1`;
}

/**
 * Extract a single generated password from raw `gopass pwgen` output.
 * Defends against multi-line or multi-column password grids.
 */
export function extractGeneratedPassword(rawOutput: string, isPassphrase = false): string {
  const firstLine = rawOutput
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
  if (!firstLine) return '';
  if (isPassphrase) return firstLine;
  return firstLine.split(/\s+/)[0] || '';
}

/**
 * Generate a cryptographically secure numeric PIN string.
 */
export function generateNumericPin(length = DEFAULT_PIN_LENGTH): string {
  const safeLen = Math.max(1, Math.min(32, Math.floor(length || DEFAULT_PIN_LENGTH)));
  const arr = new Uint32Array(safeLen);
  crypto.getRandomValues(arr);
  let pin = '';
  for (let i = 0; i < safeLen; i++) {
    pin += String(arr[i] % 10);
  }
  return pin;
}

/**
 * Parse slash commands typed into Quick Access (e.g. `/`, `/new`, `/new domain`, `/new domain user`).
 */
export function parseQuickAccessCommand(query: string): QuickAccessCommand | null {
  const trimmed = query.trim();
  if (!trimmed.startsWith('/')) {
    return null;
  }

  const tokens = trimmed.split(/\s+/).filter(Boolean);
  const cmd = (tokens[0] || '').toLowerCase();

  // Match `/`, `/n`, `/ne`, `/new`
  if (tokens.length === 1 && (cmd === '/' || cmd === '/n' || cmd === '/ne' || cmd === '/new')) {
    return {
      kind: 'open-quick-create',
      domain: '',
      username: '',
      label: 'Quick Create Secret',
      description: 'Open Quick Create popup — or type /new domain user for instant create',
    };
  }

  if (cmd !== '/new') {
    return null;
  }

  const arg1 = tokens[1] || '';
  const arg2 = tokens[2] || '';
  const { domain, url } = normalizeWebsiteInput(arg1);

  if (tokens.length === 2) {
    const displayDomain = domain || arg1;
    return {
      kind: 'open-quick-create',
      domain: displayDomain,
      username: '',
      label: `Quick Create for ${displayDomain}`,
      description: 'Press Enter to open Quick Create, or add a username for instant create',
    };
  }

  const cleanUser = sanitizePathSegment(arg2);
  if (!domain || !cleanUser) {
    const displayDomain = domain || arg1;
    return {
      kind: 'open-quick-create',
      domain: displayDomain,
      username: cleanUser,
      label: `Quick Create for ${displayDomain}`,
      description: 'Press Enter to open Quick Create, or add a username for instant create',
    };
  }

  const path = `websites/${domain}/${cleanUser}`;
  return {
    kind: 'instant-create',
    domain,
    url,
    username: cleanUser,
    path,
    label: `Instant Create ${domain} / ${cleanUser}`,
    description: `Creates ${path} (24 chars, no symbols) • Copies & syncs`,
  };
}

export interface TotpModeQuery {
  active: boolean;
  searchTerm: string;
}

/**
 * Parse `/totp [query]` or `/otp [query]` slash mode inside Quick Access.
 */
export function parseTotpModeQuery(query: string): TotpModeQuery {
  const trimmed = query.trim();
  const match = /^\/(?:totp|otp)(?:\s+(.*))?$/i.exec(trimmed);
  if (!match) {
    return { active: false, searchTerm: '' };
  }
  return {
    active: true,
    searchTerm: (match[1] || '').trim(),
  };
}
