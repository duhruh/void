import type { LocalContextSnapshot } from '../../firewall/contextAwareness';
import type { DashboardAction } from '../../../renderer/utils/quickCreate';

export type IntentCommandMode = 'command' | 'suggestion';

export type IntentCommandKind =
  | 'share'
  | 'lease'
  | 'audit'
  | 'redact-drop'
  | 'ask'
  | 'scan'
  | 'cleanup'
  | 'workflows';

export interface ShareIntentCommand {
  kind: 'share';
  mode: IntentCommandMode;
  raw: string;
  entry: string;
  duration?: string;
  durationSeconds?: number;
  signed: boolean;
  label: string;
  description: string;
  confirmationTarget: 'drop';
}

export interface LeaseIntentCommand {
  kind: 'lease';
  mode: IntentCommandMode;
  raw: string;
  handle: string;
  agent?: string;
  duration?: string;
  durationSeconds?: number;
  label: string;
  description: string;
  confirmationTarget: 'broker-lease';
}

export interface AuditIntentCommand {
  kind: 'audit';
  mode: IntentCommandMode;
  raw: string;
  filter?: string;
  today: boolean;
  label: string;
  description: string;
  confirmationTarget: 'audit';
}

export interface RedactDropIntentCommand {
  kind: 'redact-drop';
  mode: IntentCommandMode;
  raw: string;
  label: string;
  description: string;
  confirmationTarget: 'drop-preflight';
}

export interface AskIntentCommand {
  kind: 'ask';
  mode: IntentCommandMode;
  raw: string;
  query: string;
  label: string;
  description: string;
  confirmationTarget: 'doc-qa';
}

export type SecurityWorkflowHint = 'email' | 'rotate' | 'pwgen' | 'pq' | 'panic';

export interface ScanIntentCommand {
  kind: 'scan';
  mode: IntentCommandMode;
  raw: string;
  dirPath?: string;
  label: string;
  description: string;
  confirmationTarget: 'repo-onboarding';
}

export interface CleanupIntentCommand {
  kind: 'cleanup';
  mode: IntentCommandMode;
  raw: string;
  label: string;
  description: string;
  confirmationTarget: 'vault-cleanup';
}

export interface WorkflowsIntentCommand {
  kind: 'workflows';
  mode: IntentCommandMode;
  raw: string;
  workflowHint?: SecurityWorkflowHint;
  label: string;
  description: string;
  confirmationTarget: 'security-workflows';
}

export type ParsedIntentCommand =
  | ShareIntentCommand
  | LeaseIntentCommand
  | AuditIntentCommand
  | RedactDropIntentCommand
  | AskIntentCommand
  | ScanIntentCommand
  | CleanupIntentCommand
  | WorkflowsIntentCommand;

export interface ContextBoostResult {
  /** Paths matching local context, sorted by match score descending (ties preserve original order). */
  boostedPaths: string[];
  /** All paths with boosted items promoted to the front while preserving relative order. */
  orderedPaths: string[];
  /** Match reason tags keyed by path (e.g., `["origin:github.com", "repo:void"]`). */
  reasonsByPath: Record<string, string[]>;
}

const DURATION_RE = /^(\d+)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|week|weeks)$/i;

const UNIT_TO_SECONDS: Record<string, number> = {
  s: 1,
  sec: 1,
  secs: 1,
  second: 1,
  seconds: 1,
  m: 60,
  min: 60,
  mins: 60,
  minute: 60,
  minutes: 60,
  h: 3600,
  hr: 3600,
  hrs: 3600,
  hour: 3600,
  hours: 3600,
  d: 86400,
  day: 86400,
  days: 86400,
  w: 604800,
  week: 604800,
  weeks: 604800,
};

const IGNORED_APP_NAMES = new Set([
  'unknown',
  'void',
  'electron',
  'explorer',
  'finder',
  'window',
  'desktop',
  'shell',
]);

const IGNORED_PATH_SEGMENTS = new Set([
  'users',
  'user',
  'home',
  'src',
  'source',
  'dev',
  'code',
  'coding',
  'projects',
  'project',
  'repos',
  'repo',
  'work',
  'workspace',
  'worktrees',
  'desktop',
  'documents',
  'downloads',
  'tmp',
  'temp',
  'var',
  'opt',
  'etc',
  'app',
  'apps',
  'bin',
  'lib',
  'git',
  'github',
  'gitlab',
  'bitbucket',
]);

const IGNORED_TOKENS = new Set([
  'app',
  'exe',
  'com',
  'org',
  'net',
  'www',
  'the',
  'for',
  'and',
  'local',
  'localhost',
]);

/**
 * Parse a compact duration token such as `30s`, `15m`, `1h`, `2d`, or `1w`.
 */
export function parseDurationSeconds(token: string | undefined): number | undefined {
  if (!token) return undefined;
  const match = DURATION_RE.exec(token.trim());
  if (!match) return undefined;
  const amount = Number.parseInt(match[1], 10);
  if (!Number.isFinite(amount) || amount <= 0) return undefined;
  const unit = match[2].toLowerCase();
  const multiplier = UNIT_TO_SECONDS[unit];
  return multiplier ? amount * multiplier : undefined;
}

/**
 * Tokenize input preserving single/double-quoted segments.
 */
function tokenizeArgs(input: string): string[] {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function parseShareArgs(raw: string, rest: string, mode: IntentCommandMode): ShareIntentCommand {
  const tokens = tokenizeArgs(rest);
  let signed = false;
  let duration: string | undefined;
  let durationSeconds: number | undefined;
  const entryTokens: string[] = [];

  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i];
    const lower = tok.toLowerCase();

    if (lower === 'signed') {
      signed = true;
      continue;
    }

    if (lower === 'for' && i + 1 < tokens.length) {
      const nextSeconds = parseDurationSeconds(tokens[i + 1]);
      if (nextSeconds !== undefined) {
        duration = tokens[i + 1];
        durationSeconds = nextSeconds;
        i += 1;
        continue;
      }
    }

    const maybeSeconds = parseDurationSeconds(tok);
    if (maybeSeconds !== undefined && i >= tokens.length - 2 && entryTokens.length > 0 && !duration) {
      duration = tok;
      durationSeconds = maybeSeconds;
      continue;
    }

    entryTokens.push(tok);
  }

  const entry = entryTokens.join(' ').trim();
  const details: string[] = [];
  if (duration) details.push(`expires in ${duration}`);
  if (signed) details.push('signed');

  return {
    kind: 'share',
    mode,
    raw,
    entry,
    duration,
    durationSeconds,
    signed,
    label: entry ? `Share ${entry} via Void Drop` : 'Share via Void Drop',
    description: details.length > 0
      ? `Opens Void Drop confirmation (${details.join(', ')}) — never auto-sends`
      : 'Opens Void Drop confirmation pre-filled — never auto-sends',
    confirmationTarget: 'drop',
  };
}

function parseLeaseArgs(raw: string, rest: string, mode: IntentCommandMode): LeaseIntentCommand {
  const tokens = tokenizeArgs(rest);
  let handle = '';
  let agent: string | undefined;
  let duration: string | undefined;
  let durationSeconds: number | undefined;

  let i = 0;
  if (i < tokens.length) {
    handle = tokens[i];
    i += 1;
  }

  while (i < tokens.length) {
    const tok = tokens[i];
    const lower = tok.toLowerCase();

    if (lower === 'to' && i + 1 < tokens.length && !agent) {
      agent = tokens[i + 1];
      i += 2;
      continue;
    }

    if (lower === 'for' && i + 1 < tokens.length) {
      const nextSeconds = parseDurationSeconds(tokens[i + 1]);
      if (nextSeconds !== undefined) {
        duration = tokens[i + 1];
        durationSeconds = nextSeconds;
        i += 2;
        continue;
      }
    }

    const maybeSeconds = parseDurationSeconds(tok);
    if (maybeSeconds !== undefined && !duration) {
      duration = tok;
      durationSeconds = maybeSeconds;
      i += 1;
      continue;
    }

    if (!agent) {
      agent = tok;
    }
    i += 1;
  }

  const details: string[] = [];
  if (agent) details.push(`to ${agent}`);
  if (duration) details.push(`for ${duration}`);

  return {
    kind: 'lease',
    mode,
    raw,
    handle,
    agent,
    duration,
    durationSeconds,
    label: handle ? `Lease ${handle}` : 'Manage Broker Leases',
    description: details.length > 0
      ? `Opens Broker lease confirmation (${details.join(' ')}) — never auto-grants`
      : 'Opens Broker lease view for explicit confirmation — never auto-grants',
    confirmationTarget: 'broker-lease',
  };
}

function parseAuditArgs(raw: string, rest: string, mode: IntentCommandMode): AuditIntentCommand {
  const filter = rest.trim() || undefined;
  const today = filter ? /^today\b/i.test(filter) : false;

  return {
    kind: 'audit',
    mode,
    raw,
    filter,
    today,
    label: today
      ? 'Open Audit Log (Today)'
      : filter
        ? `Open Audit Log (${filter})`
        : 'Open Audit Log',
    description: 'Opens Audit Log filtered view',
    confirmationTarget: 'audit',
  };
}

function parseRedactDropCommand(raw: string, mode: IntentCommandMode): RedactDropIntentCommand {
  return {
    kind: 'redact-drop',
    mode,
    raw,
    label: 'Redact and Drop',
    description: 'Opens Void Drop with pre-flight secret scan — never auto-sends',
    confirmationTarget: 'drop-preflight',
  };
}

function parseAskCommand(raw: string, rest: string, mode: IntentCommandMode): AskIntentCommand {
  const query = rest.trim();
  return {
    kind: 'ask',
    mode,
    raw,
    query,
    label: query ? `Ask: "${query}"` : 'Ask Document Q&A',
    description: 'Opens RAM-only Document Q&A surface',
    confirmationTarget: 'doc-qa',
  };
}

function stripOuterQuotes(value: string): string {
  const trimmed = value.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function parseScanArgs(raw: string, rest: string, mode: IntentCommandMode): ScanIntentCommand {
  const cleanedPath = stripOuterQuotes(rest);
  const dirPath = cleanedPath || undefined;
  return {
    kind: 'scan',
    mode,
    raw,
    dirPath,
    label: dirPath ? `Scan repo: ${dirPath}` : 'Scan a Repo for .env files',
    description: 'Opens Repo Onboarding Wizard — never modifies files without confirmation',
    confirmationTarget: 'repo-onboarding',
  };
}

function parseCleanupCommand(raw: string, mode: IntentCommandMode): CleanupIntentCommand {
  return {
    kind: 'cleanup',
    mode,
    raw,
    label: 'Vault Cleanup & Refactor',
    description: 'Opens Vault Cleanup modal to review taxonomy suggestions',
    confirmationTarget: 'vault-cleanup',
  };
}

function parseWorkflowsCommand(
  raw: string,
  workflowHint: SecurityWorkflowHint | undefined,
  mode: IntentCommandMode
): WorkflowsIntentCommand {
  const labelMap: Record<SecurityWorkflowHint, string> = {
    email: 'Email Migration Workflow',
    rotate: 'Rotation Coach Workflow',
    pwgen: 'Constraint Password Generator',
    pq: 'Post-Quantum Advisor',
    panic: 'Incident Panic Mode',
  };
  return {
    kind: 'workflows',
    mode,
    raw,
    workflowHint,
    label: workflowHint ? labelMap[workflowHint] : 'Guided Security Workflows',
    description: 'Opens Guided Security Workflows modal',
    confirmationTarget: 'security-workflows',
  };
}

/**
 * Parse explicit `/` intent commands and bare natural-language verb-phrase suggestions.
 *
 * Locked design decision (A1):
 * - Explicit `/` prefix (`/share`, `/drop`, `/lease`, `/audit`, `/redact`, `/ask`, `/scan`, `/onboard`,
 *   `/cleanup`, `/refactor`, `/workflows`, `/rotate`, `/panic`, `/pwgen`, `/pq`) returns `mode: 'command'`.
 * - Bare verb phrases (`share ...`, `drop ...`, `lease ...`, `audit ...`, `redact ...`, `scan repo ...`,
 *   `onboard repo ...`, `cleanup vault`, `refactor vault`) return `mode: 'suggestion'`
 *   so callers can surface them as a secondary row without hijacking Enter on a matching secret.
 * - Existing `/new` and `/totp` / `/otp` commands are left to `parseQuickAccessCommand` / `parseTotpModeQuery`.
 */
export function parseIntentCommand(query: string): ParsedIntentCommand | null {
  if (!query || typeof query !== 'string') {
    return null;
  }

  const trimmed = query.trim();
  if (!trimmed) {
    return null;
  }

  // Explicit slash command mode
  if (trimmed.startsWith('/')) {
    const match = /^\/([a-z-]+)(?:\s+(.*))?$/i.exec(trimmed);
    if (!match) {
      return null;
    }

    const command = match[1].toLowerCase();
    const rest = (match[2] ?? '').trim();

    switch (command) {
      case 'share':
      case 'drop':
        return parseShareArgs(trimmed, rest, 'command');
      case 'lease':
        return parseLeaseArgs(trimmed, rest, 'command');
      case 'audit':
        return parseAuditArgs(trimmed, rest, 'command');
      case 'redact':
      case 'redact-and-drop':
      case 'redact-drop': {
        if (!rest || /^(?:and\s+)?drop$/i.test(rest)) {
          return parseRedactDropCommand(trimmed, 'command');
        }
        return null;
      }
      case 'ask':
        return parseAskCommand(trimmed, rest, 'command');
      case 'scan':
      case 'onboard':
        return parseScanArgs(trimmed, rest, 'command');
      case 'cleanup':
      case 'refactor':
        return parseCleanupCommand(trimmed, 'command');
      case 'workflows':
      case 'workflow':
        return parseWorkflowsCommand(trimmed, undefined, 'command');
      case 'rotate':
        return parseWorkflowsCommand(trimmed, 'rotate', 'command');
      case 'panic':
        return parseWorkflowsCommand(trimmed, 'panic', 'command');
      case 'pwgen':
        return parseWorkflowsCommand(trimmed, 'pwgen', 'command');
      case 'pq':
        return parseWorkflowsCommand(trimmed, 'pq', 'command');
      default:
        return null;
    }
  }

  // Bare natural-language verb-phrase suggestion mode (never hijacks Enter)
  const shareMatch = /^(?:share|drop)\s+(.+)$/i.exec(trimmed);
  if (shareMatch) {
    return parseShareArgs(trimmed, shareMatch[1].trim(), 'suggestion');
  }

  const leaseMatch = /^lease\s+(.+)$/i.exec(trimmed);
  if (leaseMatch) {
    return parseLeaseArgs(trimmed, leaseMatch[1].trim(), 'suggestion');
  }

  const auditMatch = /^audit\s+(.+)$/i.exec(trimmed);
  if (auditMatch) {
    return parseAuditArgs(trimmed, auditMatch[1].trim(), 'suggestion');
  }

  if (/^redact(?:\s+(?:and\s+)?drop)?$/i.test(trimmed)) {
    return parseRedactDropCommand(trimmed, 'suggestion');
  }

  const scanMatch = /^(?:scan|onboard)\s+repo(?:\s+(.+))?$/i.exec(trimmed);
  if (scanMatch) {
    return parseScanArgs(trimmed, (scanMatch[1] ?? '').trim(), 'suggestion');
  }

  if (/^(?:cleanup|refactor)\s+vault$/i.test(trimmed)) {
    return parseCleanupCommand(trimmed, 'suggestion');
  }

  return null;
}

/**
 * Convert a parsed intent command into a DashboardAction that opens an explicit confirmation UI.
 * Never performs any vault write, lease grant, or share mutation directly.
 */
export function toDashboardAction(cmd: ParsedIntentCommand): DashboardAction {
  switch (cmd.kind) {
    case 'share':
      return {
        action: 'intent',
        intent: 'share',
        entry: cmd.entry || undefined,
        duration: cmd.duration,
        durationSeconds: cmd.durationSeconds,
        signed: cmd.signed,
      };
    case 'lease':
      return {
        action: 'intent',
        intent: 'lease',
        handle: cmd.handle || undefined,
        agent: cmd.agent,
        duration: cmd.duration,
        durationSeconds: cmd.durationSeconds,
      };
    case 'audit':
      return {
        action: 'intent',
        intent: 'audit',
        filter: cmd.filter,
        today: cmd.today,
      };
    case 'redact-drop':
      return {
        action: 'intent',
        intent: 'redact-drop',
        preflightScan: true,
      };
    case 'ask':
      return {
        action: 'intent',
        intent: 'ask',
        query: cmd.query || undefined,
      };
    case 'scan':
      return {
        action: 'intent',
        intent: 'scan',
        dirPath: cmd.dirPath,
      };
    case 'cleanup':
      return {
        action: 'intent',
        intent: 'cleanup',
      };
    case 'workflows':
      return {
        action: 'intent',
        intent: 'workflows',
        workflowHint: cmd.workflowHint,
      };
  }
}

function splitTokens(value: string): string[] {
  return value
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((token) => token.length >= 3 && !IGNORED_TOKENS.has(token));
}

function extractContextSignals(context: LocalContextSnapshot): {
  appTokens: string[];
  originHostname: string | null;
  originBaseLabel: string | null;
  repoName: string | null;
  repoParentSegments: string[];
} {
  // App name tokens
  const appTokens: string[] = [];
  const rawAppName = context.app?.appName?.trim().toLowerCase() ?? '';
  if (rawAppName && !IGNORED_APP_NAMES.has(rawAppName)) {
    const cleanedApp = rawAppName.replace(/\.exe$/i, '').replace(/\.app$/i, '');
    if (cleanedApp.length >= 3 && !IGNORED_APP_NAMES.has(cleanedApp)) {
      appTokens.push(cleanedApp);
    }
    for (const token of splitTokens(cleanedApp)) {
      if (!IGNORED_APP_NAMES.has(token) && !appTokens.includes(token)) {
        appTokens.push(token);
      }
    }
  }

  // Browser origin hostname & base label
  let originHostname: string | null = null;
  let originBaseLabel: string | null = null;
  const rawHostname = context.origin?.hostname?.trim().toLowerCase() || '';
  if (rawHostname) {
    const stripped = rawHostname.startsWith('www.') ? rawHostname.slice(4) : rawHostname;
    if (stripped.length >= 3) {
      originHostname = stripped;
      const parts = stripped.split('.').filter(Boolean);
      const base = parts.length >= 2 ? parts[parts.length - 2] : parts[0];
      if (base && base.length >= 3 && !IGNORED_TOKENS.has(base)) {
        originBaseLabel = base;
      }
    }
  }

  // Repo name and parent path segments
  let repoName: string | null = null;
  const repoParentSegments: string[] = [];
  if (context.repo) {
    const rawRepoName = context.repo.name?.trim().toLowerCase() ?? '';
    if (rawRepoName.length >= 3 && !IGNORED_PATH_SEGMENTS.has(rawRepoName)) {
      repoName = rawRepoName;
    }

    const rawRoot = context.repo.rootPath?.trim() ?? '';
    if (rawRoot) {
      const segments = rawRoot
        .replace(/\\/g, '/')
        .split('/')
        .map((seg) => seg.trim().toLowerCase())
        .filter((seg) => seg.length >= 3 && !/^[a-z]:$/.test(seg));

      // Exclude the repo root segment itself if already tracked as repoName
      const parentList = segments.slice(Math.max(0, segments.length - 4), Math.max(0, segments.length - 1));
      for (const seg of parentList) {
        if (!IGNORED_PATH_SEGMENTS.has(seg) && !IGNORED_TOKENS.has(seg) && seg !== repoName) {
          if (!repoParentSegments.includes(seg)) {
            repoParentSegments.push(seg);
          }
        }
      }
    }
  }

  return {
    appTokens,
    originHostname,
    originBaseLabel,
    repoName,
    repoParentSegments,
  };
}

function matchesSegmentOrSubstring(
  pathLower: string,
  segments: string[],
  segmentTokens: Set<string>,
  target: string
): boolean {
  if (segments.includes(target) || segmentTokens.has(target)) {
    return true;
  }
  return target.length >= 4 && pathLower.includes(target);
}

/**
 * Deterministically boost secret paths matching the local context snapshot
 * (active app name, browser origin hostname, and local Git/JJ repo name/path segments).
 *
 * Pure, offline, and O(N) with respect to the number of paths.
 */
export function boostPathsByLocalContext(
  paths: readonly string[],
  contextSnapshot: LocalContextSnapshot | null | undefined
): ContextBoostResult {
  if (!contextSnapshot || paths.length === 0) {
    return {
      boostedPaths: [],
      orderedPaths: [...paths],
      reasonsByPath: {},
    };
  }

  const signals = extractContextSignals(contextSnapshot);
  const hasAnySignal =
    signals.appTokens.length > 0 ||
    signals.originHostname !== null ||
    signals.originBaseLabel !== null ||
    signals.repoName !== null ||
    signals.repoParentSegments.length > 0;

  if (!hasAnySignal) {
    return {
      boostedPaths: [],
      orderedPaths: [...paths],
      reasonsByPath: {},
    };
  }

  const boosted: Array<{ path: string; score: number; index: number; reasons: string[] }> = [];
  const rest: string[] = [];
  const reasonsByPath: Record<string, string[]> = {};

  for (let i = 0; i < paths.length; i++) {
    const entryPath = paths[i];
    const pathLower = entryPath.toLowerCase();
    const segments = pathLower.split('/').filter(Boolean);
    const segmentTokens = new Set<string>();
    for (const seg of segments) {
      for (const tok of splitTokens(seg)) {
        segmentTokens.add(tok);
      }
    }

    let score = 0;
    const reasons: string[] = [];

    if (signals.originHostname && pathLower.includes(signals.originHostname)) {
      score += 10;
      reasons.push(`origin:${signals.originHostname}`);
    } else if (
      signals.originBaseLabel &&
      matchesSegmentOrSubstring(pathLower, segments, segmentTokens, signals.originBaseLabel)
    ) {
      score += 6;
      reasons.push(`origin:${signals.originBaseLabel}`);
    }

    if (
      signals.repoName &&
      matchesSegmentOrSubstring(pathLower, segments, segmentTokens, signals.repoName)
    ) {
      score += 8;
      reasons.push(`repo:${signals.repoName}`);
    } else {
      for (const parentSeg of signals.repoParentSegments) {
        if (matchesSegmentOrSubstring(pathLower, segments, segmentTokens, parentSeg)) {
          score += 3;
          reasons.push(`repo-path:${parentSeg}`);
          break;
        }
      }
    }

    for (const appToken of signals.appTokens) {
      if (matchesSegmentOrSubstring(pathLower, segments, segmentTokens, appToken)) {
        score += 5;
        reasons.push(`app:${appToken}`);
        break;
      }
    }

    if (score > 0) {
      boosted.push({ path: entryPath, score, index: i, reasons });
      reasonsByPath[entryPath] = reasons;
    } else {
      rest.push(entryPath);
    }
  }

  boosted.sort((a, b) => (b.score !== a.score ? b.score - a.score : a.index - b.index));
  const boostedPaths = boosted.map((item) => item.path);

  return {
    boostedPaths,
    orderedPaths: [...boostedPaths, ...rest],
    reasonsByPath,
  };
}
