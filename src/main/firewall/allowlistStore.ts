import { randomBytes, randomUUID } from 'crypto';
import * as fsPromises from 'fs/promises';
import * as path from 'path';

export const FIREWALL_ALLOWLIST_FILENAME = 'firewall-allowlist.json';

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/g;
const URL_WITH_SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;

export interface FirewallAllowlistRule {
  id: string;
  /** Optional opaque void:// handle. When omitted, applies to any secret for this destination. */
  handle?: string;
  /** Normalized destination application name/identifier (trimmed, lowercase). */
  targetApp: string;
  /** Optional normalized destination origin (e.g., https://example.com). */
  targetOrigin?: string;
  createdAt: string;
}

export interface AddFirewallAllowlistRuleInput {
  handle?: string;
  targetApp: string;
  targetOrigin?: string;
}

export interface FirewallAllowlistStoreOptions {
  /** Exact path to `firewall-allowlist.json` (recommended for tests). */
  filePath?: string;
  /** Directory containing `firewall-allowlist.json` (typically `app.getPath('userData')`). */
  userDataDir?: string;
}

interface AllowlistStoreFile {
  version: 1;
  rules: FirewallAllowlistRule[];
}

function normalizeTargetApp(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  return raw.replace(CONTROL_CHAR_RE, '').trim().toLowerCase();
}

function normalizeTargetOrigin(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const cleaned = raw.replace(CONTROL_CHAR_RE, '').trim();
  if (!cleaned) return undefined;

  if (URL_WITH_SCHEME_RE.test(cleaned)) {
    try {
      const parsed = new URL(cleaned);
      if (parsed.origin && parsed.origin !== 'null') {
        return parsed.origin.toLowerCase();
      }
      // Fallback for non-standard schemes without origin (e.g. custom app schemes)
      const authority = parsed.host.toLowerCase();
      return authority ? `${parsed.protocol.toLowerCase()}//${authority}` : undefined;
    } catch {
      return undefined;
    }
  }

  // Hostname-only fallback: strip credentials, path, query, and fragment
  let rest = cleaned;
  const queryIdx = rest.indexOf('?');
  if (queryIdx !== -1) rest = rest.slice(0, queryIdx);
  const hashIdx = rest.indexOf('#');
  if (hashIdx !== -1) rest = rest.slice(0, hashIdx);
  const slashIdx = rest.indexOf('/');
  if (slashIdx !== -1) rest = rest.slice(0, slashIdx);
  const atIdx = rest.lastIndexOf('@');
  if (atIdx !== -1) rest = rest.slice(atIdx + 1);
  const host = rest.trim().toLowerCase();
  return host || undefined;
}

function isOpaqueVoidHandle(value: string): boolean {
  return value.startsWith('void://') && value.length > 'void://'.length && !/\s/.test(value);
}

function normalizeOpaqueHandle(raw: unknown): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'string') {
    throw new Error('Allowlist handle must be an opaque void:// handle string.');
  }
  const cleaned = raw.replace(CONTROL_CHAR_RE, '').trim();
  if (!cleaned) return undefined;
  if (!isOpaqueVoidHandle(cleaned)) {
    throw new Error('Allowlist handle must start with void:// and contain no whitespace.');
  }
  return cleaned;
}

function cloneRule(rule: FirewallAllowlistRule): FirewallAllowlistRule {
  return {
    id: rule.id,
    ...(rule.handle !== undefined ? { handle: rule.handle } : {}),
    targetApp: rule.targetApp,
    ...(rule.targetOrigin !== undefined ? { targetOrigin: rule.targetOrigin } : {}),
    createdAt: rule.createdAt,
  };
}

function isValidPersistedRule(value: unknown): value is FirewallAllowlistRule {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const rec = value as Record<string, unknown>;
  if (typeof rec.id !== 'string' || !rec.id.trim()) return false;
  if (typeof rec.targetApp !== 'string' || !normalizeTargetApp(rec.targetApp)) return false;
  if (typeof rec.createdAt !== 'string' || !rec.createdAt.trim()) return false;
  if (rec.handle !== undefined) {
    if (typeof rec.handle !== 'string' || !isOpaqueVoidHandle(rec.handle.trim())) {
      return false;
    }
  }
  if (rec.targetOrigin !== undefined) {
    if (typeof rec.targetOrigin !== 'string' || !normalizeTargetOrigin(rec.targetOrigin)) {
      return false;
    }
  }
  return true;
}

function resolveDefaultFilePath(options: FirewallAllowlistStoreOptions): string {
  if (options.filePath) return options.filePath;
  if (options.userDataDir) {
    return path.join(options.userDataDir, FIREWALL_ALLOWLIST_FILENAME);
  }
  return path.join(process.cwd(), FIREWALL_ALLOWLIST_FILENAME);
}

/**
 * Persists user-approved per-handle / per-destination privacy firewall allowlist rules.
 *
 * Security invariant: raw secret plaintext is never accepted or stored — only rule ID,
 * optional opaque `void://` handle, normalized destination app/origin, and timestamp.
 */
export class FirewallAllowlistStore {
  private readonly filePath: string;
  private rules: FirewallAllowlistRule[] | null = null;
  private mutationQueue: Promise<void> = Promise.resolve();

  constructor(options: FirewallAllowlistStoreOptions = {}) {
    this.filePath = resolveDefaultFilePath(options);
  }

  getFilePath(): string {
    return this.filePath;
  }

  async list(): Promise<FirewallAllowlistRule[]> {
    await this.mutationQueue;
    const all = await this.ensureLoaded();
    return all.map(cloneRule);
  }

  async add(input: AddFirewallAllowlistRuleInput): Promise<FirewallAllowlistRule> {
    return this.enqueue(async () => {
      const targetApp = normalizeTargetApp(input?.targetApp);
      if (!targetApp) {
        throw new Error('targetApp is required for a firewall allowlist rule.');
      }
      const targetOrigin = normalizeTargetOrigin(input?.targetOrigin);
      const handle = normalizeOpaqueHandle(input?.handle);

      const all = await this.ensureLoaded();
      const existing = all.find(
        (rule) =>
          rule.targetApp === targetApp &&
          rule.targetOrigin === targetOrigin &&
          rule.handle === handle
      );
      if (existing) {
        return cloneRule(existing);
      }

      const rule: FirewallAllowlistRule = {
        id: randomUUID(),
        ...(handle !== undefined ? { handle } : {}),
        targetApp,
        ...(targetOrigin !== undefined ? { targetOrigin } : {}),
        createdAt: new Date().toISOString(),
      };
      all.push(rule);
      await this.persist(all);
      return cloneRule(rule);
    });
  }

  async remove(ruleId: string): Promise<boolean> {
    return this.enqueue(async () => {
      if (typeof ruleId !== 'string' || !ruleId.trim()) {
        return false;
      }
      const all = await this.ensureLoaded();
      const next = all.filter((rule) => rule.id !== ruleId);
      if (next.length === all.length) {
        return false;
      }
      this.rules = next;
      await this.persist(next);
      return true;
    });
  }

  async clear(): Promise<number> {
    return this.enqueue(async () => {
      const all = await this.ensureLoaded();
      const removed = all.length;
      this.rules = [];
      await this.persist([]);
      return removed;
    });
  }

  async isAllowlisted(
    handle: string | undefined,
    targetApp: string,
    targetOrigin?: string
  ): Promise<boolean> {
    await this.mutationQueue;
    const normApp = normalizeTargetApp(targetApp);
    if (!normApp) return false;
    const normOrigin = normalizeTargetOrigin(targetOrigin);
    const normHandle =
      typeof handle === 'string' && isOpaqueVoidHandle(handle.trim())
        ? handle.trim()
        : undefined;

    const all = await this.ensureLoaded();
    return all.some((rule) => {
      if (rule.targetApp !== normApp) return false;
      if (rule.targetOrigin !== undefined && rule.targetOrigin !== normOrigin) {
        return false;
      }
      if (rule.handle !== undefined && rule.handle !== normHandle) {
        return false;
      }
      return true;
    });
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.mutationQueue.then(task, task);
    this.mutationQueue = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private async ensureLoaded(): Promise<FirewallAllowlistRule[]> {
    if (this.rules !== null) {
      return this.rules;
    }
    this.rules = await this.readFromDisk();
    return this.rules;
  }

  private async readFromDisk(): Promise<FirewallAllowlistRule[]> {
    let raw: string;
    try {
      raw = await fsPromises.readFile(this.filePath, 'utf8');
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        return [];
      }
      throw err;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return [];
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return [];
    }

    const rawRules = (parsed as Partial<AllowlistStoreFile>).rules;
    if (!Array.isArray(rawRules)) {
      return [];
    }

    const valid: FirewallAllowlistRule[] = [];
    for (const item of rawRules) {
      if (!isValidPersistedRule(item)) continue;
      const targetApp = normalizeTargetApp(item.targetApp);
      const targetOrigin = normalizeTargetOrigin(item.targetOrigin);
      const handle = item.handle ? item.handle.trim() : undefined;
      valid.push({
        id: item.id,
        ...(handle !== undefined ? { handle } : {}),
        targetApp,
        ...(targetOrigin !== undefined ? { targetOrigin } : {}),
        createdAt: item.createdAt,
      });
    }
    return valid;
  }

  private async persist(rules: readonly FirewallAllowlistRule[]): Promise<void> {
    const dir = path.dirname(this.filePath);
    await fsPromises.mkdir(dir, { recursive: true, mode: 0o700 });
    try {
      await fsPromises.chmod(dir, 0o700);
    } catch {
      // Ignore chmod failures on non-POSIX filesystems (e.g., Windows)
    }

    const payload: AllowlistStoreFile = {
      version: 1,
      rules: rules.map(cloneRule),
    };

    const tmpPath = `${this.filePath}.${randomBytes(6).toString('hex')}.tmp`;
    await fsPromises.writeFile(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    try {
      await fsPromises.chmod(tmpPath, 0o600);
    } catch {
      // Ignore on non-POSIX filesystems
    }
    await fsPromises.rename(tmpPath, this.filePath);
    try {
      await fsPromises.chmod(this.filePath, 0o600);
    } catch {
      // Ignore on non-POSIX filesystems
    }
  }
}
