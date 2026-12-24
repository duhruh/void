import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import type { NormalizedOriginSnapshot, OriginBridge } from './originBridge';
import type { ForegroundAppInfo, TargetInspector } from './targetInspector';

export type RepoVcsKind = 'git' | 'jj' | 'both';

export interface DetectedRepoContext {
  name: string;
  rootPath: string;
  vcs: RepoVcsKind;
  source: 'window-title' | 'cwd';
}

export interface LocalContextSnapshot {
  app: ForegroundAppInfo;
  origin: NormalizedOriginSnapshot | null;
  repo: DetectedRepoContext | null;
  capturedAt: number;
}

export interface RepoDetectionOptions {
  existsSync?: (targetPath: string) => boolean;
  homeDir?: string;
  maxWalkDepth?: number;
}

export interface ContextAwarenessOptions extends RepoDetectionOptions {
  targetInspector: Pick<TargetInspector, 'getActiveDestination'>;
  originBridge?: Pick<OriginBridge, 'getCurrentOrigin'>;
  now?: () => number;
}

const DEFAULT_MAX_WALK_DEPTH = 12;

const WINDOWS_PATH_RE = /[a-zA-Z]:[\\/][^\r\n"<>|*?]+/g;
const POSIX_PATH_RE = /(?:~|\/)(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+/g;

function normalizeCandidatePath(raw: string, homeDir: string): string {
  let cleaned = raw.trim().replace(/[\s)\],;:]+$/, '');
  if (cleaned === '~') {
    return homeDir;
  }
  if (cleaned.startsWith('~/') || cleaned.startsWith('~\\')) {
    const pathApi = getPathApi(homeDir);
    cleaned = pathApi.join(homeDir, cleaned.slice(2));
  }
  return cleaned;
}

function getPathApi(targetPath: string): typeof path.posix | typeof path.win32 {
  return /^[a-zA-Z]:[\\/]/.test(targetPath) ? path.win32 : path.posix;
}

/**
 * Walks upward from `startPath` looking for `.git` and/or `.jj` markers.
 * Purely local filesystem checks; zero network access.
 */
export function detectRepoFromPath(
  startPath: string,
  source: 'window-title' | 'cwd',
  options: RepoDetectionOptions = {}
): DetectedRepoContext | null {
  if (!startPath || typeof startPath !== 'string') {
    return null;
  }

  const existsSync = options.existsSync ?? fs.existsSync;
  const homeDir = options.homeDir ?? os.homedir();
  const maxWalkDepth = options.maxWalkDepth ?? DEFAULT_MAX_WALK_DEPTH;

  const normalized = normalizeCandidatePath(startPath, homeDir);
  if (!normalized) {
    return null;
  }

  const pathApi = getPathApi(normalized);
  let current = pathApi.normalize(normalized);

  for (let depth = 0; depth <= maxWalkDepth; depth++) {
    const hasGit = existsSync(pathApi.join(current, '.git'));
    const hasJj = existsSync(pathApi.join(current, '.jj'));

    if (hasGit || hasJj) {
      const vcs: RepoVcsKind = hasGit && hasJj ? 'both' : hasJj ? 'jj' : 'git';
      const trimmedRoot =
        current.length > 1 && (current.endsWith('/') || current.endsWith('\\'))
          ? current.slice(0, -1)
          : current;
      const name = pathApi.basename(trimmedRoot) || trimmedRoot;
      return {
        name,
        rootPath: trimmedRoot,
        vcs,
        source,
      };
    }

    const parent = pathApi.dirname(current);
    if (parent === current) {
      break;
    }
    current = parent;
  }

  return null;
}

/**
 * Extracts likely local filesystem paths from an editor/terminal window title
 * and resolves the enclosing Git or Jujutsu repository root if present.
 */
export function detectRepoFromTitle(
  windowTitle: string | undefined,
  options: RepoDetectionOptions = {}
): DetectedRepoContext | null {
  if (!windowTitle || typeof windowTitle !== 'string') {
    return null;
  }

  const candidates: string[] = [];
  const winMatches = windowTitle.match(WINDOWS_PATH_RE);
  if (winMatches) {
    for (const match of winMatches) {
      candidates.push(match);
    }
  }

  // Strip Windows drive matches before scanning POSIX paths to avoid partial overlaps.
  const remainder = windowTitle.replace(WINDOWS_PATH_RE, ' ');
  const posixMatches = remainder.match(POSIX_PATH_RE);
  if (posixMatches) {
    for (const match of posixMatches) {
      if (match.startsWith('~/') || (match.startsWith('/') && match.length > 2)) {
        candidates.push(match);
      }
    }
  }

  for (const candidate of candidates) {
    const repo = detectRepoFromPath(candidate, 'window-title', options);
    if (repo) {
      return repo;
    }
  }

  return null;
}

/**
 * 100% on-device local context awareness service (RFC 0002 §4.2, #86).
 *
 * Combines active foreground app metadata, fresh browser origin/hostname, and
 * local Git/JJ repository detection for project-aware ranking in M9's Intent Bar.
 * Zero cloud calls, zero network egress.
 */
export class ContextAwareness {
  private readonly targetInspector: Pick<TargetInspector, 'getActiveDestination'>;
  private readonly originBridge?: Pick<OriginBridge, 'getCurrentOrigin'>;
  private readonly existsSync?: (targetPath: string) => boolean;
  private readonly homeDir?: string;
  private readonly maxWalkDepth?: number;
  private readonly now: () => number;

  constructor(options: ContextAwarenessOptions) {
    this.targetInspector = options.targetInspector;
    this.originBridge = options.originBridge;
    this.existsSync = options.existsSync;
    this.homeDir = options.homeDir;
    this.maxWalkDepth = options.maxWalkDepth;
    this.now = options.now ?? (() => Date.now());
  }

  async getSnapshot(options: { cwd?: string } = {}): Promise<LocalContextSnapshot> {
    const origin = this.originBridge?.getCurrentOrigin() ?? null;
    const app = await this.targetInspector.getActiveDestination(origin);

    const repoOpts: RepoDetectionOptions = {
      ...(this.existsSync ? { existsSync: this.existsSync } : {}),
      ...(this.homeDir ? { homeDir: this.homeDir } : {}),
      ...(this.maxWalkDepth !== undefined ? { maxWalkDepth: this.maxWalkDepth } : {}),
    };

    const repo =
      (options.cwd ? detectRepoFromPath(options.cwd, 'cwd', repoOpts) : null) ??
      detectRepoFromTitle(app.windowTitle, repoOpts);

    return {
      app,
      origin,
      repo,
      capturedAt: this.now(),
    };
  }
}
