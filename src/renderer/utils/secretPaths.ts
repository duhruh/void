export interface SecretPathValidation {
  valid: boolean;
  normalized: string;
  error?: string;
  warning?: string;
  willOverwrite: boolean;
  createsNewDirectory: boolean;
}

export interface BatchMovePlan {
  valid: boolean;
  error?: string;
  moves: Array<{ from: string; to: string }>;
  conflicts: string[];
  createsNewDirectory: boolean;
  targetDirectory: string;
}

const CONTROL_CHAR_REGEX = /[\x00-\x1f]/;

/**
 * Normalize a gopass secret or directory path:
 * converts backslashes, trims whitespace, collapses slashes, strips leading/trailing slashes.
 */
export function normalizeSecretPath(raw: string): string {
  return raw
    .replace(/\\/g, '/')
    .trim()
    .replace(/\/+/g, '/')
    .replace(/^\/+|\/+$/g, '');
}

/**
 * Split a secret path into its parent directory and leaf secret name.
 */
export function splitSecretPath(secretPath: string): { directory: string; name: string } {
  const normalized = normalizeSecretPath(secretPath);
  const lastSlash = normalized.lastIndexOf('/');
  if (lastSlash === -1) {
    return { directory: '', name: normalized };
  }
  return {
    directory: normalized.slice(0, lastSlash),
    name: normalized.slice(lastSlash + 1),
  };
}

/**
 * Join a directory path and leaf name cleanly.
 */
export function joinSecretPath(directory: string, name: string): string {
  const normDir = normalizeSecretPath(directory);
  const normName = normalizeSecretPath(name);
  if (normDir && normName) return `${normDir}/${normName}`;
  return normDir || normName;
}

/**
 * Extract all unique ancestor directory paths from a flat list of secrets, sorted ascending.
 */
export function extractAllDirectories(secrets: string[]): string[] {
  const dirs = new Set<string>();
  for (const secretPath of secrets) {
    const normalized = normalizeSecretPath(secretPath);
    const parts = normalized.split('/');
    for (let i = 1; i < parts.length; i++) {
      const dir = parts.slice(0, i).join('/');
      if (dir) {
        dirs.add(dir);
      }
    }
  }
  return Array.from(dirs).sort();
}

/**
 * Return all proper ancestor directory paths for a given relative folder path
 * (e.g. 'a/b/c' -> ['a', 'a/b'], 'a' -> []).
 */
export function getAncestorFolders(folder: string): string[] {
  const normalized = normalizeSecretPath(folder);
  if (!normalized) return [];
  const parts = normalized.split('/');
  const ancestors: string[] = [];
  for (let i = 1; i < parts.length; i++) {
    ancestors.push(parts.slice(0, i).join('/'));
  }
  return ancestors;
}

/**
 * Given a list of relative folder paths, return the set of folders that have
 * at least one descendant folder in the list.
 */
export function getParentFolders(folders: string[]): Set<string> {
  const known = new Set(folders);
  const parents = new Set<string>();
  for (const folder of folders) {
    for (const ancestor of getAncestorFolders(folder)) {
      if (known.has(ancestor)) {
        parents.add(ancestor);
      }
    }
  }
  return parents;
}

/**
 * Filter folders for display in the Pane 1 navigation tree.
 * When a search query is active, collapsed state is ignored so matching nested folders are revealed.
 */
export function filterVisibleFolders(
  folders: string[],
  collapsedFolders: ReadonlySet<string>,
  query: string
): string[] {
  const q = query.trim().toLowerCase();
  if (q) {
    return folders.filter((f) => f.toLowerCase().includes(q));
  }
  return folders.filter((folder) => {
    for (const ancestor of getAncestorFolders(folder)) {
      if (collapsedFolders.has(ancestor)) {
        return false;
      }
    }
    return true;
  });
}

/**
 * Translate a Pane 1 folder key ('root' or relative folder path) to a full gopass path
 * considering the currently selected store/mount.
 */
export function resolveFullFolderPath(folder: string, selectedStore: string): string {
  const isSubMount = selectedStore !== 'all' && selectedStore !== 'root';
  if (isSubMount) {
    if (!folder || folder === 'root') return selectedStore;
    return `${selectedStore}/${normalizeSecretPath(folder)}`;
  }
  if (!folder || folder === 'root') return '';
  return normalizeSecretPath(folder);
}

/**
 * Inverse mapping from a full gopass directory path back to Pane 1's relative folder key
 * for the currently selected store/mount. Returns null if the folder moved outside the active store.
 */
export function toRelativeFolderPath(fullFolderPath: string, selectedStore: string): string | null {
  const normalized = normalizeSecretPath(fullFolderPath);
  const isSubMount = selectedStore !== 'all' && selectedStore !== 'root';
  if (isSubMount) {
    if (normalized === selectedStore) return 'root';
    if (normalized.startsWith(`${selectedStore}/`)) {
      return normalized.slice(selectedStore.length + 1);
    }
    return null;
  }
  if (!normalized) return 'root';
  return normalized;
}

function validatePathSegments(normalized: string, label: string): string | undefined {
  const segments = normalized.split('/');
  for (const seg of segments) {
    if (seg.trim() === '') {
      return `${label} contains an empty path segment.`;
    }
    if (seg === '.' || seg === '..') {
      return `${label} cannot contain "." or ".." segments.`;
    }
    if (CONTROL_CHAR_REGEX.test(seg)) {
      return `${label} cannot contain control characters.`;
    }
  }
  return undefined;
}

function checkStructuralCollisions(
  targetPath: string,
  otherSecrets: Set<string>,
  otherSecretList: string[]
): string | undefined {
  if (otherSecretList.some((s) => s.startsWith(`${targetPath}/`))) {
    return `A directory already exists at "${targetPath}".`;
  }

  const parts = targetPath.split('/');
  for (let i = 1; i < parts.length; i++) {
    const prefix = parts.slice(0, i).join('/');
    if (otherSecrets.has(prefix)) {
      return `Cannot place a secret inside existing secret "${prefix}".`;
    }
  }

  return undefined;
}

/**
 * Validate a target secret path for rename/move operations.
 */
export function validateSecretPath(
  targetPath: string,
  allSecrets: string[],
  options?: { sourcePath?: string; allowOverwrite?: boolean }
): SecretPathValidation {
  const normalized = normalizeSecretPath(targetPath);
  if (!normalized) {
    return {
      valid: false,
      normalized,
      error: 'Secret path cannot be empty.',
      willOverwrite: false,
      createsNewDirectory: false,
    };
  }

  const segmentError = validatePathSegments(normalized, 'Secret path');
  if (segmentError) {
    return {
      valid: false,
      normalized,
      error: segmentError,
      willOverwrite: false,
      createsNewDirectory: false,
    };
  }

  const normalizedSource = options?.sourcePath ? normalizeSecretPath(options.sourcePath) : undefined;
  if (normalizedSource && normalized === normalizedSource) {
    return {
      valid: false,
      normalized,
      error: 'New path is the same as the current path.',
      willOverwrite: false,
      createsNewDirectory: false,
    };
  }

  const otherSecretList = normalizedSource
    ? allSecrets.filter((s) => s !== normalizedSource)
    : allSecrets;
  const otherSecretSet = new Set(otherSecretList);

  const collisionError = checkStructuralCollisions(normalized, otherSecretSet, otherSecretList);
  if (collisionError) {
    return {
      valid: false,
      normalized,
      error: collisionError,
      willOverwrite: false,
      createsNewDirectory: false,
    };
  }

  const willOverwrite = otherSecretSet.has(normalized);
  const warning =
    willOverwrite && !options?.allowOverwrite
      ? 'A secret already exists at this path.'
      : undefined;

  const { directory: parentDir } = splitSecretPath(normalized);
  const createsNewDirectory =
    Boolean(parentDir) && !extractAllDirectories(allSecrets).includes(parentDir);

  return {
    valid: true,
    normalized,
    warning,
    willOverwrite,
    createsNewDirectory,
  };
}

/**
 * Build a validated batch move plan for renaming or moving an entire directory.
 */
export function planFolderMove(
  sourceFolder: string,
  targetFolder: string,
  allSecrets: string[]
): BatchMovePlan {
  const normSource = normalizeSecretPath(sourceFolder);
  const normTarget = normalizeSecretPath(targetFolder);

  if (!normSource) {
    return {
      valid: false,
      error: 'Source directory cannot be empty.',
      moves: [],
      conflicts: [],
      createsNewDirectory: false,
      targetDirectory: normTarget,
    };
  }

  if (normTarget) {
    const segmentError = validatePathSegments(normTarget, 'Directory path');
    if (segmentError) {
      return {
        valid: false,
        error: segmentError,
        moves: [],
        conflicts: [],
        createsNewDirectory: false,
        targetDirectory: normTarget,
      };
    }
  }

  if (normTarget === normSource || normTarget.startsWith(`${normSource}/`)) {
    return {
      valid: false,
      error: 'Cannot move a folder into itself or one of its subfolders.',
      moves: [],
      conflicts: [],
      createsNewDirectory: false,
      targetDirectory: normTarget,
    };
  }

  const prefix = `${normSource}/`;
  const sourceSecrets = allSecrets.filter((s) => s.startsWith(prefix));
  if (sourceSecrets.length === 0) {
    return {
      valid: false,
      error: 'No secrets found in this directory.',
      moves: [],
      conflicts: [],
      createsNewDirectory: false,
      targetDirectory: normTarget,
    };
  }

  const movingSet = new Set(sourceSecrets);
  const remainingSecretsList = allSecrets.filter((s) => !movingSet.has(s));
  const remainingSecretsSet = new Set(remainingSecretsList);

  const moves: Array<{ from: string; to: string }> = [];
  const conflicts: string[] = [];

  for (const from of sourceSecrets) {
    const to = normTarget
      ? `${normTarget}${from.slice(normSource.length)}`
      : from.slice(normSource.length + 1);

    const collisionError = checkStructuralCollisions(to, remainingSecretsSet, remainingSecretsList);
    if (collisionError) {
      return {
        valid: false,
        error: collisionError,
        moves: [],
        conflicts: [],
        createsNewDirectory: false,
        targetDirectory: normTarget,
      };
    }

    if (remainingSecretsSet.has(to)) {
      conflicts.push(to);
    }

    moves.push({ from, to });
  }

  const createsNewDirectory =
    Boolean(normTarget) && !extractAllDirectories(allSecrets).includes(normTarget);

  return {
    valid: true,
    moves,
    conflicts,
    createsNewDirectory,
    targetDirectory: normTarget,
  };
}

/**
 * Build a validated batch move plan for moving one or more secrets into a destination directory.
 */
export function planSecretsMoveToDirectory(
  sourcePaths: string[],
  targetDirectory: string,
  allSecrets: string[]
): BatchMovePlan {
  const normTarget = normalizeSecretPath(targetDirectory);

  if (normTarget) {
    const segmentError = validatePathSegments(normTarget, 'Directory path');
    if (segmentError) {
      return {
        valid: false,
        error: segmentError,
        moves: [],
        conflicts: [],
        createsNewDirectory: false,
        targetDirectory: normTarget,
      };
    }
  }

  const uniqueSources = Array.from(new Set(sourcePaths.map(normalizeSecretPath).filter(Boolean)));
  const moves: Array<{ from: string; to: string }> = [];

  for (const from of uniqueSources) {
    const { name } = splitSecretPath(from);
    const to = joinSecretPath(normTarget, name);
    if (from !== to) {
      moves.push({ from, to });
    }
  }

  if (moves.length === 0) {
    return {
      valid: false,
      error: 'Selected secret(s) are already in that directory.',
      moves: [],
      conflicts: [],
      createsNewDirectory: false,
      targetDirectory: normTarget,
    };
  }

  const seenTargets = new Set<string>();
  for (const move of moves) {
    if (seenTargets.has(move.to)) {
      const { name } = splitSecretPath(move.to);
      return {
        valid: false,
        error: `Multiple selected secrets share the same name ("${name}"). Rename one before moving them together.`,
        moves: [],
        conflicts: [],
        createsNewDirectory: false,
        targetDirectory: normTarget,
      };
    }
    seenTargets.add(move.to);
  }

  const movingSet = new Set(moves.map((m) => m.from));
  const remainingSecretsList = allSecrets.filter((s) => !movingSet.has(s));
  const remainingSecretsSet = new Set(remainingSecretsList);

  const conflicts: string[] = [];
  for (const move of moves) {
    const collisionError = checkStructuralCollisions(move.to, remainingSecretsSet, remainingSecretsList);
    if (collisionError) {
      return {
        valid: false,
        error: collisionError,
        moves: [],
        conflicts: [],
        createsNewDirectory: false,
        targetDirectory: normTarget,
      };
    }
    if (remainingSecretsSet.has(move.to)) {
      conflicts.push(move.to);
    }
  }

  const createsNewDirectory =
    Boolean(normTarget) && !extractAllDirectories(allSecrets).includes(normTarget);

  return {
    valid: true,
    moves,
    conflicts,
    createsNewDirectory,
    targetDirectory: normTarget,
  };
}
