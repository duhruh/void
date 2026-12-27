import type { SecretData } from '../../main/gopass';

export const COMMON_FILE_EXTENSIONS = new Set([
  // Images
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'bmp', 'tiff', 'avif',
  // Audio / Video
  'mp3', 'wav', 'ogg', 'm4a', 'flac', 'mp4', 'webm', 'mov', 'mkv', 'avi',
  // Documents
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf', 'csv', 'md', 'pages', 'numbers', 'key', 'log', 'sql',
  // Archives
  'zip', 'tar', 'gz', 'tgz', 'rar', '7z', 'dmg', 'iso', 'bz2', 'xz',
  // Executables / Binaries
  'exe', 'bin', 'dll', 'so', 'appimage', 'deb', 'rpm', 'msi',
  // Developer / Config
  'json', 'xml', 'yaml', 'yml', 'ini', 'conf', 'cfg', 'sh', 'bat', 'ps1', 'py', 'js', 'ts', 'go', 'rs', 'c', 'cpp', 'h',
  // Certificates / Keys
  'crt', 'pem', 'pub', 'gpg', 'asc', 'sig', 'p12', 'pfx',
]);

const IGNORED_RANK_TOKENS = new Set([
  'websites', 'website', 'otp', 'totp', 'hotp', '2fa', 'mfa',
  'personal', 'work', 'com', 'org', 'net', 'io', 'app', 'root',
  'auth', 'login', 'account',
]);

export interface ExtractedSecretParts {
  rawPassword: string;
  effectivePassword: string;
  passwordWasOtp: boolean;
  totpUri?: string;
  metadata: Record<string, string>;
  remainingNotes: string;
}

export interface MetadataConflict {
  key: string;
  destKey: string;
  sourceKey: string;
  destValue: string;
  sourceValue: string;
  defaultChoice: 'destination' | 'source';
}

export type NotesMergeMode = 'combine' | 'destination' | 'source';

export interface MergeAnalysis {
  hasPasswordConflict: boolean;
  destPassword: string;
  sourcePassword: string;
  defaultPasswordChoice: 'destination' | 'source';
  hasTotpConflict: boolean;
  destTotpUri?: string;
  sourceTotpUri?: string;
  defaultTotpChoice: 'destination' | 'source';
  addedTotpFromSource: boolean;
  metadataConflicts: MetadataConflict[];
  addedMetadataKeys: string[];
  hasNotesConflict: boolean;
  destNotes: string;
  sourceNotes: string;
  defaultNotesMode: NotesMergeMode;
  autoResolvedSummary: string[];
  suggestSwap: boolean;
}

export interface MergeChoices {
  passwordChoice: 'destination' | 'source';
  totpChoice: 'destination' | 'source';
  metadataChoices: Record<string, 'destination' | 'source'>;
  notesMode: NotesMergeMode;
}

/**
 * Returns true if the given string is an otpauth:// (totp/hotp) or steam:// URI.
 */
export function isOtpAuthUri(value: string): boolean {
  return /^(?:otpauth:\/\/(?:totp|hotp)\/|steam:\/\/)/i.test(value.trim());
}

/**
 * Matches Dashboard's file-secret detection so binary entries cannot be merged as text.
 * Does not flag domain names such as `websites/github.com`.
 */
export function isBinarySecretData(secretPath: string, data: SecretData): boolean {
  if (
    data.password === '[Void Secure File]' ||
    data.metadata['Content-Disposition'] !== undefined ||
    data.metadata['Content-Transfer-Encoding'] !== undefined
  ) {
    return true;
  }

  const lastSegment = secretPath ? secretPath.split('/').pop() || '' : '';
  const dotIndex = lastSegment.lastIndexOf('.');
  const ext = dotIndex !== -1 ? lastSegment.slice(dotIndex + 1).toLowerCase() : '';

  return !!(ext && COMMON_FILE_EXTENSIONS.has(ext));
}

/**
 * Extracts normalized password, canonical `totpUri`, metadata, and notes from a SecretData entry.
 * Handles:
 * - First-class `data.totpUri` (v3.3.10+ / TotpMigrationDialog)
 * - Standalone `otpauth://` or `steam://` URI on line 1 (password line)
 * - Legacy mangled `metadata: { otpauth: '//totp/...' }` or `totp:`/`otp:` metadata containing an OTP URI
 * - Standalone `otpauth://` or `steam://` lines inside `rawBody`
 */
export function extractSecretParts(data: SecretData): ExtractedSecretParts {
  let totpUri: string | undefined = data.totpUri?.trim() || undefined;

  const rawPassword = data.password ?? '';
  const passwordWasOtp = isOtpAuthUri(rawPassword);
  const effectivePassword = passwordWasOtp ? '' : rawPassword;
  if (passwordWasOtp && !totpUri) {
    totpUri = rawPassword.trim();
  }

  const metadata: Record<string, string> = {};
  for (const [key, value] of Object.entries(data.metadata || {})) {
    const trimmedKey = key.trim();
    if (!trimmedKey) continue;
    const keyLower = trimmedKey.toLowerCase();
    const trimmedVal = (value ?? '').trim();

    if (keyLower === 'otpauth' && trimmedVal.startsWith('//')) {
      const recovered = `otpauth:${trimmedVal}`;
      if (isOtpAuthUri(recovered)) {
        if (!totpUri) totpUri = recovered;
        continue;
      }
    }

    if ((keyLower === 'totp' || keyLower === 'otp') && isOtpAuthUri(trimmedVal)) {
      if (!totpUri) totpUri = trimmedVal;
      continue;
    }

    metadata[trimmedKey] = value ?? '';
  }

  const remainingLines: string[] = [];
  for (const line of (data.rawBody || '').split(/\r?\n/)) {
    if (isOtpAuthUri(line)) {
      if (!totpUri) totpUri = line.trim();
    } else {
      remainingLines.push(line);
    }
  }

  return {
    rawPassword,
    effectivePassword,
    passwordWasOtp,
    ...(totpUri ? { totpUri } : {}),
    metadata,
    remainingNotes: remainingLines.join('\n').trim(),
  };
}

function tokenizePath(secretPath: string): { all: string[]; leaf: string[] } {
  const segments = secretPath.split('/').filter(Boolean);
  const lastSegment = segments[segments.length - 1] || '';

  const splitTokens = (text: string) =>
    text
      .toLowerCase()
      .split(/[/._@\-]+/)
      .filter((tok) => tok.length >= 2 && !IGNORED_RANK_TOKENS.has(tok));

  return {
    all: Array.from(new Set(splitTokens(secretPath))),
    leaf: Array.from(new Set(splitTokens(lastSegment))),
  };
}

/**
 * Ranks other secrets by path token similarity so matching accounts
 * (e.g. `websites/github.com/alice`) appear first when merging from an OTP entry (`totp/github/alice`).
 */
export function rankMergeCandidates(currentPath: string, allSecrets: string[]): string[] {
  const currentTokens = tokenizePath(currentPath);
  const candidates = allSecrets.filter((s) => s !== currentPath);

  const scored = candidates.map((candidate) => {
    const candTokens = tokenizePath(candidate);
    let score = 0;

    for (const tok of currentTokens.all) {
      if (candTokens.all.includes(tok)) {
        score += 2;
      } else if (candTokens.all.some((ct) => ct.includes(tok) || tok.includes(ct))) {
        score += 1;
      }
    }

    for (const tok of currentTokens.leaf) {
      if (candTokens.leaf.includes(tok)) {
        score += 3;
      } else if (candTokens.all.includes(tok)) {
        score += 2;
      }
    }

    return { candidate, score };
  });

  scored.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.candidate.localeCompare(b.candidate);
  });

  return scored.map((item) => item.candidate);
}

/**
 * Suggests swapping when Destination has no real non-OTP password and holds a `totpUri`,
 * while Source has a non-empty real non-OTP password.
 */
export function shouldSuggestSwap(dest: SecretData, source: SecretData): boolean {
  const destParts = extractSecretParts(dest);
  const sourceParts = extractSecretParts(source);

  const destHasRealPassword = destParts.effectivePassword.trim().length > 0;
  const sourceHasRealPassword = sourceParts.effectivePassword.trim().length > 0;

  return !destHasRealPassword && Boolean(destParts.totpUri) && sourceHasRealPassword;
}

/**
 * Extracts a short display label (issuer/account) from an OTP URI for conflict/preview UI.
 */
export function formatTotpUriLabel(uri: string): string {
  try {
    const parsed = new URL(uri);
    const label = decodeURIComponent(parsed.pathname.replace(/^\/+/, ''));
    const issuer = parsed.searchParams.get('issuer');
    if (label && issuer && !label.toLowerCase().startsWith(issuer.toLowerCase())) {
      return `${issuer} (${label})`;
    }
    if (label) return label;
    if (issuer) return issuer;
  } catch {
    // Fall through to raw URI
  }
  return uri;
}

/**
 * Analyzes two secrets to determine auto-resolutions, conflicts, and swap suggestions.
 */
export function analyzeSecretMerge(dest: SecretData, source: SecretData): MergeAnalysis {
  const destParts = extractSecretParts(dest);
  const sourceParts = extractSecretParts(source);
  const autoResolvedSummary: string[] = [];

  // Password analysis
  const destHasEffective = destParts.effectivePassword.trim().length > 0;
  const sourceHasEffective = sourceParts.effectivePassword.trim().length > 0;

  let hasPasswordConflict = false;
  let defaultPasswordChoice: 'destination' | 'source' = 'destination';
  let displayDestPassword = destParts.effectivePassword;
  let displaySourcePassword = sourceParts.effectivePassword;

  if (destHasEffective && sourceHasEffective) {
    if (destParts.effectivePassword !== sourceParts.effectivePassword) {
      hasPasswordConflict = true;
      defaultPasswordChoice = 'destination';
    }
  } else if (!destHasEffective && sourceHasEffective) {
    defaultPasswordChoice = 'source';
    if (destParts.passwordWasOtp) {
      autoResolvedSummary.push('Kept password from source and promoted destination OTP URI to 2FA / TOTP.');
    } else {
      autoResolvedSummary.push('Used password from source because destination password is empty.');
    }
  } else if (destHasEffective && !sourceHasEffective) {
    defaultPasswordChoice = 'destination';
    if (sourceParts.passwordWasOtp) {
      autoResolvedSummary.push('Kept destination password and promoted source OTP URI to 2FA / TOTP.');
    }
  } else {
    if (
      destParts.rawPassword.trim() &&
      sourceParts.rawPassword.trim() &&
      destParts.rawPassword !== sourceParts.rawPassword &&
      !destParts.passwordWasOtp &&
      !sourceParts.passwordWasOtp
    ) {
      hasPasswordConflict = true;
      displayDestPassword = destParts.rawPassword;
      displaySourcePassword = sourceParts.rawPassword;
    } else {
      displayDestPassword = destParts.passwordWasOtp ? '' : destParts.rawPassword;
      displaySourcePassword = sourceParts.passwordWasOtp ? '' : sourceParts.rawPassword;
    }
  }

  // TOTP analysis
  let hasTotpConflict = false;
  let addedTotpFromSource = false;
  const destTotpUri = destParts.totpUri;
  const sourceTotpUri = sourceParts.totpUri;

  if (!destTotpUri && sourceTotpUri) {
    addedTotpFromSource = true;
    autoResolvedSummary.push('Attached 2FA / TOTP token from source.');
  } else if (destTotpUri && sourceTotpUri && destTotpUri !== sourceTotpUri) {
    hasTotpConflict = true;
  }

  // Case-insensitive metadata analysis
  const metadataConflicts: MetadataConflict[] = [];
  const addedMetadataKeys: string[] = [];

  const destKeyMap = new Map<string, string>();
  for (const key of Object.keys(destParts.metadata)) {
    destKeyMap.set(key.toLowerCase(), key);
  }

  for (const sourceKey of Object.keys(sourceParts.metadata)) {
    const lower = sourceKey.toLowerCase();
    const sourceVal = sourceParts.metadata[sourceKey] ?? '';
    const sourceTrimmed = sourceVal.trim();
    const matchingDestKey = destKeyMap.get(lower);

    if (!matchingDestKey) {
      if (sourceTrimmed.length > 0) {
        addedMetadataKeys.push(sourceKey);
      }
      continue;
    }

    const destVal = destParts.metadata[matchingDestKey] ?? '';
    const destTrimmed = destVal.trim();

    if (!destTrimmed && sourceTrimmed) {
      addedMetadataKeys.push(matchingDestKey);
    } else if (destTrimmed && sourceTrimmed && destTrimmed !== sourceTrimmed) {
      metadataConflicts.push({
        key: matchingDestKey,
        destKey: matchingDestKey,
        sourceKey,
        destValue: destVal,
        sourceValue: sourceVal,
        defaultChoice: 'destination',
      });
    }
  }

  if (addedMetadataKeys.length > 0) {
    autoResolvedSummary.push(
      `Added ${addedMetadataKeys.length} ${addedMetadataKeys.length === 1 ? 'field' : 'fields'} from source: ${addedMetadataKeys.join(', ')}.`
    );
  }

  // Notes analysis
  const destNotes = destParts.remainingNotes;
  const sourceNotes = sourceParts.remainingNotes;
  const hasNotesConflict = Boolean(destNotes && sourceNotes && destNotes !== sourceNotes);

  if (!destNotes && sourceNotes) {
    autoResolvedSummary.push('Copied notes from source.');
  }

  return {
    hasPasswordConflict,
    destPassword: displayDestPassword,
    sourcePassword: displaySourcePassword,
    defaultPasswordChoice,
    hasTotpConflict,
    ...(destTotpUri ? { destTotpUri } : {}),
    ...(sourceTotpUri ? { sourceTotpUri } : {}),
    defaultTotpChoice: 'destination',
    addedTotpFromSource,
    metadataConflicts,
    addedMetadataKeys,
    hasNotesConflict,
    destNotes,
    sourceNotes,
    defaultNotesMode: 'combine',
    autoResolvedSummary,
    suggestSwap: shouldSuggestSwap(dest, source),
  };
}

/**
 * Produces the deterministic merged SecretData according to user conflict choices.
 */
export function buildMergedSecret(
  dest: SecretData,
  source: SecretData,
  choices: MergeChoices
): SecretData {
  const destParts = extractSecretParts(dest);
  const sourceParts = extractSecretParts(source);
  const analysis = analyzeSecretMerge(dest, source);

  const password =
    choices.passwordChoice === 'source' ? analysis.sourcePassword : analysis.destPassword;

  let totpUri: string | undefined;
  if (analysis.destTotpUri && analysis.sourceTotpUri) {
    if (analysis.destTotpUri === analysis.sourceTotpUri) {
      totpUri = analysis.destTotpUri;
    } else {
      totpUri = choices.totpChoice === 'source' ? analysis.sourceTotpUri : analysis.destTotpUri;
    }
  } else {
    totpUri = analysis.destTotpUri || analysis.sourceTotpUri;
  }

  const metadata: Record<string, string> = {};
  const keyByLower = new Map<string, string>();

  for (const [key, value] of Object.entries(destParts.metadata)) {
    metadata[key] = value;
    keyByLower.set(key.toLowerCase(), key);
  }

  for (const [sourceKey, sourceValue] of Object.entries(sourceParts.metadata)) {
    const lower = sourceKey.toLowerCase();
    const existingKey = keyByLower.get(lower);
    const sourceTrimmed = (sourceValue ?? '').trim();

    if (!existingKey) {
      if (sourceTrimmed.length > 0) {
        metadata[sourceKey] = sourceValue;
        keyByLower.set(lower, sourceKey);
      }
      continue;
    }

    const destValue = metadata[existingKey] ?? '';
    const destTrimmed = destValue.trim();

    if (!destTrimmed && sourceTrimmed) {
      metadata[existingKey] = sourceValue;
    } else if (destTrimmed && sourceTrimmed && destTrimmed !== sourceTrimmed) {
      const choice = choices.metadataChoices[existingKey] ?? 'destination';
      metadata[existingKey] = choice === 'source' ? sourceValue : destValue;
    }
  }

  let rawBody = '';
  if (analysis.destNotes && analysis.sourceNotes) {
    if (analysis.destNotes === analysis.sourceNotes) {
      rawBody = analysis.destNotes;
    } else if (choices.notesMode === 'destination') {
      rawBody = analysis.destNotes;
    } else if (choices.notesMode === 'source') {
      rawBody = analysis.sourceNotes;
    } else {
      rawBody = `${analysis.destNotes}\n\n${analysis.sourceNotes}`;
    }
  } else {
    rawBody = analysis.destNotes || analysis.sourceNotes || '';
  }

  return {
    password,
    metadata,
    rawBody,
    ...(totpUri ? { totpUri } : {}),
  };
}
