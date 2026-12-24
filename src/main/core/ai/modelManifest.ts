import type { AiCapability } from './types';

export type MicroModelCapability = Extract<
  AiCapability,
  'embed' | 'classify_secret' | 'summarize_intent'
>;

export const MICRO_MODEL_CAPABILITIES: readonly MicroModelCapability[] = [
  'embed',
  'classify_secret',
  'summarize_intent',
] as const;

/** Hard upper bound for any embedded micro-AI bundle (< 100 MB). */
export const MAX_MICRO_MODEL_SIZE_BYTES = 100 * 1024 * 1024;

export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/i;

export const DEFAULT_MICRO_MODEL_ID = 'void-micro-onnx-v1';

export interface MicroModelManifestEntry {
  readonly id: string;
  readonly name: string;
  readonly filename: string;
  readonly version: string;
  /** Exact bundle byte length; strictly less than 100 MB (MAX_MICRO_MODEL_SIZE_BYTES). */
  readonly sizeBytes: number;
  /** HTTPS GitHub Release asset URL. */
  readonly downloadUrl: string;
  /** Pinned 64-character lowercase hexadecimal SHA-256 digest. */
  readonly sha256: string;
  readonly capabilities: readonly MicroModelCapability[];
  /** Optional detached signature asset URL on the same HTTPS release. */
  readonly signatureUrl?: string;
  readonly description?: string;
}

/**
 * Pinned catalog of < 100 MB ONNX Micro-AI bundles (Decision #4 / Issue #82).
 *
 * The pinned SHA-256 digest must be updated in lockstep whenever a new signed
 * release asset is published to GitHub Releases.
 */
export const MICRO_MODEL_MANIFEST: readonly MicroModelManifestEntry[] = Object.freeze([
  Object.freeze({
    id: DEFAULT_MICRO_MODEL_ID,
    name: 'Void Micro ONNX (INT8)',
    filename: 'void-micro-v1-int8.onnx',
    version: '1.0.0',
    sizeBytes: 38 * 1024 * 1024,
    downloadUrl:
      'https://github.com/duhruh/void/releases/download/micro-ai-v1.0.0/void-micro-v1-int8.onnx',
    signatureUrl:
      'https://github.com/duhruh/void/releases/download/micro-ai-v1.0.0/void-micro-v1-int8.onnx.sig',
    sha256: '4d9f8c2b7e1a6053d4b8e2f91c7a3d60b5e8f1a2c4d7e9b0f3a6c8d1e4b7a902',
    capabilities: MICRO_MODEL_CAPABILITIES,
    description:
      'Quantized INT8 on-device model for local semantic embeddings, Paste Guard classification, and broker intent summaries.',
  }),
]);

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX_REGEX.test(value.trim());
}

export function normalizeSha256(value: string): string {
  if (!isValidSha256Hex(value)) {
    throw new Error('Invalid SHA-256 digest: expected a 64-character hexadecimal string.');
  }
  return value.trim().toLowerCase();
}

export function isSafeBundleFilename(filename: string): boolean {
  if (typeof filename !== 'string' || !filename.trim()) return false;
  if (filename !== filename.trim()) return false;
  if (filename === '.' || filename === '..') return false;
  if (filename.includes('/') || filename.includes('\\') || filename.includes('\0')) return false;
  if (filename.includes('..')) return false;
  return /^[a-zA-Z0-9._-]+$/.test(filename);
}

export function validateManifestEntry(entry: MicroModelManifestEntry): void {
  if (!entry || typeof entry !== 'object') {
    throw new Error('Micro model manifest entry is required.');
  }
  if (!entry.id || typeof entry.id !== 'string' || !/^[a-zA-Z0-9._-]+$/.test(entry.id)) {
    throw new Error(`Invalid micro model id: ${String(entry.id)}`);
  }
  if (!isSafeBundleFilename(entry.filename)) {
    throw new Error(`Unsafe micro model filename: ${String(entry.filename)}`);
  }
  if (!entry.version || typeof entry.version !== 'string') {
    throw new Error(`Invalid micro model version for "${entry.id}".`);
  }
  if (
    typeof entry.sizeBytes !== 'number' ||
    !Number.isFinite(entry.sizeBytes) ||
    !Number.isInteger(entry.sizeBytes) ||
    entry.sizeBytes <= 0 ||
    entry.sizeBytes >= MAX_MICRO_MODEL_SIZE_BYTES
  ) {
    throw new Error(
      `Invalid micro model sizeBytes (${String(entry.sizeBytes)}): must be an integer strictly below ${MAX_MICRO_MODEL_SIZE_BYTES} bytes.`
    );
  }
  if (!isValidSha256Hex(entry.sha256)) {
    throw new Error(
      `Invalid pinned SHA-256 for micro model "${entry.id}": expected 64 hex characters.`
    );
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(entry.downloadUrl);
  } catch {
    throw new Error(`Invalid downloadUrl for micro model "${entry.id}".`);
  }
  if (parsedUrl.protocol !== 'https:') {
    throw new Error(
      `Insecure downloadUrl protocol "${parsedUrl.protocol}" for micro model "${entry.id}": HTTPS is strictly required.`
    );
  }
  if (entry.signatureUrl !== undefined) {
    let parsedSigUrl: URL;
    try {
      parsedSigUrl = new URL(entry.signatureUrl);
    } catch {
      throw new Error(`Invalid signatureUrl for micro model "${entry.id}".`);
    }
    if (parsedSigUrl.protocol !== 'https:') {
      throw new Error(
        `Insecure signatureUrl protocol "${parsedSigUrl.protocol}" for micro model "${entry.id}": HTTPS is strictly required.`
      );
    }
  }
  if (!Array.isArray(entry.capabilities) || entry.capabilities.length === 0) {
    throw new Error(`Micro model "${entry.id}" must declare at least one capability.`);
  }
}

export function listMicroModels(): readonly MicroModelManifestEntry[] {
  return MICRO_MODEL_MANIFEST;
}

export function getDefaultMicroModel(): MicroModelManifestEntry {
  return MICRO_MODEL_MANIFEST[0];
}

export function getMicroModelById(id: string): MicroModelManifestEntry | undefined {
  if (typeof id !== 'string') return undefined;
  return MICRO_MODEL_MANIFEST.find((entry) => entry.id === id);
}
