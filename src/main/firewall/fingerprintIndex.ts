import * as crypto from 'crypto';
import type {
  FingerprintIndexStats,
  FingerprintMatch,
  IndexedVaultSecret,
  SecretVariantKind,
} from './types';

export const DEFAULT_MIN_FINGERPRINT_LENGTH = 8;
const DEFAULT_BLOOM_BYTES = 8192; // 65,536 bits — tiny RAM footprint, low false-positive rate
const HMAC_KEY_BYTES = 32;

interface IndexedEntry {
  handle: string;
  variant: SecretVariantKind;
  length: number;
}

function toBase64Url(base64: string): string {
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function buildVariants(
  value: string,
  minLength: number
): Array<{ variant: SecretVariantKind; encoded: string }> {
  const result: Array<{ variant: SecretVariantKind; encoded: string }> = [];
  const seen = new Set<string>();

  const push = (variant: SecretVariantKind, encoded: string) => {
    if (!encoded || encoded.length < minLength || seen.has(encoded)) return;
    seen.add(encoded);
    result.push({ variant, encoded });
  };

  const trimmed = value.trim();
  push('raw', value);
  if (trimmed !== value) {
    push('raw', trimmed);
  }

  try {
    push('url_encoded', encodeURIComponent(value));
    if (trimmed !== value) {
      push('url_encoded', encodeURIComponent(trimmed));
    }
  } catch {
    // Ignore lone surrogate values
  }

  const base64 = Buffer.from(value, 'utf8').toString('base64');
  push('base64', base64);
  push('base64url', toBase64Url(base64));

  return result;
}

export interface SecretFingerprintIndexOptions {
  /** Minimum variant length to index (suppresses false positives on short words). Default: 8. */
  minLength?: number;
  /** Bloom filter size in bytes. Default: 8192 (65,536 bits). */
  bloomBytes?: number;
}

/**
 * In-RAM keyed HMAC-SHA256 + rolling Bloom filter index of unlocked vault secrets.
 *
 * Security invariants:
 * - Ephemeral CSPRNG HMAC key lives strictly in main-process RAM (never persisted to disk).
 * - Raw secret plaintext is NEVER stored inside this index; only keyed HMAC digests mapped
 *   to opaque `void://` handles and variant lengths are retained.
 * - `purge()` immediately zeroes the HMAC key and Bloom bitset and clears all digest maps.
 */
export class SecretFingerprintIndex {
  private readonly minLength: number;
  private readonly bloomBytes: number;
  private hmacKey: Buffer;
  private hmacKeyActive = true;
  private bloomBits: Uint8Array;
  private readonly digestMap = new Map<string, IndexedEntry[]>();
  private readonly distinctLengths = new Set<number>();
  private indexedSecretCount = 0;
  private indexedVariantCount = 0;

  constructor(options: SecretFingerprintIndexOptions = {}) {
    this.minLength = Math.max(4, options.minLength ?? DEFAULT_MIN_FINGERPRINT_LENGTH);
    this.bloomBytes = Math.max(256, options.bloomBytes ?? DEFAULT_BLOOM_BYTES);
    this.hmacKey = crypto.randomBytes(HMAC_KEY_BYTES);
    this.bloomBits = new Uint8Array(this.bloomBytes);
  }

  private ensureActiveKey(): Buffer {
    if (!this.hmacKeyActive || this.hmacKey.length !== HMAC_KEY_BYTES) {
      this.hmacKey = crypto.randomBytes(HMAC_KEY_BYTES);
      this.hmacKeyActive = true;
    }
    return this.hmacKey;
  }

  private computeDigest(candidate: string): Buffer {
    return crypto.createHmac('sha256', this.ensureActiveKey()).update(candidate, 'utf8').digest();
  }

  private bloomPositions(digest: Buffer): [number, number, number] {
    const bitCount = this.bloomBits.length * 8;
    const h1 = digest.readUInt32BE(0) % bitCount;
    const h2 = digest.readUInt32BE(4) % bitCount;
    const h3 = digest.readUInt32BE(8) % bitCount;
    return [h1, h2, h3];
  }

  private bloomAdd(digest: Buffer): void {
    const [p1, p2, p3] = this.bloomPositions(digest);
    this.bloomBits[p1 >>> 3] |= 1 << (p1 & 7);
    this.bloomBits[p2 >>> 3] |= 1 << (p2 & 7);
    this.bloomBits[p3 >>> 3] |= 1 << (p3 & 7);
  }

  private bloomMightContain(digest: Buffer): boolean {
    const [p1, p2, p3] = this.bloomPositions(digest);
    return (
      (this.bloomBits[p1 >>> 3] & (1 << (p1 & 7))) !== 0 &&
      (this.bloomBits[p2 >>> 3] & (1 << (p2 & 7))) !== 0 &&
      (this.bloomBits[p3 >>> 3] & (1 << (p3 & 7))) !== 0
    );
  }

  /**
   * Rebuilds the fingerprint index from unlocked vault secrets using a fresh CSPRNG HMAC key.
   */
  rebuild(secrets: readonly IndexedVaultSecret[]): void {
    this.purge();
    this.ensureActiveKey();
    for (const secret of secrets) {
      this.indexSecret(secret);
    }
  }

  /**
   * Indexes a single secret's raw and encoded variants mapped strictly to its opaque handle.
   */
  indexSecret(secret: IndexedVaultSecret): void {
    if (!secret || !secret.handle || typeof secret.value !== 'string') {
      return;
    }
    if (secret.value.length < this.minLength) {
      return;
    }

    const variants = buildVariants(secret.value, this.minLength);
    if (variants.length === 0) return;

    this.indexedSecretCount++;
    for (const { variant, encoded } of variants) {
      const digest = this.computeDigest(encoded);
      this.bloomAdd(digest);
      const hex = digest.toString('hex');
      const existing = this.digestMap.get(hex);
      const entry: IndexedEntry = {
        handle: secret.handle,
        variant,
        length: encoded.length,
      };
      if (existing) {
        if (!existing.some((e) => e.handle === entry.handle && e.variant === entry.variant)) {
          existing.push(entry);
          this.indexedVariantCount++;
        }
      } else {
        this.digestMap.set(hex, [entry]);
        this.indexedVariantCount++;
      }
      this.distinctLengths.add(encoded.length);
    }
  }

  /**
   * Scans clipboard/text payload for exact or embedded matches against indexed vault secrets.
   * Returns opaque `void://` handles and span offsets only — never raw secret values.
   */
  matchText(payload: string): FingerprintMatch[] {
    if (!payload || !this.hmacKeyActive || this.digestMap.size === 0) {
      return [];
    }
    if (payload.length < this.minLength) {
      return [];
    }

    const matches: FingerprintMatch[] = [];
    const seenSpanHandle = new Set<string>();
    const lengthsDesc = Array.from(this.distinctLengths).sort((a, b) => b - a);

    // Check sliding windows only for lengths actually present in the index
    // (capped gracefully for very large clipboard blobs).
    const maxScanLength = Math.min(payload.length, 256 * 1024);
    const haystack = maxScanLength < payload.length ? payload.slice(0, maxScanLength) : payload;

    for (const len of lengthsDesc) {
      if (len > haystack.length) continue;

      // Exact full-payload fast path
      if (len === haystack.length) {
        this.recordIfMatched(haystack, 0, len, matches, seenSpanHandle);
        continue;
      }

      // Slide across haystack checking Bloom filter first, then exact keyed HMAC map.
      const limit = haystack.length - len;
      for (let start = 0; start <= limit; start++) {
        // Skip offsets completely covered by an already-recorded longer match at the same start
        const slice = haystack.slice(start, start + len);
        this.recordIfMatched(slice, start, len, matches, seenSpanHandle);
      }
    }

    // Remove shorter matches fully contained within a longer match for the same handle
    const sorted = matches.sort((a, b) => a.spanStart - b.spanStart || b.matchedLength - a.matchedLength);
    const deduped: FingerprintMatch[] = [];
    for (const candidate of sorted) {
      const shadowed = deduped.some(
        (existing) =>
          existing.handle === candidate.handle &&
          existing.spanStart <= candidate.spanStart &&
          existing.spanEnd >= candidate.spanEnd
      );
      if (!shadowed) {
        deduped.push(candidate);
      }
    }
    return deduped;
  }

  private recordIfMatched(
    slice: string,
    start: number,
    length: number,
    matches: FingerprintMatch[],
    seenSpanHandle: Set<string>
  ): void {
    const digest = this.computeDigest(slice);
    if (!this.bloomMightContain(digest)) {
      return;
    }
    const entries = this.digestMap.get(digest.toString('hex'));
    if (!entries) {
      return;
    }
    for (const entry of entries) {
      if (entry.length !== length) continue;
      const key = `${entry.handle}:${start}:${start + length}`;
      if (seenSpanHandle.has(key)) continue;
      seenSpanHandle.add(key);
      matches.push({
        handle: entry.handle,
        variant: entry.variant,
        spanStart: start,
        spanEnd: start + length,
        matchedLength: length,
      });
    }
  }

  getStats(): FingerprintIndexStats {
    return {
      indexedSecretCount: this.indexedSecretCount,
      indexedVariantCount: this.indexedVariantCount,
      hmacKeyActive: this.hmacKeyActive,
    };
  }

  /**
   * Immediately zeroizes the ephemeral HMAC key and Bloom filter and clears all digest maps.
   */
  purge(): void {
    this.hmacKey.fill(0);
    this.hmacKeyActive = false;
    this.bloomBits.fill(0);
    this.digestMap.clear();
    this.distinctLengths.clear();
    this.indexedSecretCount = 0;
    this.indexedVariantCount = 0;
  }
}
