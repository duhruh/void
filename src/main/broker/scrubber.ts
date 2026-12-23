import { Transform, type TransformCallback } from 'stream';
import { StringDecoder } from 'string_decoder';
import type { SecretScrubberLike } from './types';

export const REDACTED_PLACEHOLDER = '[REDACTED:VOID_SECRET]';
export const DEFAULT_MIN_SECRET_LENGTH = 6;

export interface SecretScrubberOptions {
  /** Minimum raw secret length to scrub (prevents corrupting short common words). Default: 6. */
  minLength?: number;
  /** Replacement token. Default: `[REDACTED:VOID_SECRET]`. */
  placeholder?: string;
}

export interface SecretScrubberTransformOptions extends SecretScrubberOptions {
  /** Optional callback invoked with the count of replacements made in each flushed chunk. */
  onScrub?: (replacements: number) => void;
}

function toBase64Url(base64: string): string {
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function buildVariants(secrets: readonly string[], minLength: number): string[] {
  const variantSet = new Set<string>();

  for (const raw of secrets) {
    if (typeof raw !== 'string' || raw.length < minLength) {
      continue;
    }
    variantSet.add(raw);

    try {
      const urlEncoded = encodeURIComponent(raw);
      if (urlEncoded.length >= minLength) {
        variantSet.add(urlEncoded);
      }
    } catch {
      // Ignore malformed lone surrogate inputs
    }

    const base64 = Buffer.from(raw, 'utf8').toString('base64');
    if (base64.length >= minLength) {
      variantSet.add(base64);
    }

    const base64Url = toBase64Url(base64);
    if (base64Url.length >= minLength) {
      variantSet.add(base64Url);
    }
  }

  // Sort longest-first so longer encoded variants win ties at the same index.
  return Array.from(variantSet).sort((a, b) => b.length - a.length);
}

/**
 * Single-pass left-to-right scan that finds the earliest secret variant match
 * (breaking ties by longest variant) so emitted placeholders are never re-scanned.
 */
function findEarliestMatch(
  input: string,
  fromIndex: number,
  variants: readonly string[]
): { index: number; length: number } | null {
  let bestIndex = -1;
  let bestLength = 0;

  for (const variant of variants) {
    const idx = input.indexOf(variant, fromIndex);
    if (idx === -1) {
      continue;
    }
    if (bestIndex === -1 || idx < bestIndex || (idx === bestIndex && variant.length > bestLength)) {
      bestIndex = idx;
      bestLength = variant.length;
    }
  }

  return bestIndex === -1 ? null : { index: bestIndex, length: bestLength };
}

/**
 * Redacts raw, URL-encoded, base64, and base64url encodings of brokered secrets
 * from strings and HTTP header maps.
 */
export class SecretScrubber implements SecretScrubberLike {
  private variants: string[];
  private readonly placeholder: string;
  private maxLen: number;

  constructor(secrets: readonly string[], options: SecretScrubberOptions = {}) {
    const minLength = options.minLength ?? DEFAULT_MIN_SECRET_LENGTH;
    this.placeholder = options.placeholder ?? REDACTED_PLACEHOLDER;
    this.variants = buildVariants(secrets, minLength);
    this.maxLen = this.variants.reduce((max, item) => Math.max(max, item.length), 0);
  }

  get maxVariantLength(): number {
    return this.maxLen;
  }

  scrubString(input: string): { text: string; replacements: number } {
    if (!input || this.variants.length === 0) {
      return { text: input, replacements: 0 };
    }

    let cursor = 0;
    let replacements = 0;
    let output = '';

    while (cursor < input.length) {
      const match = findEarliestMatch(input, cursor, this.variants);
      if (!match) {
        if (replacements === 0) {
          return { text: input, replacements: 0 };
        }
        output += input.slice(cursor);
        break;
      }
      output += input.slice(cursor, match.index);
      output += this.placeholder;
      replacements += 1;
      cursor = match.index + match.length;
    }

    return { text: output, replacements };
  }

  /**
   * Scans `input` for matches and splits off an un-matched overlap tail of at most
   * `overlapSize` characters so streaming transforms never re-scrub emitted placeholders.
   */
  scrubChunk(
    input: string,
    overlapSize: number
  ): { emit: string; tail: string; replacements: number } {
    if (!input || this.variants.length === 0) {
      if (input.length <= overlapSize) {
        return { emit: '', tail: input, replacements: 0 };
      }
      const emitLen = input.length - overlapSize;
      return { emit: input.slice(0, emitLen), tail: input.slice(emitLen), replacements: 0 };
    }

    let cursor = 0;
    let replacements = 0;
    let emit = '';

    while (cursor < input.length) {
      const match = findEarliestMatch(input, cursor, this.variants);
      if (!match) {
        break;
      }
      // Defer committing a match if fewer than (overlapSize + 1) characters remain from
      // match.index — a longer encoded variant (e.g. padded base64 vs base64url) may still
      // finish on the next chunk.
      if (input.length - match.index <= overlapSize) {
        emit += input.slice(cursor, match.index);
        return {
          emit,
          tail: input.slice(match.index),
          replacements,
        };
      }
      emit += input.slice(cursor, match.index);
      emit += this.placeholder;
      replacements += 1;
      cursor = match.index + match.length;
    }

    const remaining = input.slice(cursor);
    if (remaining.length <= overlapSize) {
      return { emit, tail: remaining, replacements };
    }

    const extraEmitLen = remaining.length - overlapSize;
    return {
      emit: emit + remaining.slice(0, extraEmitLen),
      tail: remaining.slice(extraEmitLen),
      replacements,
    };
  }

  scrubHeaders(headers: Record<string, string | string[] | undefined>): {
    headers: Record<string, string>;
    replacements: number;
  } {
    const scrubbed: Record<string, string> = {};
    let totalReplacements = 0;

    for (const [key, value] of Object.entries(headers)) {
      if (value === undefined) {
        continue;
      }
      const joined = Array.isArray(value) ? value.join(', ') : String(value);
      const { text, replacements } = this.scrubString(joined);
      scrubbed[key] = text;
      totalReplacements += replacements;
    }

    return { headers: scrubbed, replacements: totalReplacements };
  }

  /**
   * Clears internal variant references from memory when the scrubber is no longer needed.
   */
  dispose(): void {
    this.variants.length = 0;
    this.maxLen = 0;
  }
}

/**
 * Creates a Node.js `Transform` stream with a sliding-window overlap buffer
 * (`maxVariantLen - 1`) that reliably scrubs secrets split across arbitrary
 * chunk boundaries and flushes safely when the stream ends.
 */
export function createSecretScrubberTransform(
  secrets: readonly string[],
  options: SecretScrubberTransformOptions = {}
): Transform {
  const scrubber = new SecretScrubber(secrets, options);
  const decoder = new StringDecoder('utf8');
  const overlapSize = scrubber.maxVariantLength > 1 ? scrubber.maxVariantLength - 1 : 0;
  let tail = '';

  const report = (count: number) => {
    if (count > 0 && options.onScrub) {
      options.onScrub(count);
    }
  };

  return new Transform({
    transform(chunk: Buffer | string, _encoding: BufferEncoding, callback: TransformCallback) {
      try {
        const text = typeof chunk === 'string' ? chunk : decoder.write(chunk);
        if (overlapSize === 0) {
          if (text.length > 0) {
            this.push(text);
          }
          callback();
          return;
        }

        const combined = tail + text;
        const { emit, tail: nextTail, replacements } = scrubber.scrubChunk(combined, overlapSize);
        tail = nextTail;
        report(replacements);
        if (emit.length > 0) {
          this.push(emit);
        }
        callback();
      } catch (err) {
        callback(err instanceof Error ? err : new Error(String(err)));
      }
    },

    flush(callback: TransformCallback) {
      try {
        const remainder = decoder.end();
        const combined = tail + remainder;
        tail = '';
        if (combined.length > 0) {
          const { text: scrubbed, replacements } = scrubber.scrubString(combined);
          report(replacements);
          this.push(scrubbed);
        }
        scrubber.dispose();
        callback();
      } catch (err) {
        scrubber.dispose();
        callback(err instanceof Error ? err : new Error(String(err)));
      }
    },
  });
}
