import * as crypto from 'crypto';
import * as zlib from 'zlib';
import type { PasteGuard } from './pasteGuard';
import type { FingerprintMatch, PatternScanFinding } from './types';

export const DEFAULT_PREFLIGHT_TTL_MS = 2 * 60 * 1000; // 2 minutes
const DEFAULT_MAX_ACTIVE_SCANS = 16;
const MAX_PDF_INFLATED_STREAM_BYTES = 2 * 1024 * 1024; // 2 MB per stream
const MAX_PDF_TOTAL_INFLATED_BYTES = 8 * 1024 * 1024; // 8 MB total
const PDF_REDACTION_MARKER = '{{VOID_REDACTED}}';

const PDF_MAGIC = Buffer.from('%PDF-', 'ascii');
const STREAM_TOKEN = Buffer.from('stream', 'ascii');
const ENDSTREAM_TOKEN = Buffer.from('endstream', 'ascii');

export interface DropPreflightScanInput {
  text?: string;
  bytesBase64?: string;
  mimeType?: string;
  fileName?: string;
}

export type DropPreflightFindingSource = 'vault-fingerprint' | 'deterministic' | 'micro-ai';

export interface DropPreflightFinding {
  id: string;
  type: string;
  handle?: string;
  source: DropPreflightFindingSource;
  confidence: number;
  maskedPreview: string;
}

export interface DropPreflightResult {
  scanId: string;
  hasFindings: boolean;
  findings: DropPreflightFinding[];
  canRedactInPlace: boolean;
  scannedBytes: number;
}

export interface DropPreflightRedactionResult {
  text?: string;
  bytesBase64?: string;
  redactedCount: number;
}

export interface DropPreflightScannerOptions {
  pasteGuard: Pick<PasteGuard, 'evaluateClipboardPayload'>;
  ttlMs?: number;
  maxActiveScans?: number;
}

interface RawByteSpan {
  start: number;
  end: number;
}

interface VolatileScanEntry {
  kind: 'text' | 'binary';
  isPdf: boolean;
  textBuf?: Buffer;
  rawBytesBuf?: Buffer;
  spans: RawByteSpan[];
  canRedactInPlace: boolean;
  findingCount: number;
  createdAt: number;
  expiresAt: number;
  timer?: ReturnType<typeof setTimeout>;
}

const KNOWN_PREFIXES: readonly string[] = [
  'AGE-SECRET-KEY-1',
  'github_pat_',
  'sk-ant-',
  'sk-proj-',
  'glpat-',
  'sk_live_',
  'rk_live_',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'xoxb-',
  'xoxa-',
  'xoxp-',
  'xoxr-',
  'xoxs-',
  'AKIA',
  'ASIA',
  'AIza',
  'sk-',
  'eyJ',
];

const TEXT_EXTENSIONS = new Set([
  '.txt',
  '.md',
  '.markdown',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.ini',
  '.cfg',
  '.conf',
  '.env',
  '.csv',
  '.tsv',
  '.xml',
  '.html',
  '.htm',
  '.log',
  '.sh',
  '.bash',
  '.zsh',
  '.ps1',
  '.py',
  '.js',
  '.ts',
  '.tsx',
  '.jsx',
  '.go',
  '.rs',
  '.java',
  '.sql',
  '.pem',
  '.key',
]);

function zeroize(buf?: Buffer | Uint8Array): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

/**
 * Produce a strictly non-secret preview string for a detected span.
 * Never returns raw secret body characters or vault secret plaintext.
 */
export function maskFindingPreview(
  rawSpan: string,
  type: string,
  source: DropPreflightFindingSource
): string {
  if (source === 'vault-fingerprint' || type === 'vault_secret') {
    return '{{VOID_REDACTED}}';
  }
  if (type === 'pem_private_key') {
    return '-----BEGIN ••• PRIVATE KEY-----';
  }
  if (type === 'us_ssn') {
    return '•••-••-••••';
  }
  if (type === 'credit_card') {
    return '•••• •••• •••• ••••';
  }
  if (type === 'totp_seed_uri') {
    return 'otpauth://••••••';
  }

  for (const prefix of KNOWN_PREFIXES) {
    if (rawSpan.startsWith(prefix)) {
      return `${prefix}••••••`;
    }
  }

  return '{{VOID_REDACTED}}';
}

function isPdfBuffer(buf: Buffer, mimeType?: string, fileName?: string): boolean {
  if (mimeType && mimeType.toLowerCase().split(';')[0].trim() === 'application/pdf') {
    return true;
  }
  if (fileName && fileName.toLowerCase().endsWith('.pdf')) {
    return true;
  }
  if (buf.length >= PDF_MAGIC.length) {
    const sample = buf.subarray(0, Math.min(buf.length, 1024));
    return sample.indexOf(PDF_MAGIC) !== -1;
  }
  return false;
}

function isLikelyTextBuffer(buf: Buffer, mimeType?: string, fileName?: string): boolean {
  if (mimeType) {
    const lower = mimeType.toLowerCase().split(';')[0].trim();
    if (
      lower.startsWith('text/') ||
      lower === 'application/json' ||
      lower === 'application/xml' ||
      lower === 'application/javascript' ||
      lower === 'application/x-yaml' ||
      lower === 'application/x-sh'
    ) {
      return true;
    }
  }
  if (fileName) {
    const lowerName = fileName.toLowerCase();
    const dotIdx = lowerName.lastIndexOf('.');
    if (dotIdx !== -1 && TEXT_EXTENSIONS.has(lowerName.slice(dotIdx))) {
      return true;
    }
    if (lowerName === '.env' || lowerName.endsWith('/.env') || lowerName.startsWith('.env.')) {
      return true;
    }
  }
  if (buf.length === 0) return false;
  const sampleLen = Math.min(buf.length, 4096);
  let printable = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = buf[i];
    if (b === 0) return false;
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126) || b >= 128) {
      printable++;
    }
  }
  return printable / sampleLen >= 0.9;
}

/**
 * Projects a Buffer into a 1:1 byte-aligned ASCII string where non-printable control
 * bytes become spaces so regex/HMAC span offsets equal exact raw buffer byte offsets.
 */
function projectBufferToAlignedAscii(buf: Buffer): string {
  const projected = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e)) {
      projected[i] = b;
    } else {
      projected[i] = 0x20;
    }
  }
  const str = projected.toString('ascii');
  zeroize(projected);
  return str;
}

function unescapePdfLiteralString(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== '\\' || i + 1 >= raw.length) {
      out += ch;
      continue;
    }
    i++;
    const next = raw[i];
    if (next === 'n') out += '\n';
    else if (next === 'r') out += '\r';
    else if (next === 't') out += '\t';
    else if (next === 'b') out += '\b';
    else if (next === 'f') out += '\f';
    else if (next === '\r') {
      if (raw[i + 1] === '\n') i++;
    } else if (next === '\n') {
      // line continuation
    } else if (next >= '0' && next <= '7') {
      let oct = next;
      if (i + 1 < raw.length && raw[i + 1] >= '0' && raw[i + 1] <= '7') {
        oct += raw[++i];
      }
      if (i + 1 < raw.length && raw[i + 1] >= '0' && raw[i + 1] <= '7') {
        oct += raw[++i];
      }
      out += String.fromCharCode(parseInt(oct, 8) & 0xff);
    } else {
      out += next;
    }
  }
  return out;
}

/**
 * Extracts literal string values `(...)` from PDF content (skipping unbalanced chunks).
 */
function extractPdfLiteralStrings(contentLatin1: string): string[] {
  const strings: string[] = [];
  let i = 0;
  while (i < contentLatin1.length) {
    if (contentLatin1[i] !== '(') {
      i++;
      continue;
    }
    let depth = 1;
    let j = i + 1;
    while (j < contentLatin1.length && depth > 0) {
      const c = contentLatin1[j];
      if (c === '\\') {
        j += 2;
        continue;
      }
      if (c === '(') depth++;
      else if (c === ')') depth--;
      j++;
    }
    if (depth === 0) {
      const inner = contentLatin1.slice(i + 1, j - 1);
      if (inner.length >= 4) {
        strings.push(unescapePdfLiteralString(inner));
      }
    }
    i = j;
  }
  return strings;
}

/**
 * Safely extracts text from compressed `/FlateDecode` PDF streams strictly in RAM.
 * Enforces per-stream and total decompression bounds to prevent zip-bomb DoS.
 */
function extractPdfSupplementalText(buf: Buffer): string[] {
  const chunks: string[] = [];
  let totalInflated = 0;
  let searchFrom = 0;

  while (searchFrom < buf.length && totalInflated < MAX_PDF_TOTAL_INFLATED_BYTES) {
    const streamIdx = buf.indexOf(STREAM_TOKEN, searchFrom);
    if (streamIdx === -1) break;

    let dataStart = streamIdx + STREAM_TOKEN.length;
    if (buf[dataStart] === 0x0d && buf[dataStart + 1] === 0x0a) {
      dataStart += 2;
    } else if (buf[dataStart] === 0x0a || buf[dataStart] === 0x0d) {
      dataStart += 1;
    } else {
      // Not a real `stream` keyword (e.g., `endstream` or `streamName`)
      searchFrom = streamIdx + STREAM_TOKEN.length;
      continue;
    }

    // Ensure token is not part of `endstream`
    if (
      streamIdx >= 3 &&
      buf.subarray(streamIdx - 3, streamIdx).toString('ascii') === 'end'
    ) {
      searchFrom = dataStart;
      continue;
    }

    const endStreamIdx = buf.indexOf(ENDSTREAM_TOKEN, dataStart);
    if (endStreamIdx === -1) break;

    let dataEnd = endStreamIdx;
    if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0a) dataEnd--;
    if (dataEnd > dataStart && buf[dataEnd - 1] === 0x0d) dataEnd--;

    const headerStart = Math.max(0, streamIdx - 512);
    const header = buf.subarray(headerStart, streamIdx).toString('latin1');
    const isFlate = /\/FlateDecode\b/.test(header);

    if (isFlate && dataEnd > dataStart) {
      const remainingBudget = MAX_PDF_TOTAL_INFLATED_BYTES - totalInflated;
      const limit = Math.min(MAX_PDF_INFLATED_STREAM_BYTES, remainingBudget);
      const compressed = buf.subarray(dataStart, dataEnd);
      let inflated: Buffer | undefined;
      try {
        inflated = zlib.inflateSync(compressed, { maxOutputLength: limit });
        totalInflated += inflated.length;
        const aligned = projectBufferToAlignedAscii(inflated);
        if (aligned.trim().length > 0) {
          chunks.push(aligned);
        }
        const literals = extractPdfLiteralStrings(inflated.toString('latin1'));
        if (literals.length > 0) {
          chunks.push(literals.join('\n'));
        }
      } catch {
        // Ignore invalid/oversized/encrypted PDF streams cleanly
      } finally {
        zeroize(inflated);
      }
    }

    searchFrom = endStreamIdx + ENDSTREAM_TOKEN.length;
  }

  // Also unescape literal strings from the uncompressed outer PDF body
  const outerLiterals = extractPdfLiteralStrings(buf.toString('latin1'));
  if (outerLiterals.length > 0) {
    chunks.push(outerLiterals.join('\n'));
  }

  return chunks;
}

function mergeSpans(spans: readonly RawByteSpan[]): RawByteSpan[] {
  if (spans.length <= 1) return spans.map((s) => ({ ...s }));
  const sorted = [...spans].sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: RawByteSpan[] = [];
  for (const span of sorted) {
    if (span.end <= span.start) continue;
    const prev = merged[merged.length - 1];
    if (prev && span.start < prev.end) {
      if (span.end > prev.end) prev.end = span.end;
    } else {
      merged.push({ ...span });
    }
  }
  return merged;
}

function redactTextSpans(text: string, spans: readonly RawByteSpan[]): string {
  const merged = mergeSpans(spans);
  if (merged.length === 0) return text;
  let out = '';
  let cursor = 0;
  let idx = 1;
  for (const span of merged) {
    if (span.start < cursor) continue;
    out += text.slice(cursor, span.start);
    out += `{{VOID_REDACTED_${idx}}}`;
    idx++;
    cursor = span.end;
  }
  out += text.slice(cursor);
  return out;
}

/**
 * Redacts matched byte spans in a binary/PDF buffer.
 * For PDFs, preserves the exact original byte length so xref offsets remain intact.
 */
function redactBinarySpans(
  source: Buffer,
  spans: readonly RawByteSpan[],
  isPdf: boolean
): Buffer {
  const merged = mergeSpans(spans);
  if (merged.length === 0) {
    return Buffer.from(source);
  }

  if (isPdf) {
    const out = Buffer.from(source);
    for (const span of merged) {
      const start = Math.max(0, span.start);
      const end = Math.min(out.length, span.end);
      const len = end - start;
      if (len <= 0) continue;
      if (len >= PDF_REDACTION_MARKER.length) {
        out.write(PDF_REDACTION_MARKER, start, 'ascii');
        out.fill(0x20, start + PDF_REDACTION_MARKER.length, end);
      } else {
        out.fill(0x2a, start, end); // '*'
      }
    }
    return out;
  }

  const parts: Buffer[] = [];
  let cursor = 0;
  let idx = 1;
  for (const span of merged) {
    const start = Math.max(0, span.start);
    const end = Math.min(source.length, span.end);
    if (start < cursor || end <= start) continue;
    if (start > cursor) {
      parts.push(source.subarray(cursor, start));
    }
    parts.push(Buffer.from(`{{VOID_REDACTED_${idx}}}`, 'utf8'));
    idx++;
    cursor = end;
  }
  if (cursor < source.length) {
    parts.push(source.subarray(cursor));
  }
  return Buffer.concat(parts);
}

/**
 * Local RAM-only pre-flight redaction scanner for outgoing Void Drop payloads (#88).
 *
 * Security invariants:
 * - Zero cloud egress: delegates solely to local PasteGuard (HMAC/Bloom + deterministic + Tier-1 local AI).
 * - Zero disk writes: never creates temp files or persists payload bytes.
 * - Zero secret leakage: returns opaque scanId and masked previews only.
 * - Volatile buffers are zeroized (`buf.fill(0)`) on applyRedaction, clearScan, TTL expiry, and purge.
 */
export class DropPreflightScanner {
  private readonly pasteGuard: Pick<PasteGuard, 'evaluateClipboardPayload'>;
  private readonly ttlMs: number;
  private readonly maxActiveScans: number;
  private readonly scans = new Map<string, VolatileScanEntry>();

  constructor(options: DropPreflightScannerOptions) {
    this.pasteGuard = options.pasteGuard;
    this.ttlMs = Math.max(1000, options.ttlMs ?? DEFAULT_PREFLIGHT_TTL_MS);
    this.maxActiveScans = Math.max(1, options.maxActiveScans ?? DEFAULT_MAX_ACTIVE_SCANS);
  }

  getActiveScanCount(): number {
    return this.scans.size;
  }

  private evictExpired(): void {
    const now = Date.now();
    for (const [scanId, entry] of this.scans.entries()) {
      if (now >= entry.expiresAt) {
        this.destroyEntry(scanId, entry);
      }
    }
  }

  private evictOldestIfFull(): void {
    while (this.scans.size >= this.maxActiveScans) {
      const oldest = this.scans.entries().next();
      if (oldest.done) break;
      this.destroyEntry(oldest.value[0], oldest.value[1]);
    }
  }

  private destroyEntry(scanId: string, entry: VolatileScanEntry): void {
    if (entry.timer) {
      clearTimeout(entry.timer);
      entry.timer = undefined;
    }
    zeroize(entry.textBuf);
    entry.textBuf = undefined;
    zeroize(entry.rawBytesBuf);
    entry.rawBytesBuf = undefined;
    entry.spans = [];
    this.scans.delete(scanId);
  }

  private appendEvaluationFindings(
    sourceText: string,
    fpMatches: readonly FingerprintMatch[],
    patternFindings: readonly PatternScanFinding[],
    findings: DropPreflightFinding[],
    rawSpans: RawByteSpan[],
    recordSpans: boolean,
    seenDedup: Set<string>
  ): void {
    for (const m of fpMatches) {
      const dedupKey = `vault-fingerprint:${m.handle}:${m.spanStart}:${m.spanEnd}`;
      const semanticKey = `vault-fingerprint:${m.handle}:${sourceText.slice(m.spanStart, m.spanEnd)}`;
      if (seenDedup.has(dedupKey) || (!recordSpans && seenDedup.has(semanticKey))) {
        continue;
      }
      seenDedup.add(dedupKey);
      seenDedup.add(semanticKey);

      findings.push({
        id: `finding-${findings.length + 1}`,
        type: 'vault_secret',
        handle: m.handle,
        source: 'vault-fingerprint',
        confidence: 1.0,
        maskedPreview: maskFindingPreview(
          sourceText.slice(m.spanStart, m.spanEnd),
          'vault_secret',
          'vault-fingerprint'
        ),
      });
      if (recordSpans) {
        rawSpans.push({ start: m.spanStart, end: m.spanEnd });
      }
    }

    for (const f of patternFindings) {
      const spanText = sourceText.slice(f.spanStart, f.spanEnd);
      const dedupKey = `${f.source}:${f.type}:${f.spanStart}:${f.spanEnd}`;
      const semanticKey = `${f.source}:${f.type}:${spanText}`;
      if (seenDedup.has(dedupKey) || (!recordSpans && seenDedup.has(semanticKey))) {
        continue;
      }
      seenDedup.add(dedupKey);
      seenDedup.add(semanticKey);

      findings.push({
        id: `finding-${findings.length + 1}`,
        type: f.type,
        source: f.source,
        confidence: f.confidence,
        maskedPreview: maskFindingPreview(spanText, f.type, f.source),
      });
      if (recordSpans) {
        rawSpans.push({ start: f.spanStart, end: f.spanEnd });
      }
    }
  }

  async scanPayload(input: DropPreflightScanInput): Promise<DropPreflightResult> {
    this.evictExpired();

    const scanId = crypto.randomBytes(16).toString('hex');
    const targetContext = {
      targetApp: 'Void Drop',
      targetOrigin: 'void-drop://preflight',
    };

    const findings: DropPreflightFinding[] = [];
    const rawSpans: RawByteSpan[] = [];
    const seenDedup = new Set<string>();

    // Text / note payload path
    if (typeof input?.text === 'string' && input.text.length > 0 && !input.bytesBase64) {
      const textBuf = Buffer.from(input.text, 'utf8');
      const scannedBytes = textBuf.byteLength;
      const evalResult = await this.pasteGuard.evaluateClipboardPayload(input.text, targetContext);

      this.appendEvaluationFindings(
        input.text,
        evalResult.fingerprintMatches,
        evalResult.patternFindings,
        findings,
        rawSpans,
        true,
        seenDedup
      );

      if (findings.length === 0) {
        zeroize(textBuf);
        return {
          scanId,
          hasFindings: false,
          findings: [],
          canRedactInPlace: true,
          scannedBytes,
        };
      }

      const merged = mergeSpans(rawSpans);
      const canRedactInPlace = merged.length > 0;
      this.evictOldestIfFull();

      const now = Date.now();
      const entry: VolatileScanEntry = {
        kind: 'text',
        isPdf: false,
        textBuf,
        spans: merged,
        canRedactInPlace,
        findingCount: findings.length,
        createdAt: now,
        expiresAt: now + this.ttlMs,
      };
      entry.timer = setTimeout(() => this.clearScan(scanId), this.ttlMs);
      entry.timer.unref?.();
      this.scans.set(scanId, entry);

      return {
        scanId,
        hasFindings: true,
        findings,
        canRedactInPlace,
        scannedBytes,
      };
    }

    // Binary / PDF buffer path
    if (typeof input?.bytesBase64 === 'string' && input.bytesBase64.length > 0) {
      const rawBytesBuf = Buffer.from(input.bytesBase64, 'base64');
      const scannedBytes = rawBytesBuf.byteLength;
      const isPdf = isPdfBuffer(rawBytesBuf, input.mimeType, input.fileName);
      const isTextLike = !isPdf && isLikelyTextBuffer(rawBytesBuf, input.mimeType, input.fileName);

      if (!isPdf && !isTextLike) {
        zeroize(rawBytesBuf);
        return {
          scanId,
          hasFindings: false,
          findings: [],
          canRedactInPlace: false,
          scannedBytes,
        };
      }

      let hasUnpatchableFinding = false;

      if (isPdf) {
        // Pass 1: exact 1:1 byte-aligned scan for in-place redactable spans
        const aligned = projectBufferToAlignedAscii(rawBytesBuf);
        const primaryEval = await this.pasteGuard.evaluateClipboardPayload(aligned, targetContext);
        this.appendEvaluationFindings(
          aligned,
          primaryEval.fingerprintMatches,
          primaryEval.patternFindings,
          findings,
          rawSpans,
          true,
          seenDedup
        );

        // Pass 2: supplemental scan of compressed FlateDecode streams & unescaped PDF strings
        const supplementalChunks = extractPdfSupplementalText(rawBytesBuf);
        for (const chunk of supplementalChunks) {
          if (!chunk) continue;
          const beforeCount = findings.length;
          const extraEval = await this.pasteGuard.evaluateClipboardPayload(chunk, targetContext);
          this.appendEvaluationFindings(
            chunk,
            extraEval.fingerprintMatches,
            extraEval.patternFindings,
            findings,
            rawSpans,
            false,
            seenDedup
          );
          if (findings.length > beforeCount) {
            hasUnpatchableFinding = true;
          }
        }
      } else {
        // Text-like binary file: decode UTF-8 and scan directly
        const utf8Text = rawBytesBuf.toString('utf8');
        const evalResult = await this.pasteGuard.evaluateClipboardPayload(utf8Text, targetContext);
        this.appendEvaluationFindings(
          utf8Text,
          evalResult.fingerprintMatches,
          evalResult.patternFindings,
          findings,
          rawSpans,
          true,
          seenDedup
        );
      }

      if (findings.length === 0) {
        zeroize(rawBytesBuf);
        return {
          scanId,
          hasFindings: false,
          findings: [],
          canRedactInPlace: false,
          scannedBytes,
        };
      }

      const merged = mergeSpans(rawSpans);
      const canRedactInPlace = !hasUnpatchableFinding && merged.length > 0;
      this.evictOldestIfFull();

      const now = Date.now();
      const entry: VolatileScanEntry = {
        kind: 'binary',
        isPdf,
        rawBytesBuf,
        spans: merged,
        canRedactInPlace,
        findingCount: findings.length,
        createdAt: now,
        expiresAt: now + this.ttlMs,
      };
      entry.timer = setTimeout(() => this.clearScan(scanId), this.ttlMs);
      entry.timer.unref?.();
      this.scans.set(scanId, entry);

      return {
        scanId,
        hasFindings: true,
        findings,
        canRedactInPlace,
        scannedBytes,
      };
    }

    return {
      scanId,
      hasFindings: false,
      findings: [],
      canRedactInPlace: true,
      scannedBytes: 0,
    };
  }

  /**
   * Generates a redacted RAM-only transfer copy from the volatile scan buffer,
   * then immediately zeroizes and discards the original volatile scan buffer.
   */
  applyRedaction(scanId: string): DropPreflightRedactionResult {
    this.evictExpired();
    const entry = this.scans.get(scanId);
    if (!entry) {
      throw new Error('Pre-flight scan session not found or expired.');
    }
    if (!entry.canRedactInPlace) {
      this.destroyEntry(scanId, entry);
      throw new Error('This payload cannot be safely redacted in place.');
    }

    const redactedCount = entry.spans.length;
    try {
      if (entry.kind === 'text' && entry.textBuf) {
        const originalText = entry.textBuf.toString('utf8');
        const redactedText = redactTextSpans(originalText, entry.spans);
        return { text: redactedText, redactedCount };
      }

      if (entry.kind === 'binary' && entry.rawBytesBuf) {
        let redactedBuf: Buffer | undefined;
        try {
          if (entry.isPdf) {
            redactedBuf = redactBinarySpans(entry.rawBytesBuf, entry.spans, true);
          } else {
            const originalUtf8 = entry.rawBytesBuf.toString('utf8');
            const redactedUtf8 = redactTextSpans(originalUtf8, entry.spans);
            redactedBuf = Buffer.from(redactedUtf8, 'utf8');
          }
          return { bytesBase64: redactedBuf.toString('base64'), redactedCount };
        } finally {
          zeroize(redactedBuf);
        }
      }

      throw new Error('Pre-flight scan buffer is unavailable.');
    } finally {
      this.destroyEntry(scanId, entry);
    }
  }

  /**
   * Immediately zeroizes and deletes the volatile scan buffer for a single scanId.
   */
  clearScan(scanId: string): boolean {
    if (!scanId) return false;
    const entry = this.scans.get(scanId);
    if (!entry) return false;
    this.destroyEntry(scanId, entry);
    return true;
  }

  /**
   * Immediately zeroizes and deletes all volatile scan buffers.
   */
  purge(): number {
    const count = this.scans.size;
    for (const [scanId, entry] of this.scans.entries()) {
      this.destroyEntry(scanId, entry);
    }
    this.scans.clear();
    return count;
  }
}
