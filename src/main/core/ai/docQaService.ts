import * as crypto from 'crypto';
import type { EntryType, VaultEntry, VaultEntrySummary } from '../types';
import { AiOrchestrator } from './orchestrator';
import { isolateUntrustedInput, sanitizeAiOutputText } from './promptIsolation';
import { AiSecurityError } from './types';

export const DOC_QA_MIN_ENTRIES = 1;
export const DOC_QA_MAX_ENTRIES = 5;
export const MAX_DOC_QA_PDF_BYTES = 25 * 1024 * 1024; // 25 MiB hard RAM limit per PDF
export const MAX_DOC_QA_CONTEXT_CHARS = 120_000;
export const MAX_DOC_QA_QUESTION_CHARS = 4_000;
export const MAX_DOC_QA_HISTORY_MESSAGES = 20;

export type DocQaDocumentKind = 'markdown' | 'pdf';

export interface DocQaDocumentSummary {
  entryId: string;
  path: string;
  label: string;
  kind: DocQaDocumentKind;
  byteLength: number;
  charLength: number;
  pageCount?: number;
  truncated?: boolean;
}

export interface DocQaChatMessage {
  role: 'user' | 'assistant';
  content: string;
  timestamp: number;
}

export interface DocQaSessionSnapshot {
  sessionId: string;
  vaultId: string;
  documents: DocQaDocumentSummary[];
  history: DocQaChatMessage[];
  maxEntries: number;
}

export interface DocQaVaultReader {
  getEntry(vaultId: string, entryId: string): Promise<VaultEntry>;
  readBinaryStream(vaultId: string, entryId: string): Promise<NodeJS.ReadableStream>;
}

export interface DocQaStreamRequestOptions {
  signal?: AbortSignal;
  /**
   * Optional custom PDF extractor for dependency injection in tests.
   * Defaults to in-memory `pdfjs-dist/legacy/build/pdf.mjs` extraction.
   */
  extractPdfText?: (pdfBytes: Uint8Array) => Promise<{ text: string; pageCount: number }>;
}

export interface DocQaServiceOptions {
  aiOrchestrator: AiOrchestrator;
  vaultReader: DocQaVaultReader;
  maxPdfBytes?: number;
  maxContextChars?: number;
  extractPdfText?: (pdfBytes: Uint8Array) => Promise<{ text: string; pageCount: number }>;
}

interface VolatileDocRecord {
  summary: DocQaDocumentSummary;
  /** Decrypted UTF-8 text held in a zeroizable Buffer strictly in main-process RAM. */
  textBuffer: Buffer;
}

interface DocQaSessionState {
  sessionId: string;
  vaultId: string;
  entryIds: string[];
  documents: VolatileDocRecord[];
  history: DocQaChatMessage[];
  activeControllers: Set<AbortController>;
  createdAt: number;
}

const PDF_MAGIC = Buffer.from('%PDF-', 'ascii');

/**
 * Overwrites a Buffer or Uint8Array with zeros in place.
 */
export function zeroizeBytes(buf: Buffer | Uint8Array | null | undefined): void {
  if (!buf || buf.byteLength === 0) return;
  buf.fill(0);
}

/**
 * Checks whether a vault entry summary is eligible for Document Q&A (Markdown note or PDF).
 */
export function isDocQaEligibleSummary(summary: Pick<VaultEntrySummary, 'path' | 'type'>): boolean {
  const lowerPath = (summary.path || '').toLowerCase();
  if (summary.type === 'note' || lowerPath.endsWith('.md') || lowerPath.endsWith('.markdown')) {
    return true;
  }
  if (lowerPath.endsWith('.pdf')) {
    return true;
  }
  return false;
}

function getDisplayLabel(entry: Pick<VaultEntry, 'path' | 'metadata'>): string {
  const filename = entry.metadata?.filename?.trim();
  if (filename) return filename;
  const disposition = entry.metadata?.['Content-Disposition'];
  if (disposition) {
    const match = disposition.match(/filename="([^"]+)"/i);
    if (match?.[1]) return match[1];
  }
  const parts = (entry.path || '').split('/');
  return parts[parts.length - 1] || entry.path || 'document';
}

function detectDocumentKind(entry: VaultEntry): DocQaDocumentKind | null {
  const lowerPath = (entry.path || '').toLowerCase();
  const lowerFilename = (entry.metadata?.filename || '').toLowerCase();
  const lowerMime = (entry.metadata?.mimeType || entry.metadata?.['Content-Type'] || '').toLowerCase();
  const isBinaryIndicator =
    entry.type === 'binary' ||
    entry.secret === '[Void Secure File]' ||
    entry.metadata?.['Content-Disposition'] !== undefined ||
    entry.metadata?.['Content-Transfer-Encoding'] !== undefined;

  if (
    lowerMime.includes('application/pdf') ||
    lowerPath.endsWith('.pdf') ||
    lowerFilename.endsWith('.pdf')
  ) {
    return 'pdf';
  }

  if (!isBinaryIndicator) {
    if (
      entry.type === 'note' ||
      lowerPath.endsWith('.md') ||
      lowerPath.endsWith('.markdown') ||
      lowerFilename.endsWith('.md') ||
      lowerFilename.endsWith('.markdown') ||
      lowerMime.includes('text/markdown') ||
      lowerMime.includes('text/plain') ||
      Boolean(entry.body && entry.body.trim().length > 0)
    ) {
      return 'markdown';
    }
  }

  return null;
}

function hasPdfMagicHeader(buf: Buffer): boolean {
  if (buf.byteLength < PDF_MAGIC.byteLength) return false;
  return buf.subarray(0, PDF_MAGIC.byteLength).equals(PDF_MAGIC);
}

async function readStreamIntoLimitedBuffer(
  stream: NodeJS.ReadableStream,
  maxBytes: number
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  try {
    for await (const chunk of stream) {
      const part = Buffer.isBuffer(chunk)
        ? chunk
        : typeof chunk === 'string'
        ? Buffer.from(chunk, 'utf8')
        : Buffer.from(chunk);
      total += part.byteLength;
      if (total > maxBytes) {
        zeroizeBytes(part);
        throw new AiSecurityError(
          'INVALID_PAYLOAD',
          `PDF attachment exceeds the ${Math.round(maxBytes / (1024 * 1024))} MB in-RAM Q&A limit.`
        );
      }
      chunks.push(part);
    }
    const merged = Buffer.concat(chunks, total);
    return merged;
  } finally {
    for (const part of chunks) {
      zeroizeBytes(part);
    }
    chunks.length = 0;
  }
}

/**
 * Extracts text from a PDF strictly inside volatile memory using pdfjs-dist legacy Node build.
 * Never writes temporary files to disk and never spawns a worker thread/process.
 */
export async function extractPdfTextInMemory(
  pdfBytes: Uint8Array,
  maxChars: number = MAX_DOC_QA_CONTEXT_CHARS
): Promise<{ text: string; pageCount: number }> {
  // Pass a dedicated copy so pdfjs transferring/detaching the buffer cannot affect caller cleanup.
  const workingCopy = new Uint8Array(pdfBytes.byteLength);
  workingCopy.set(pdfBytes);

  // Prefer standard dynamic import (works natively under Vitest/Node 20+), falling back
  // to indirect import() when running inside CommonJS dist-electron output (ERR_REQUIRE_ESM).
  type PdfJsModule = typeof import('pdfjs-dist/legacy/build/pdf.mjs');
  let pdfjs: PdfJsModule;
  try {
    pdfjs = (await import('pdfjs-dist/legacy/build/pdf.mjs')) as PdfJsModule;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ERR_REQUIRE_ESM' || code === 'ERR_REQUIRE_ASYNC_MODULE') {
      const dynamicImport = new Function('specifier', 'return import(specifier)') as (
        specifier: string
      ) => Promise<unknown>;
      pdfjs = (await dynamicImport('pdfjs-dist/legacy/build/pdf.mjs')) as PdfJsModule;
    } else {
      throw err;
    }
  }

  let loadingTask: ReturnType<typeof pdfjs.getDocument> | null = null;
  let pdfDoc: Awaited<ReturnType<typeof pdfjs.getDocument>['promise']> | null = null;
  const pageParts: string[] = [];
  let accumulatedChars = 0;

  try {
    loadingTask = pdfjs.getDocument({
      data: workingCopy,
      useWorkerFetch: false,
      isEvalSupported: false,
      useSystemFonts: false,
      disableFontFace: true,
      verbosity: 0,
    } as Parameters<typeof pdfjs.getDocument>[0]);

    pdfDoc = await loadingTask.promise;
    const pageCount = pdfDoc.numPages;

    for (let pageNum = 1; pageNum <= pageCount; pageNum++) {
      const page = await pdfDoc.getPage(pageNum);
      try {
        const textContent = await page.getTextContent();
        const items: string[] = [];
        for (const item of textContent.items) {
          if (item && typeof item === 'object' && 'str' in item && typeof item.str === 'string') {
            if (item.str.trim()) {
              items.push(item.str);
            }
          }
        }
        const pageText = items.join(' ').trim();
        if (pageText) {
          const header = `[Page ${pageNum}]\n`;
          const remaining = Math.max(0, maxChars - accumulatedChars);
          if (remaining <= 0) break;
          const combined = `${header}${pageText}`;
          const slice = combined.length > remaining ? combined.slice(0, remaining) : combined;
          pageParts.push(slice);
          accumulatedChars += slice.length + 2;
        }
      } finally {
        if (typeof page.cleanup === 'function') {
          page.cleanup();
        }
      }
      if (accumulatedChars >= maxChars) break;
    }

    return {
      text: pageParts.join('\n\n'),
      pageCount,
    };
  } finally {
    pageParts.length = 0;
    zeroizeBytes(workingCopy);
    if (pdfDoc && typeof pdfDoc.destroy === 'function') {
      await pdfDoc.destroy().catch(() => undefined);
    }
    if (loadingTask && typeof loadingTask.destroy === 'function') {
      await loadingTask.destroy().catch(() => undefined);
    }
  }
}

function validateAndNormalizeEntryIds(entryIds: string[]): string[] {
  if (!Array.isArray(entryIds)) {
    throw new AiSecurityError('INVALID_PAYLOAD', 'entryIds must be an array of entry IDs.');
  }
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const raw of entryIds) {
    if (typeof raw !== 'string' || !raw.trim()) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Each selected entry ID must be a non-empty string.');
    }
    const id = raw.trim();
    if (!seen.has(id)) {
      seen.add(id);
      unique.push(id);
    }
  }
  if (unique.length < DOC_QA_MIN_ENTRIES) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Select at least 1 Markdown note or PDF attachment to start Document Q&A.'
    );
  }
  if (unique.length > DOC_QA_MAX_ENTRIES) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      `Document Q&A is capped at ${DOC_QA_MAX_ENTRIES} selected entries.`
    );
  }
  return unique;
}

function buildSnapshot(session: DocQaSessionState): DocQaSessionSnapshot {
  return {
    sessionId: session.sessionId,
    vaultId: session.vaultId,
    documents: session.documents.map((doc) => ({ ...doc.summary })),
    history: session.history.map((msg) => ({ ...msg })),
    maxEntries: DOC_QA_MAX_ENTRIES,
  };
}

function clearSessionMemory(session: DocQaSessionState): void {
  for (const controller of session.activeControllers) {
    controller.abort();
  }
  session.activeControllers.clear();

  for (const doc of session.documents) {
    zeroizeBytes(doc.textBuffer);
  }
  session.documents.length = 0;

  for (const msg of session.history) {
    msg.content = '';
  }
  session.history.length = 0;
  session.entryIds.length = 0;
}

/**
 * Opt-in RAM-only Document & Note Q&A service (RFC 0002 Milestone 9 / #91).
 *
 * Security invariants:
 * - Strictly scoped to 1–5 explicitly user-selected entry IDs; never reads unselected entries.
 * - Decrypts notes and PDFs strictly in main-process volatile RAM (zero temp files on disk).
 * - Never includes Tier-0 fields (`entry.secret`, `entry.totpUri`) in Q&A context.
 * - Enforces Tier-1 local-only streaming (`allowCloud: false`, `capability: 'doc_qa'`).
 * - Wraps all untrusted document text with `isolateUntrustedInput` nonce delimiters.
 * - Immediately zeroizes decrypted Buffers, clears chat history, and aborts streams on
 *   `setEntries()`, `closeSession()`, or `purgeAll()`.
 */
export class DocQaService {
  private readonly aiOrchestrator: AiOrchestrator;
  private readonly vaultReader: DocQaVaultReader;
  private readonly maxPdfBytes: number;
  private readonly maxContextChars: number;
  private readonly extractPdfText: (pdfBytes: Uint8Array) => Promise<{ text: string; pageCount: number }>;
  private readonly sessions = new Map<string, DocQaSessionState>();

  constructor(options: DocQaServiceOptions) {
    this.aiOrchestrator = options.aiOrchestrator;
    this.vaultReader = options.vaultReader;
    this.maxPdfBytes = options.maxPdfBytes ?? MAX_DOC_QA_PDF_BYTES;
    this.maxContextChars = options.maxContextChars ?? MAX_DOC_QA_CONTEXT_CHARS;
    this.extractPdfText =
      options.extractPdfText ?? ((bytes) => extractPdfTextInMemory(bytes, this.maxContextChars));
  }

  async openSession(vaultId: string, entryIds: string[]): Promise<DocQaSessionSnapshot> {
    if (typeof vaultId !== 'string' || !vaultId.trim()) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'vaultId must be a non-empty string.');
    }
    const cleanVaultId = vaultId.trim();
    const cleanEntryIds = validateAndNormalizeEntryIds(entryIds);

    const sessionId = crypto.randomBytes(16).toString('hex');
    const documents = await this.loadDocumentsInMemory(cleanVaultId, cleanEntryIds);

    const session: DocQaSessionState = {
      sessionId,
      vaultId: cleanVaultId,
      entryIds: cleanEntryIds,
      documents,
      history: [],
      activeControllers: new Set(),
      createdAt: Date.now(),
    };
    this.sessions.set(sessionId, session);
    return buildSnapshot(session);
  }

  async setEntries(sessionId: string, entryIds: string[]): Promise<DocQaSessionSnapshot> {
    const session = this.getRequiredSession(sessionId);
    const cleanEntryIds = validateAndNormalizeEntryIds(entryIds);

    // Immediately purge previous RAM context, abort active streams, and clear history.
    clearSessionMemory(session);

    try {
      const documents = await this.loadDocumentsInMemory(session.vaultId, cleanEntryIds);
      session.entryIds = cleanEntryIds;
      session.documents = documents;
      return buildSnapshot(session);
    } catch (err) {
      // Keep the session cleanly purged if loading the new selection fails.
      clearSessionMemory(session);
      throw err;
    }
  }

  closeSession(sessionId: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    clearSessionMemory(session);
    this.sessions.delete(sessionId);
    return true;
  }

  /**
   * Immediately aborts all active Q&A streams, zeroizes every decrypted buffer,
   * clears all chat history, and removes all active sessions.
   */
  purgeAll(): number {
    let purgedCount = 0;
    for (const session of this.sessions.values()) {
      clearSessionMemory(session);
      purgedCount++;
    }
    this.sessions.clear();
    return purgedCount;
  }

  getSessionCount(): number {
    return this.sessions.size;
  }

  getSessionSnapshot(sessionId: string): DocQaSessionSnapshot | null {
    const session = this.sessions.get(sessionId);
    return session ? buildSnapshot(session) : null;
  }

  /**
   * Streams a Tier-1 local-only answer grounded strictly in the session's selected documents.
   */
  async *askStream(
    sessionId: string,
    question: string,
    options: DocQaStreamRequestOptions = {}
  ): AsyncIterable<string> {
    const session = this.getRequiredSession(sessionId);
    if (typeof question !== 'string' || !question.trim()) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Question must be a non-empty string.');
    }
    const cleanQuestion = question.trim();
    if (cleanQuestion.length > MAX_DOC_QA_QUESTION_CHARS) {
      throw new AiSecurityError(
        'INVALID_PAYLOAD',
        `Question exceeds the ${MAX_DOC_QA_QUESTION_CHARS} character limit.`
      );
    }
    if (session.documents.length === 0) {
      throw new AiSecurityError(
        'INVALID_PAYLOAD',
        'No documents are loaded in this Q&A session. Select 1–5 entries first.'
      );
    }

    const controller = new AbortController();
    const externalSignal = options.signal;
    const onExternalAbort = () => controller.abort();
    if (externalSignal) {
      if (externalSignal.aborted) {
        throw new AiSecurityError('ABORTED', 'Document Q&A request was aborted.');
      }
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
    session.activeControllers.add(controller);

    const systemGuards: string[] = [
      'You are Void Local Document Q&A running strictly on-device.',
      'Answer the user question using only the isolated document excerpts provided.',
      'If the answer is not present in the documents, state that clearly.',
      'Cite document names when quoting facts.',
      'Never emit scripts, HTML, javascript:/data:/file:/http: URLs, or executable instructions.',
      'Only emit https:// links if the link appeared verbatim in the document and is strictly helpful.',
    ];

    const payloadSections: string[] = [];
    for (const doc of session.documents) {
      const text = doc.textBuffer.toString('utf8');
      const isolated = isolateUntrustedInput(`doc_qa:${doc.summary.label}`, text);
      systemGuards.push(isolated.systemGuard);
      payloadSections.push(
        `### Document: ${doc.summary.label} (${doc.summary.kind})\n${isolated.wrappedPayload}`
      );
    }

    if (session.history.length > 0) {
      const recentHistory = session.history.slice(-6);
      const historyBlock = recentHistory
        .map((m) => `${m.role === 'user' ? 'User' : 'Assistant'}: ${m.content}`)
        .join('\n');
      const isolatedHistory = isolateUntrustedInput('doc_qa:history', historyBlock);
      systemGuards.push(isolatedHistory.systemGuard);
      payloadSections.push(`### Prior Conversation\n${isolatedHistory.wrappedPayload}`);
    }

    payloadSections.push(`### User Question\n${cleanQuestion}`);

    const systemPrompt = systemGuards.join('\n');
    const userPayload = payloadSections.join('\n\n');

    let accumulated = '';
    try {
      // Strictly enforce Tier-1 local-only inference (cloud providers are forbidden).
      for await (const chunk of this.aiOrchestrator.streamText(systemPrompt, userPayload, {
        tier: 1,
        capability: 'doc_qa',
        allowCloud: false,
        signal: controller.signal,
      })) {
        if (controller.signal.aborted) {
          throw new AiSecurityError('ABORTED', 'Document Q&A stream was aborted.');
        }
        accumulated += chunk;
        yield chunk;
      }

      // Only record history if session is still active and not purged/closed mid-stream.
      if (this.sessions.get(sessionId) === session && !controller.signal.aborted) {
        const sanitizedAnswer = sanitizeAiOutputText(accumulated);
        session.history.push(
          { role: 'user', content: cleanQuestion, timestamp: Date.now() },
          { role: 'assistant', content: sanitizedAnswer, timestamp: Date.now() }
        );
        if (session.history.length > MAX_DOC_QA_HISTORY_MESSAGES) {
          session.history.splice(0, session.history.length - MAX_DOC_QA_HISTORY_MESSAGES);
        }
      }
    } finally {
      accumulated = '';
      session.activeControllers.delete(controller);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    }
  }

  private getRequiredSession(sessionId: string): DocQaSessionState {
    if (typeof sessionId !== 'string' || !sessionId.trim()) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'sessionId must be a non-empty string.');
    }
    const session = this.sessions.get(sessionId.trim());
    if (!session) {
      throw new AiSecurityError(
        'INVALID_PAYLOAD',
        'Document Q&A session is closed or has been purged from RAM.'
      );
    }
    return session;
  }

  private async loadDocumentsInMemory(
    vaultId: string,
    entryIds: string[]
  ): Promise<VolatileDocRecord[]> {
    const records: VolatileDocRecord[] = [];
    const perDocBudget = Math.max(4_000, Math.floor(this.maxContextChars / entryIds.length));

    try {
      for (const entryId of entryIds) {
        const entry = await this.vaultReader.getEntry(vaultId, entryId);
        const kind = detectDocumentKind(entry);
        if (!kind) {
          throw new AiSecurityError(
            'INVALID_PAYLOAD',
            `Entry "${entry.path}" is not a supported Markdown note or PDF attachment.`
          );
        }

        const label = getDisplayLabel(entry);

        if (kind === 'markdown') {
          // Never include Tier-0 fields (`entry.secret` or `entry.totpUri`).
          const rawBody = typeof entry.body === 'string' ? entry.body : '';
          const truncated = rawBody.length > perDocBudget;
          const boundedText = truncated ? rawBody.slice(0, perDocBudget) : rawBody;
          const textBuffer = Buffer.from(boundedText, 'utf8');

          records.push({
            summary: {
              entryId,
              path: entry.path,
              label,
              kind: 'markdown',
              byteLength: textBuffer.byteLength,
              charLength: boundedText.length,
              ...(truncated ? { truncated: true } : {}),
            },
            textBuffer,
          });
          continue;
        }

        // PDF attachment: decrypt strictly into RAM buffer and zeroize immediately after extraction.
        let rawPdfBuffer: Buffer | null = null;
        try {
          const stream = await this.vaultReader.readBinaryStream(vaultId, entryId);
          rawPdfBuffer = await readStreamIntoLimitedBuffer(stream, this.maxPdfBytes);
          const byteLength = rawPdfBuffer.byteLength;

          if (!hasPdfMagicHeader(rawPdfBuffer)) {
            throw new AiSecurityError(
              'INVALID_PAYLOAD',
              `Entry "${entry.path}" does not contain a valid PDF header.`
            );
          }

          const extracted = await this.extractPdfText(rawPdfBuffer);
          const truncated = extracted.text.length > perDocBudget;
          const boundedText = truncated ? extracted.text.slice(0, perDocBudget) : extracted.text;
          const textBuffer = Buffer.from(boundedText, 'utf8');

          records.push({
            summary: {
              entryId,
              path: entry.path,
              label,
              kind: 'pdf',
              byteLength,
              charLength: boundedText.length,
              pageCount: extracted.pageCount,
              ...(truncated ? { truncated: true } : {}),
            },
            textBuffer,
          });
        } finally {
          zeroizeBytes(rawPdfBuffer);
          rawPdfBuffer = null;
        }
      }

      return records;
    } catch (err) {
      for (const rec of records) {
        zeroizeBytes(rec.textBuffer);
      }
      records.length = 0;
      throw err;
    }
  }
}

export type DocQaEligibleEntryOption = {
  id: string;
  path: string;
  type: EntryType;
};
