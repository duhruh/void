import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { DEFAULT_FILE_TOKEN_TTL_MS, FileTokenStore } from './fileTokenStore';

vi.mock('fs', async (importOriginal) => {
  const actual = await importOriginal<typeof import('fs')>();
  return {
    ...actual,
    readFileSync: vi.fn(actual.readFileSync),
  };
});

describe('FileTokenStore', () => {
  let tempDir: string;
  let sampleFile: string;
  let sampleContent: Buffer;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-file-token-test-'));
    sampleFile = path.join(tempDir, 'secret-doc.txt');
    sampleContent = Buffer.from('top-secret file contents 🔐', 'utf-8');
    fs.writeFileSync(sampleFile, sampleContent);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.mocked(fs.readFileSync).mockClear();
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  it('registers a regular file and returns an opaque token descriptor without exposing raw path', () => {
    let clock = 1000;
    const store = new FileTokenStore({ ttlMs: 5000, now: () => clock });

    const info = store.registerFile(sampleFile);
    expect(info.token).toMatch(/^[0-9a-f]{48}$/);
    expect(info.name).toBe('secret-doc.txt');
    expect(info.size).toBe(sampleContent.length);
    expect(info.expiresAt).toBe(6000);
    expect(info).not.toHaveProperty('filePath');
    expect(JSON.stringify(info)).not.toContain(tempDir);
  });

  it('defaults token TTL to 24 hours to match max Void Drop lifetime', () => {
    let clock = 1000;
    const store = new FileTokenStore({ now: () => clock });
    expect(DEFAULT_FILE_TOKEN_TTL_MS).toBe(24 * 60 * 60 * 1000);

    const info = store.registerFile(sampleFile);
    expect(info.expiresAt).toBe(clock + 24 * 60 * 60 * 1000);

    clock += 23 * 60 * 60 * 1000;
    expect(store.readBase64(info.token)).toBe(sampleContent.toString('base64'));

    clock += 60 * 60 * 1000;
    expect(() => store.readBase64(info.token)).toThrow(/Invalid or expired file token/i);
  });

  it('reads base64 content for a valid token and zeroizes the buffer afterward', () => {
    const store = new FileTokenStore();
    const info = store.registerFile(sampleFile);

    const buf = Buffer.from(sampleContent);
    const fillSpy = vi.spyOn(buf, 'fill');
    vi.mocked(fs.readFileSync).mockReturnValueOnce(buf);

    const b64 = store.readBase64(info.token);
    expect(b64).toBe(sampleContent.toString('base64'));
    expect(fillSpy).toHaveBeenCalledWith(0);
    expect(buf.every((byte) => byte === 0)).toBe(true);
  });

  it('rejects invalid paths, directories, and oversized files on registerFile', () => {
    const store = new FileTokenStore({ maxFileSizeBytes: 10 });

    expect(() => store.registerFile('')).toThrow(/Invalid file path/i);
    expect(() => store.registerFile(tempDir)).toThrow(/regular file/i);
    expect(() => store.registerFile(sampleFile)).toThrow(/maximum allowed size/i);
  });

  it('rejects unknown, empty, released, and expired tokens', () => {
    let clock = 1000;
    const store = new FileTokenStore({ ttlMs: 2000, now: () => clock });

    expect(() => store.readBase64('')).toThrow(/Invalid or expired file token/i);
    expect(() => store.readBase64('nonexistent')).toThrow(/Invalid or expired file token/i);

    const info1 = store.registerFile(sampleFile);
    store.release(info1.token);
    expect(() => store.readBase64(info1.token)).toThrow(/Invalid or expired file token/i);

    const info2 = store.registerFile(sampleFile);
    clock = 3000; // hits expiresAt (1000 + 2000)
    expect(() => store.readBase64(info2.token)).toThrow(/Invalid or expired file token/i);
  });

  it('re-checks size limit on readBase64 and zeroizes the buffer if file grew', () => {
    const store = new FileTokenStore({ maxFileSizeBytes: sampleContent.length });
    const info = store.registerFile(sampleFile);

    // Case 1: stat reports oversized file before read
    const bigger = Buffer.concat([sampleContent, Buffer.from('extra')]);
    fs.writeFileSync(sampleFile, bigger);
    expect(() => store.readBase64(info.token)).toThrow(/maximum allowed size/i);

    // Case 2: file grows between stat and readFileSync
    fs.writeFileSync(sampleFile, sampleContent);
    const fillSpy = vi.spyOn(bigger, 'fill');
    vi.mocked(fs.readFileSync).mockReturnValueOnce(bigger);
    expect(() => store.readBase64(info.token)).toThrow(/maximum allowed size/i);
    expect(fillSpy).toHaveBeenCalledWith(0);
    expect(bigger.every((byte) => byte === 0)).toBe(true);
  });

  it('purges only expired tokens and clears all tokens on clear()', () => {
    let clock = 1000;
    const store = new FileTokenStore({ ttlMs: 5000, now: () => clock });

    const first = store.registerFile(sampleFile);
    clock = 4000;
    const second = store.registerFile(sampleFile);

    clock = 6500; // first expired (6000), second still valid (9000)
    store.purgeExpired();
    expect(() => store.readBase64(first.token)).toThrow(/Invalid or expired file token/i);
    expect(store.readBase64(second.token)).toBe(sampleContent.toString('base64'));

    store.clear();
    expect(() => store.readBase64(second.token)).toThrow(/Invalid or expired file token/i);
  });
});
