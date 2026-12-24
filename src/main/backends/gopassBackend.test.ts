import { EventEmitter } from 'events';
import { PassThrough, Readable } from 'stream';
import { describe, it, expect, vi } from 'vitest';
import { GopassBackend, inferGopassEntryType } from './gopassBackend';

function createFakeChild(options: {
  stdoutChunks?: Buffer[];
  stderrText?: string;
  exitCode?: number;
}) {
  const child = new EventEmitter() as any;
  const stdout = new Readable({ read() {} });
  const stderr = new EventEmitter();
  child.stdout = stdout;
  child.stderr = stderr;
  child.kill = vi.fn();

  queueMicrotask(() => {
    if (options.stderrText) {
      stderr.emit('data', Buffer.from(options.stderrText));
    }
    for (const chunk of options.stdoutChunks ?? []) {
      stdout.push(chunk);
    }
    stdout.push(null);
    child.emit('close', options.exitCode ?? 0);
  });

  return child;
}

describe('GopassBackend', () => {
  it('exposes gopass capability flags accurately', () => {
    const backend = new GopassBackend({ id: 'legacy' });
    expect(backend.id).toBe('legacy');
    expect(backend.kind).toBe('gopass');
    expect(backend.supportsEncryptedIndex).toBe(false);
    expect(backend.supportsNativePQ).toBe(false);
  });

  it('infers entry types cleanly for binary, key, api_credential, note, and login', () => {
    expect(inferGopassEntryType('docs/passport.pdf')).toBe('binary');
    expect(
      inferGopassEntryType('files/secret', {
        password: '[Void Secure File]',
        metadata: { 'Content-Disposition': 'attachment; filename="secret.bin"' },
      })
    ).toBe('binary');
    expect(inferGopassEntryType('ssh/github_id_ed25519')).toBe('key');
    expect(
      inferGopassEntryType('certs/server', {
        password: '-----BEGIN PRIVATE KEY-----',
        metadata: {},
      })
    ).toBe('key');
    expect(
      inferGopassEntryType('services/stripe', {
        password: 'sk_live_123',
        metadata: { api_key: 'sk_live_123' },
      })
    ).toBe('api_credential');
    expect(inferGopassEntryType('api/openai')).toBe('api_credential');
    expect(
      inferGopassEntryType('notes/recovery', {
        password: '',
        metadata: {},
        rawBody: 'some multiline note',
      })
    ).toBe('note');
    expect(
      inferGopassEntryType('websites/example.com/alice', {
        password: 'pw',
        metadata: { username: 'alice' },
      })
    ).toBe('login');
  });

  it('supports list, get, put, delete, sync with optional mount storePrefix', async () => {
    const listSecrets = vi.fn().mockResolvedValue([
      'websites/personal.com',
      'work/websites/jira.com/alice',
      'work/api/github',
    ]);
    const showSecret = vi.fn().mockResolvedValue({
      password: 'pw123',
      metadata: { username: 'alice', tags: 'dev, prod' },
      rawBody: 'notes',
    });
    const insertSecret = vi.fn().mockResolvedValue(undefined);
    const deleteSecret = vi.fn().mockResolvedValue(undefined);
    const syncSecrets = vi.fn().mockResolvedValue(undefined);

    const backend = new GopassBackend({
      id: 'work-vault',
      storePrefix: 'work',
      deps: { listSecrets, showSecret, insertSecret, deleteSecret, syncSecrets },
    });

    const summaries = await backend.list();
    expect(summaries.map((s) => s.path)).toEqual(['websites/jira.com/alice', 'api/github']);
    expect(summaries[1].type).toBe('api_credential');

    const entry = await backend.get('websites/jira.com/alice', { userInitiated: true });
    expect(showSecret).toHaveBeenCalledWith('work/websites/jira.com/alice');
    expect(entry.id).toBe('websites/jira.com/alice');
    expect(entry.secret).toBe('pw123');
    expect(entry.tags).toEqual(['dev', 'prod']);
    expect(entry.type).toBe('login');

    await backend.put(entry, { userInitiated: true });
    expect(insertSecret).toHaveBeenCalledWith(
      'work/websites/jira.com/alice',
      'pw123',
      entry.metadata,
      'notes'
    );

    await backend.delete('websites/jira.com/alice', { userInitiated: true });
    expect(deleteSecret).toHaveBeenCalledWith('work/websites/jira.com/alice');

    await backend.sync();
    expect(syncSecrets).toHaveBeenCalledTimes(1);

    backend.purgeVolatileState();
  });

  it('supports move with storePrefix and force option', async () => {
    const moveSecret = vi.fn().mockResolvedValue(undefined);
    const backend = new GopassBackend({
      id: 'work-vault',
      storePrefix: 'work',
      deps: { moveSecret },
    });

    await backend.move('old/item', 'new/folder/item', { userInitiated: true });
    expect(moveSecret).toHaveBeenCalledWith('work/old/item', 'work/new/folder/item', false);

    await backend.move('old/item', 'new/folder/item', { userInitiated: true }, { force: true });
    expect(moveSecret).toHaveBeenCalledWith('work/old/item', 'work/new/folder/item', true);

    await expect(backend.move('../escape', 'safe/path', {})).rejects.toThrow(/traversal/i);
    await expect(backend.move('safe/path', '../escape', {})).rejects.toThrow(/traversal/i);
  });

  it('rejects path traversal entry ids', async () => {
    const backend = new GopassBackend({ deps: { showSecret: vi.fn() } });
    await expect(backend.get('../etc/passwd', {})).rejects.toThrow(/traversal/i);
  });

  it('streams binary reads directly from gopass cat stdout without temp files', async () => {
    const spawnGopass = vi.fn(() =>
      createFakeChild({
        stdoutChunks: [Buffer.from('hello '), Buffer.from('binary')],
        exitCode: 0,
      })
    );
    const backend = new GopassBackend({ deps: { spawnGopass } });

    const stream = await backend.readBinaryStream('files/doc.pdf', {});
    const chunks: Buffer[] = [];
    for await (const chunk of stream as AsyncIterable<Buffer>) {
      chunks.push(chunk);
    }

    expect(spawnGopass).toHaveBeenCalledWith(['cat', 'files/doc.pdf']);
    expect(Buffer.concat(chunks).toString('utf8')).toBe('hello binary');
  });

  it('propagates non-zero exit codes from readBinaryStream as stream errors', async () => {
    const spawnGopass = vi.fn(() =>
      createFakeChild({ stderrText: 'not found', exitCode: 1 })
    );
    const backend = new GopassBackend({ deps: { spawnGopass } });
    const stream = await backend.readBinaryStream('files/missing.bin', {});

    await expect(
      (async () => {
        for await (const _chunk of stream as AsyncIterable<Buffer>) {
          // drain
        }
      })()
    ).rejects.toThrow(/gopass cat exited with code 1.*not found/i);
  });

  it('pipes binary writes via RAM buffer, verifies SHA-256 read-back, and zeroizes all buffers', async () => {
    let capturedInsertArgs: string[] = [];
    let capturedInsertBuffer: Buffer | null = null;
    let capturedReadBackBuffer: Buffer | null = null;
    const rawPayload = Buffer.from('chunk1-chunk2');
    const executeGopassBinary = vi.fn(async (args: string[], stdinData?: string | Buffer) => {
      if (args[0] === 'insert') {
        capturedInsertArgs = args;
        capturedInsertBuffer = Buffer.isBuffer(stdinData) ? stdinData : Buffer.from(stdinData || '');
        return Buffer.alloc(0);
      }
      capturedReadBackBuffer = Buffer.from(rawPayload);
      return capturedReadBackBuffer;
    });

    const backend = new GopassBackend({ deps: { executeGopassBinary } });
    const input = Readable.from([Buffer.from('chunk1-'), Buffer.from('chunk2')]);

    await backend.writeBinaryStream('files/upload.bin', input, {});
    expect(capturedInsertArgs).toEqual(['insert', '--force', 'files/upload.bin']);
    expect(executeGopassBinary).toHaveBeenNthCalledWith(2, ['cat', 'files/upload.bin']);
    expect(capturedInsertBuffer).not.toBeNull();
    expect(capturedReadBackBuffer).not.toBeNull();
    // Both write and read-back buffers must be zeroized in finally
    expect(capturedInsertBuffer!.every((b) => b === 0)).toBe(true);
    expect(capturedReadBackBuffer!.every((b) => b === 0)).toBe(true);
  });

  it('throws BINARY_INTEGRITY_FAILED when gopass cat read-back SHA-256 mismatches written bytes', async () => {
    let capturedReadBackBuffer: Buffer | null = null;
    const executeGopassBinary = vi.fn(async (args: string[]) => {
      if (args[0] === 'insert') {
        return Buffer.alloc(0);
      }
      // Simulate trailing newline normalization / corruption by gopass CLI
      capturedReadBackBuffer = Buffer.from('chunk1-chunk2\n');
      return capturedReadBackBuffer;
    });

    const backend = new GopassBackend({ deps: { executeGopassBinary } });
    await expect(
      backend.writeBinaryStream('files/upload.bin', Readable.from([Buffer.from('chunk1-chunk2')]), {})
    ).rejects.toThrow(/integrity verification failed/i);
    expect(capturedReadBackBuffer!.every((b) => b === 0)).toBe(true);
  });

  it('prepends storePrefix unconditionally so work/jira does not collide with jira', async () => {
    const showSecret = vi.fn().mockResolvedValue({ password: 'p', metadata: {}, rawBody: '' });
    const backend = new GopassBackend({ storePrefix: 'work', deps: { showSecret } });

    await backend.get('work/jira', {});
    expect(showSecret).toHaveBeenCalledWith('work/work/jira');
  });

  it('returns empty recipients when storePrefix mount is missing instead of falling back to root', async () => {
    const files: Record<string, string> = {
      '/mounted/root/.gpg-id': 'ROOTKEY\n',
    };
    const backend = new GopassBackend({
      storePrefix: 'missing-mount',
      deps: {
        listMounts: vi.fn().mockResolvedValue([
          { alias: 'root', path: '/mounted/root', isRoot: true },
        ]),
        existsSync: (p) => p.replace(/\\/g, '/') in files,
        readFileSync: (p) => files[p.replace(/\\/g, '/')],
      },
    });

    expect(await backend.getRecipients()).toEqual([]);
  });

  it('reads .gpg-id and .age-recipients including mixed-case PQ, tagged, and plugin recipients', async () => {
    const files: Record<string, string> = {
      '/store/.gpg-id': '# comment\n0xABCDEF1234567890\n\n',
      '/store/.age-recipients': [
        '# age recipients',
        'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p',
        'AGE1PQ1testquantumrecipientvaluehere00000000000000000000000000',
        'age1tagpq1testtaggedpqrecipient000000000000000000000000000000',
        'age1tag1testtaggedrecipient0000000000000000000000000000000000',
        'age1yubikey1q0testpluginrecipient',
      ].join('\n'),
    };
    const backend = new GopassBackend({
      storePath: '/store',
      deps: {
        existsSync: (p) => p.replace(/\\/g, '/') in files,
        readFileSync: (p) => files[p.replace(/\\/g, '/')],
      },
    });

    const recipients = await backend.getRecipients();
    expect(recipients).toHaveLength(6);
    expect(recipients[0]).toMatchObject({ id: '0xABCDEF1234567890', kind: 'openpgp', isPostQuantum: false });
    expect(recipients[1]).toMatchObject({ kind: 'age', isPostQuantum: false });
    expect(recipients[2]).toMatchObject({ kind: 'age-pq', isPostQuantum: true });
    expect(recipients[3]).toMatchObject({ kind: 'age-pq', isPostQuantum: true });
    expect(recipients[4]).toMatchObject({ kind: 'age-plugin', isHardwareBacked: true });
    expect(recipients[5]).toMatchObject({ kind: 'age-plugin', isHardwareBacked: true });
  });

  it('resolves store path via listMounts when storePath is omitted', async () => {
    const files: Record<string, string> = {
      '/mounted/work/.gpg-id': 'KEYWORK1\n',
    };
    const backend = new GopassBackend({
      storePrefix: 'work',
      deps: {
        listMounts: vi.fn().mockResolvedValue([
          { alias: 'root', path: '/mounted/root', isRoot: true },
          { alias: 'work', path: '/mounted/work', isRoot: false },
        ]),
        existsSync: (p) => p.replace(/\\/g, '/') in files,
        readFileSync: (p) => files[p.replace(/\\/g, '/')],
      },
    });

    expect(await backend.getRecipients()).toEqual([
      { id: 'KEYWORK1', kind: 'openpgp', isPostQuantum: false },
    ]);
  });

  it('closes piped stdin defensively when reading binary streams via gopass cat', async () => {
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const stdin = new PassThrough();
    const endSpy = vi.spyOn(stdin, 'end');
    const child = Object.assign(new EventEmitter(), {
      stdin,
      stdout,
      stderr,
      kill: vi.fn(),
    });
    const spawnGopass = vi.fn(() => child as any);
    const backend = new GopassBackend({ deps: { spawnGopass } });

    const stream = await backend.readBinaryStream('docs/huge.pdf', {});
    expect(spawnGopass).toHaveBeenCalledWith(['cat', 'docs/huge.pdf']);
    expect(endSpy).toHaveBeenCalled();

    const chunks: Buffer[] = [];
    const done = new Promise<Buffer>((resolve, reject) => {
      stream.on('data', (c) => chunks.push(Buffer.from(c)));
      stream.on('end', () => resolve(Buffer.concat(chunks)));
      stream.on('error', reject);
    });
    stdout.end(Buffer.from('%PDF-1.7'));
    child.emit('close', 0);
    expect((await done).toString('utf8')).toBe('%PDF-1.7');
  });
});
