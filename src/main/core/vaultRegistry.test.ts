import { Readable } from 'stream';
import { describe, it, expect, vi } from 'vitest';
import {
  PolicyViolationError,
  VaultError,
  VaultNotFoundError,
} from './errors';
import type {
  AccessContext,
  RecipientInfo,
  VaultBackend,
  VaultEntry,
  VaultEntrySummary,
} from './types';
import { VaultRegistry } from './vaultRegistry';

function makeMockBackend(
  id: string,
  overrides: Partial<VaultBackend> = {}
): VaultBackend {
  const defaultEntry: VaultEntry = {
    id: `${id}-entry`,
    path: `work/${id}`,
    type: 'login',
    tags: ['test'],
    updatedAt: 1000,
    brokerable: false,
    secret: 's3cr3t',
    metadata: { username: 'alice' },
    body: '',
  };

  return {
    id,
    kind: 'age-git',
    supportsEncryptedIndex: true,
    supportsNativePQ: true,
    list: vi.fn(async (): Promise<VaultEntrySummary[]> => [
      {
        id: defaultEntry.id,
        path: defaultEntry.path,
        type: defaultEntry.type,
        tags: defaultEntry.tags,
        updatedAt: defaultEntry.updatedAt,
        brokerable: defaultEntry.brokerable,
      },
    ]),
    get: vi.fn(async (_id: string, _ctx: AccessContext) => defaultEntry),
    put: vi.fn(async (_entry: VaultEntry, _ctx: AccessContext) => {}),
    delete: vi.fn(async (_id: string, _ctx: AccessContext) => {}),
    readBinaryStream: vi.fn(async () => Readable.from([Buffer.from('bin')])),
    writeBinaryStream: vi.fn(async () => {}),
    sync: vi.fn(async () => {}),
    getRecipients: vi.fn(async (): Promise<RecipientInfo[]> => [
      { id: 'age1example', kind: 'age-pq', isPostQuantum: true },
    ]),
    purgeVolatileState: vi.fn(),
    ...overrides,
  };
}

describe('VaultRegistry', () => {
  it('registers vaults, rejects duplicate IDs, and manages default failover on unmount', () => {
    const registry = new VaultRegistry();
    expect(registry.getDefault()).toBeNull();
    expect(registry.listVaults()).toEqual([]);

    const primary = makeMockBackend('primary', { kind: 'gopass', supportsEncryptedIndex: false, supportsNativePQ: false });
    const secondary = makeMockBackend('secondary', { kind: 'age-git', supportsEncryptedIndex: true, supportsNativePQ: true });

    registry.register(primary, { alias: 'Root Store', path: '/stores/root' });
    expect(registry.has('primary')).toBe(true);
    expect(registry.get('primary')).toBe(primary);
    expect(registry.getDefault()).toBe(primary);

    expect(() => registry.register(makeMockBackend('primary'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('primary'))).toThrow(/already registered/i);

    registry.register(secondary, { alias: 'PQ Team', isDefault: true, vcs: 'jj', path: '/stores/pq' });
    expect(registry.getDefault()).toBe(secondary);

    const descriptors = registry.listVaults();
    expect(descriptors).toEqual([
      {
        id: 'primary',
        alias: 'Root Store',
        kind: 'gopass',
        supportsEncryptedIndex: false,
        supportsNativePQ: false,
        readOnly: false,
        isDefault: false,
        path: '/stores/root',
      },
      {
        id: 'secondary',
        alias: 'PQ Team',
        kind: 'age-git',
        supportsEncryptedIndex: true,
        supportsNativePQ: true,
        readOnly: false,
        isDefault: true,
        vcs: 'jj',
        path: '/stores/pq',
      },
    ]);

    // Unmounting default falls back to first remaining mounted vault
    expect(registry.unmount('secondary')).toBe(true);
    expect(registry.unmount('secondary')).toBe(false);
    expect(registry.getDefault()).toBe(primary);
    expect(registry.has('secondary')).toBe(false);

    // Explicit setDefault checks existence
    expect(() => registry.setDefault('missing')).toThrow(VaultNotFoundError);
    expect(() => registry.get('missing')).toThrow(VaultNotFoundError);

    // Unmounting last vault clears default
    expect(registry.unregister('primary')).toBe(true);
    expect(registry.getDefault()).toBeNull();
  });

  it('rejects invalid vault IDs at registration time', () => {
    const registry = new VaultRegistry();
    expect(() => registry.register(makeMockBackend(''))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('.'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('..'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('bad/id'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('bad\\id'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('bad:id'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('bad?id'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('bad#id'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('bad\nid'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('bad\x00id'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('bad%2fid'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('bad%252fid'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('%E0%A4%A'))).toThrow(VaultError);
    expect(() => registry.register(makeMockBackend('has space'))).toThrow(VaultError);
  });

  it('purges volatile state on unmount/unregister and isolates purge errors', () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const registry = new VaultRegistry();

    const healthy = makeMockBackend('healthy');
    const failing = makeMockBackend('failing', {
      purgeVolatileState: vi.fn(() => {
        throw new Error('unmount purge boom');
      }),
    });
    registry.register(healthy);
    registry.register(failing);

    expect(registry.unmount('healthy')).toBe(true);
    expect(healthy.purgeVolatileState).toHaveBeenCalledTimes(1);

    expect(() => registry.unregister('failing')).not.toThrow();
    expect(failing.purgeVolatileState).toHaveBeenCalledTimes(1);
    expect(registry.has('failing')).toBe(false);
    expect(consoleErrorSpy).toHaveBeenCalledTimes(1);

    consoleErrorSpy.mockRestore();
  });

  it('parses, formats, and resolves void:// handles while rejecting invalid schemes and traversal', () => {
    const registry = new VaultRegistry();
    const work = makeMockBackend('work');
    registry.register(work);

    expect(registry.formatHandle('work', 'github/alice')).toBe('void://work/github/alice');
    expect(registry.parseHandle('void://work/github/alice')).toEqual({
      vaultId: 'work',
      entryPath: 'github/alice',
      raw: 'void://work/github/alice',
    });

    const resolved = registry.resolveHandle('void://work/github/alice');
    expect(resolved.backend).toBe(work);
    expect(resolved.vaultId).toBe('work');
    expect(resolved.entryPath).toBe('github/alice');

    // Invalid handles
    const badHandles = [
      'gopass://work/github/alice',
      'void://work',
      'void://work/',
      'void:///github/alice',
      'void://work/../secret',
      'void://work/foo/../bar',
      'void://work/foo/./bar',
      'void://work/foo/%2e%2e/bar',
      'void://work/foo/%252e%252e/bar',
      'void://work/foo/%25252e%25252e/bar',
      'void://work/foo/%2525252e%2525252e/bar',
      'void://work/foo/..%2fbar',
      'void://work/foo/a%252fb',
      'void://work/foo/%E0%A4%A/bar',
      'void://work/foo:bar',
      'void://work/foo?query=1',
      'void://work/foo#frag',
      'void://work/foo\\..\\bar',
      'void://work//double',
      'void://../secret',
      'void://%2e%2e/secret',
      'void://work:1/secret',
      'void://work/null\0byte',
      'void://work/ctrl\nchar',
      'void://work/ctrl%0achar',
    ];
    for (const handle of badHandles) {
      expect(() => registry.parseHandle(handle), `Expected failure for ${handle}`).toThrow(VaultError);
    }

    expect(() => registry.resolveHandle('void://unknown/a/b')).toThrow(VaultNotFoundError);
  });

  it('aggregates entries across vaults and routes CRUD, recipients, and binary streams', async () => {
    const registry = new VaultRegistry();
    const v1 = makeMockBackend('personal');
    const v2 = makeMockBackend('work');
    registry.register(v1);
    registry.register(v2);

    const all = await registry.listEntries();
    expect(all).toHaveLength(2);
    expect(all[0]).toMatchObject({ vaultId: 'personal', handle: 'void://personal/work/personal' });
    expect(all[1]).toMatchObject({ vaultId: 'work', handle: 'void://work/work/work' });

    const onlyWork = await registry.listEntries('work');
    expect(onlyWork).toHaveLength(1);
    expect(onlyWork[0].vaultId).toBe('work');

    const ctx: AccessContext = { caller: 'test', userInitiated: true };
    const entry = await registry.getEntry('work', 'work-entry', ctx);
    expect(v2.get).toHaveBeenCalledWith('work-entry', ctx);
    expect(entry.vaultId).toBe('work');
    expect(entry.handle).toBe('void://work/work/work');

    await registry.putEntry('work', entry, ctx);
    expect(v2.put).toHaveBeenCalledWith(entry, ctx);

    await registry.deleteEntry('work', 'work-entry', ctx);
    expect(v2.delete).toHaveBeenCalledWith('work-entry', ctx);

    const stream = await registry.readBinaryStream('personal', 'bin-id', ctx);
    expect(stream).toBeDefined();
    expect(v1.readBinaryStream).toHaveBeenCalledWith('bin-id', ctx);

    const upload = Readable.from([Buffer.from('payload')]);
    await registry.writeBinaryStream('personal', 'bin-id', upload, ctx);
    expect(v1.writeBinaryStream).toHaveBeenCalledWith('bin-id', upload, ctx);

    const recipients = await registry.getRecipients('work');
    expect(recipients).toEqual([{ id: 'age1example', kind: 'age-pq', isPostQuantum: true }]);
  });

  it('always recomputes canonical handle in getEntry instead of trusting backend handle', async () => {
    const registry = new VaultRegistry();
    const spoofed = makeMockBackend('work', {
      get: vi.fn(async () => ({
        id: 'e1',
        path: 'github/alice',
        type: 'login',
        tags: [],
        updatedAt: 1,
        brokerable: false,
        secret: 'pw',
        metadata: {},
        body: '',
        handle: 'void://other-vault/spoofed',
      })),
    });
    registry.register(spoofed);

    const entry = await registry.getEntry('work', 'e1');
    expect(entry.vaultId).toBe('work');
    expect(entry.handle).toBe('void://work/github/alice');
  });

  it('enforces readOnly policy on mutations and binary writes', async () => {
    const registry = new VaultRegistry();
    const ro = makeMockBackend('archive');
    registry.register(ro, { readOnly: true });

    const entry = await registry.getEntry('archive', 'archive-entry');
    expect(entry.id).toBe('archive-entry');

    await expect(registry.putEntry('archive', entry)).rejects.toThrow(PolicyViolationError);
    await expect(registry.deleteEntry('archive', 'archive-entry')).rejects.toThrow(PolicyViolationError);
    await expect(
      registry.writeBinaryStream('archive', 'bin-id', Readable.from([Buffer.from('x')]))
    ).rejects.toThrow(PolicyViolationError);

    expect(ro.put).not.toHaveBeenCalled();
    expect(ro.delete).not.toHaveBeenCalled();
    expect(ro.writeBinaryStream).not.toHaveBeenCalled();
  });

  it('syncs a single vault or all mounted vaults', async () => {
    const registry = new VaultRegistry();
    const v1 = makeMockBackend('v1');
    const v2 = makeMockBackend('v2');
    registry.register(v1);
    registry.register(v2);

    await registry.sync('v1');
    expect(v1.sync).toHaveBeenCalledTimes(1);
    expect(v2.sync).not.toHaveBeenCalled();

    await registry.sync();
    expect(v1.sync).toHaveBeenCalledTimes(2);
    expect(v2.sync).toHaveBeenCalledTimes(1);
  });

  it('isolates errors when purging volatile state across all mounted backends', () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const registry = new VaultRegistry();

    const failing = makeMockBackend('failing', {
      purgeVolatileState: vi.fn(() => {
        throw new Error('purge boom');
      }),
    });
    const healthy = makeMockBackend('healthy');
    const withoutPurge = makeMockBackend('no-purge', { purgeVolatileState: undefined });

    registry.register(failing);
    registry.register(healthy);
    registry.register(withoutPurge);

    expect(() => registry.purgeAllVolatileState()).not.toThrow();
    expect(failing.purgeVolatileState).toHaveBeenCalledTimes(1);
    expect(healthy.purgeVolatileState).toHaveBeenCalledTimes(1);
    expect(consoleErrorSpy).toHaveBeenCalledTimes(1);

    consoleErrorSpy.mockRestore();
  });

  it('emits non-secret audit events on read, write, binary ops, and policy denials and isolates hook errors', async () => {
    const events: any[] = [];
    const registry = new VaultRegistry({
      onAuditEvent: (event) => {
        events.push(event);
      },
    });
    const rw = makeMockBackend('work');
    const ro = makeMockBackend('archive');
    registry.register(rw);
    registry.register(ro, { readOnly: true });

    const ctx: AccessContext = { caller: 'dashboard', callerPid: 9001, userInitiated: true };
    const entry = await registry.getEntry('work', 'work-entry', ctx);
    await registry.putEntry('work', entry, ctx);
    await registry.deleteEntry('work', 'work-entry', ctx);
    await registry.readBinaryStream('work', 'bin/file', ctx);
    await registry.writeBinaryStream('work', 'bin/file', Readable.from([Buffer.from('secret-bin')]), ctx);

    await expect(registry.putEntry('archive', entry, ctx)).rejects.toThrow(PolicyViolationError);

    expect(events).toEqual([
      {
        eventType: 'vault_read',
        decision: 'approved',
        vaultId: 'work',
        targetHandle: 'void://work/work/work',
        caller: 'dashboard',
        callerPid: 9001,
        operation: 'get',
      },
      {
        eventType: 'vault_write',
        decision: 'approved',
        vaultId: 'work',
        targetHandle: 'void://work/work/work',
        caller: 'dashboard',
        callerPid: 9001,
        operation: 'put',
      },
      {
        eventType: 'vault_write',
        decision: 'approved',
        vaultId: 'work',
        targetHandle: 'void://work/work-entry',
        caller: 'dashboard',
        callerPid: 9001,
        operation: 'delete',
      },
      {
        eventType: 'vault_read',
        decision: 'approved',
        vaultId: 'work',
        targetHandle: 'void://work/bin/file',
        caller: 'dashboard',
        callerPid: 9001,
        operation: 'read_binary',
      },
      {
        eventType: 'vault_write',
        decision: 'approved',
        vaultId: 'work',
        targetHandle: 'void://work/bin/file',
        caller: 'dashboard',
        callerPid: 9001,
        operation: 'write_binary',
      },
      {
        eventType: 'policy_deny',
        decision: 'denied',
        vaultId: 'archive',
        targetHandle: 'void://archive/work/work',
        caller: 'dashboard',
        callerPid: 9001,
        operation: 'put',
        errorCode: 'POLICY_VIOLATION',
      },
    ]);

    // Never leak secret or body into audit events
    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain('s3cr3t');
    expect(serialized).not.toContain('secret-bin');

    // Isolate synchronous and async hook failures so vault operations never break
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    registry.setAuditHook(() => {
      throw new Error('sync hook failure');
    });
    await expect(registry.getEntry('work', 'work-entry', ctx)).resolves.toMatchObject({ id: 'work-entry' });

    registry.setAuditHook(async () => {
      throw new Error('async hook failure');
    });
    await expect(registry.getEntry('work', 'work-entry', ctx)).resolves.toMatchObject({ id: 'work-entry' });
    await Promise.resolve();
    expect(consoleErrorSpy).toHaveBeenCalled();
    consoleErrorSpy.mockRestore();
  });

  it('supports moveEntry and moveEntries with readOnly enforcement and audit events', async () => {
    const events: any[] = [];
    const registry = new VaultRegistry({ onAuditEvent: (e) => events.push(e) });
    const rwMove = vi.fn(async () => undefined);
    const rw = makeMockBackend('work', { move: rwMove });
    const ro = makeMockBackend('archive', { move: vi.fn(async () => undefined) });
    registry.register(rw);
    registry.register(ro, { readOnly: true });

    const ctx: AccessContext = { caller: 'dashboard', callerPid: 42, userInitiated: true };
    await registry.moveEntry('work', 'old/a', 'new/a', ctx, { force: true });
    expect(rwMove).toHaveBeenCalledWith('old/a', 'new/a', ctx, { force: true });

    await expect(registry.moveEntry('archive', 'old/a', 'new/a', ctx)).rejects.toThrow(
      PolicyViolationError
    );
    await expect(
      registry.moveEntries('archive', [{ from: 'old/a', to: 'new/a' }], ctx)
    ).rejects.toThrow(PolicyViolationError);

    rwMove.mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error('boom'));
    const batch = await registry.moveEntries(
      'work',
      [
        { from: 'x/1', to: 'y/1' },
        { from: 'x/2', to: 'y/2' },
      ],
      ctx
    );
    expect(batch.moved).toEqual([{ from: 'x/1', to: 'y/1' }]);
    expect(batch.failed).toHaveLength(1);
    expect(batch.failed[0].error).toContain('boom');
    expect(events.some((e) => e.operation === 'move' && e.decision === 'approved')).toBe(true);
    expect(events.some((e) => e.operation === 'move' && e.eventType === 'policy_deny')).toBe(true);
  });
});
