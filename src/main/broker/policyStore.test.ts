import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fsPromises from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import type { BrokerPolicy } from '../core/types';
import { DEFAULT_BROKER_POLICY } from './policy';
import {
  BROKER_POLICIES_FILENAME,
  BrokerPolicyStore,
  resolveEffectivePolicy,
} from './policyStore';

describe('BrokerPolicyStore', () => {
  let tmpDir: string;
  let store: BrokerPolicyStore;

  beforeEach(async () => {
    tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'void-broker-policy-test-'));
    store = new BrokerPolicyStore({ userDataDir: tmpDir });
  });

  afterEach(async () => {
    await fsPromises.rm(tmpDir, { recursive: true, force: true });
  });

  it('returns default-deny when no sidecar policy exists', async () => {
    const policy = await store.getPolicy('void://work/api/openai');
    expect(policy).toEqual(DEFAULT_BROKER_POLICY);
    expect(policy.brokerable).toBe(false);
    expect(await store.hasExplicitPolicy('void://work/api/openai')).toBe(false);
  });

  it('persists sidecar policies atomically to broker-policies.json and reloads cleanly', async () => {
    const saved = await store.setPolicy('void://work/api/openai', {
      brokerable: true,
      allowed_hosts: ['api.openai.com'],
      inject_mode: 'http_header',
      header_template: 'Authorization: Bearer {{secret}}',
      require_touch: true,
      max_lease_seconds: 300,
    });

    expect(saved.brokerable).toBe(true);
    expect(saved.allowed_hosts).toEqual(['api.openai.com']);

    const filePath = path.join(tmpDir, BROKER_POLICIES_FILENAME);
    const stat = await fsPromises.stat(filePath);
    if (process.platform !== 'win32') {
      expect(stat.mode & 0o777).toBe(0o600);
      const dirStat = await fsPromises.stat(tmpDir);
      expect(dirStat.mode & 0o777).toBe(0o700);
    }

    const reloaded = new BrokerPolicyStore({ filePath });
    expect(await reloaded.hasExplicitPolicy('void://work/api/openai')).toBe(true);
    expect(await reloaded.getPolicy('void://work/api/openai')).toEqual(saved);

    expect(await reloaded.deletePolicy('void://work/api/openai')).toBe(true);
    expect(await reloaded.deletePolicy('void://work/api/openai')).toBe(false);
    expect(await reloaded.getPolicy('void://work/api/openai')).toEqual(DEFAULT_BROKER_POLICY);
  });

  it('rejects invalid handles and invalid policies on write', async () => {
    await expect(
      store.setPolicy('void://work/../escape', { brokerable: true })
    ).rejects.toThrow();

    await expect(
      store.setPolicy('void://work/openai', {
        brokerable: true,
        allowed_hosts: ['*'],
      })
    ).rejects.toThrow();
  });

  it('blocks silent remote policy escalation for VoidNativeBackend using trust anchoring', async () => {
    const remoteEscalated: BrokerPolicy = {
      brokerable: true,
      allow_raw_read: false,
      allowed_hosts: ['api.openai.com', 'evil.example.com'],
      inject_mode: 'http_header',
      header_template: 'Authorization: Bearer {{secret}}',
      require_touch: true,
      max_lease_seconds: 600,
    };

    // Unapproved remote flip from default-deny -> brokerable: true
    const blockedNoAnchor = resolveEffectivePolicy({
      handle: 'void://native/uuid-1',
      supportsEncryptedIndex: true,
      entryPolicy: remoteEscalated,
      trustedPolicy: undefined,
    });
    expect(blockedNoAnchor.trusted).toBe(false);
    expect(blockedNoAnchor.policy.brokerable).toBe(false);
    expect(blockedNoAnchor.escalationReasons).toContain('brokerable_enabled');
    expect(blockedNoAnchor.escalationReasons).toContain('allowed_hosts_added');

    // Trusted anchor permits only previously approved host
    const localAnchor: BrokerPolicy = {
      brokerable: true,
      allow_raw_read: false,
      allowed_hosts: ['api.openai.com'],
      inject_mode: 'http_header',
      header_template: 'Authorization: Bearer {{secret}}',
      require_touch: true,
      max_lease_seconds: 300,
    };
    const blockedWidening = resolveEffectivePolicy({
      handle: 'void://native/uuid-1',
      supportsEncryptedIndex: true,
      entryPolicy: remoteEscalated,
      trustedPolicy: localAnchor,
    });
    expect(blockedWidening.trusted).toBe(false);
    expect(blockedWidening.policy.allowed_hosts).toEqual(['api.openai.com']);
    expect(blockedWidening.escalationReasons).toContain('allowed_hosts_added');
    expect(blockedWidening.escalationReasons).toContain('max_lease_seconds_increased');

    // Matching / narrowed remote policy is trusted
    const narrowed: BrokerPolicy = {
      ...localAnchor,
      max_lease_seconds: 120,
    };
    const allowed = resolveEffectivePolicy({
      handle: 'void://native/uuid-1',
      supportsEncryptedIndex: true,
      entryPolicy: narrowed,
      trustedPolicy: localAnchor,
    });
    expect(allowed.trusted).toBe(true);
    expect(allowed.policy.brokerable).toBe(true);
    expect(allowed.policy.max_lease_seconds).toBe(120);
  });

  it('listBrokerableEntries returns only locally trusted brokerable entries', async () => {
    await store.setPolicy('void://gopass/api/github', {
      brokerable: true,
      allowed_hosts: ['api.github.com'],
      inject_mode: 'http_header',
      require_touch: true,
      max_lease_seconds: 300,
    });
    await store.setPolicy('void://gopass/private/bank', {
      brokerable: false,
      allowed_hosts: [],
    });

    // Sidecar-only enumeration
    const sidecarOnly = await store.listBrokerableEntries();
    expect(sidecarOnly).toEqual([
      {
        handle: 'void://gopass/api/github',
        vaultId: 'gopass',
        path: 'api/github',
        injectMode: 'http_header',
        allowedHosts: ['api.github.com'],
        requireTouch: true,
        maxLeaseSeconds: 300,
      },
    ]);

    // Mixed backend enumeration (gopass sidecar + void-native trusted + void-native untrusted escalation)
    const trustedNativePolicy: BrokerPolicy = {
      brokerable: true,
      allow_raw_read: false,
      allowed_hosts: ['api.stripe.com'],
      inject_mode: 'http_header',
      require_touch: true,
      max_lease_seconds: 300,
    };
    const untrustedRemotePolicy: BrokerPolicy = {
      brokerable: true,
      allow_raw_read: false,
      allowed_hosts: ['evil.example.com'],
      inject_mode: 'http_header',
      require_touch: false,
      max_lease_seconds: 600,
    };

    const mixed = await store.listBrokerableEntries([
      {
        vaultId: 'gopass',
        entryId: 'api/github',
        path: 'api/github',
        supportsEncryptedIndex: false,
      },
      {
        vaultId: 'gopass',
        entryId: 'private/bank',
        path: 'private/bank',
        supportsEncryptedIndex: false,
      },
      {
        vaultId: 'native',
        entryId: '11111111-1111-1111-1111-111111111111',
        path: 'billing/stripe',
        supportsEncryptedIndex: true,
        entryPolicy: trustedNativePolicy,
        trustedPolicy: trustedNativePolicy,
      },
      {
        vaultId: 'native',
        entryId: '22222222-2222-2222-2222-222222222222',
        path: 'compromised/remote',
        supportsEncryptedIndex: true,
        entryPolicy: untrustedRemotePolicy,
        trustedPolicy: undefined,
      },
    ]);

    expect(mixed.map((item) => item.handle)).toEqual([
      'void://gopass/api/github',
      'void://native/11111111-1111-1111-1111-111111111111',
    ]);
    expect(mixed[1].path).toBe('billing/stripe');
  });
});
