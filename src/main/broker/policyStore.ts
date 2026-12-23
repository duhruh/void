import { randomBytes } from 'crypto';
import * as fsPromises from 'fs/promises';
import * as path from 'path';
import {
  isPolicyEscalation,
  type PolicyEscalationReason,
} from '../backends/voidNativeIndexMerge';
import type { BrokerPolicy } from '../core/types';
import { formatOpaqueHandle, parseOpaqueHandle } from './handles';
import {
  cloneCanonicalPolicy,
  DEFAULT_BROKER_POLICY,
  normalizeBrokerPolicy,
} from './policy';
import type { BrokerableEntryInfo, CanonicalBrokerPolicy } from './types';

export const BROKER_POLICIES_FILENAME = 'broker-policies.json';

interface PolicyStoreFile {
  version: 1;
  policies: Record<string, CanonicalBrokerPolicy>;
}

export interface VoidNativePolicyResolutionInput {
  handle: string;
  supportsEncryptedIndex: boolean;
  entryPolicy?: BrokerPolicy;
  trustedPolicy?: BrokerPolicy;
}

export interface EffectivePolicyResolution {
  policy: CanonicalBrokerPolicy;
  trusted: boolean;
  source: 'sidecar' | 'index' | 'trust-anchor' | 'default-deny';
  escalationReasons: PolicyEscalationReason[];
}

export interface BrokerableCandidateEntry {
  vaultId: string;
  entryId: string;
  path: string;
  supportsEncryptedIndex: boolean;
  entryPolicy?: BrokerPolicy;
  trustedPolicy?: BrokerPolicy;
}

export interface BrokerPolicyStoreOptions {
  /** Exact path to `broker-policies.json` (recommended for tests or custom userData dirs). */
  filePath?: string;
  /** Directory containing `broker-policies.json` (typically `app.getPath('userData')`). */
  userDataDir?: string;
}

/**
 * Resolves the effective broker policy for a single entry, enforcing local
 * trust-anchoring for encrypted-index (`VoidNativeBackend`) vaults so remote
 * commits cannot silently flip `brokerable: true` or widen `allowed_hosts`.
 */
export function resolveEffectivePolicy(
  input: VoidNativePolicyResolutionInput,
  sidecarPolicy?: CanonicalBrokerPolicy
): EffectivePolicyResolution {
  parseOpaqueHandle(input.handle);

  if (!input.supportsEncryptedIndex) {
    if (sidecarPolicy) {
      return {
        policy: cloneCanonicalPolicy(sidecarPolicy),
        trusted: true,
        source: 'sidecar',
        escalationReasons: [],
      };
    }
    return {
      policy: cloneCanonicalPolicy(DEFAULT_BROKER_POLICY),
      trusted: true,
      source: 'default-deny',
      escalationReasons: [],
    };
  }

  // For encrypted-index vaults (VoidNativeBackend), compare proposed entry policy
  // against the local trust anchor using the canonical escalation detector.
  if (input.entryPolicy !== undefined) {
    const escalationReasons = isPolicyEscalation(input.trustedPolicy, input.entryPolicy);
    if (escalationReasons.length > 0) {
      const anchored = input.trustedPolicy
        ? normalizeBrokerPolicy(input.trustedPolicy)
        : cloneCanonicalPolicy(DEFAULT_BROKER_POLICY);
      return {
        policy: anchored,
        trusted: false,
        source: input.trustedPolicy ? 'trust-anchor' : 'default-deny',
        escalationReasons,
      };
    }
    return {
      policy: normalizeBrokerPolicy(input.entryPolicy),
      trusted: true,
      source: 'index',
      escalationReasons: [],
    };
  }

  if (input.trustedPolicy !== undefined) {
    return {
      policy: normalizeBrokerPolicy(input.trustedPolicy),
      trusted: true,
      source: 'trust-anchor',
      escalationReasons: [],
    };
  }

  if (sidecarPolicy) {
    return {
      policy: cloneCanonicalPolicy(sidecarPolicy),
      trusted: true,
      source: 'sidecar',
      escalationReasons: [],
    };
  }

  return {
    policy: cloneCanonicalPolicy(DEFAULT_BROKER_POLICY),
    trusted: true,
    source: 'default-deny',
    escalationReasons: [],
  };
}

/**
 * Local sidecar registry for broker policies (`broker-policies.json`, 0o600 file / 0o700 dir).
 * Enables zero-edit broker policy storage for backends where `supportsEncryptedIndex === false`
 * (`GopassBackend`, `AgeGitBackend`), keyed by canonical `void://<vault>/<entry>`.
 */
export class BrokerPolicyStore {
  private readonly filePath: string;
  private cache: Record<string, CanonicalBrokerPolicy> | null = null;
  private loadPromise: Promise<Record<string, CanonicalBrokerPolicy>> | null = null;

  constructor(options: BrokerPolicyStoreOptions) {
    if (options.filePath) {
      this.filePath = options.filePath;
    } else if (options.userDataDir) {
      this.filePath = path.join(options.userDataDir, BROKER_POLICIES_FILENAME);
    } else {
      throw new Error('BrokerPolicyStore requires either filePath or userDataDir.');
    }
  }

  getFilePath(): string {
    return this.filePath;
  }

  async getPolicy(handle: string): Promise<CanonicalBrokerPolicy> {
    const { canonical } = parseOpaqueHandle(handle);
    const all = await this.ensureLoaded();
    const existing = all[canonical];
    return existing
      ? cloneCanonicalPolicy(existing)
      : cloneCanonicalPolicy(DEFAULT_BROKER_POLICY);
  }

  async hasExplicitPolicy(handle: string): Promise<boolean> {
    const { canonical } = parseOpaqueHandle(handle);
    const all = await this.ensureLoaded();
    return Object.prototype.hasOwnProperty.call(all, canonical);
  }

  async setPolicy(
    handle: string,
    policy: Partial<BrokerPolicy | CanonicalBrokerPolicy>
  ): Promise<CanonicalBrokerPolicy> {
    const { canonical } = parseOpaqueHandle(handle);
    const normalized = normalizeBrokerPolicy(policy);
    const all = await this.ensureLoaded();
    all[canonical] = normalized;
    await this.persist(all);
    return cloneCanonicalPolicy(normalized);
  }

  async deletePolicy(handle: string): Promise<boolean> {
    const { canonical } = parseOpaqueHandle(handle);
    const all = await this.ensureLoaded();
    if (!Object.prototype.hasOwnProperty.call(all, canonical)) {
      return false;
    }
    delete all[canonical];
    await this.persist(all);
    return true;
  }

  async getAllPolicies(): Promise<Record<string, CanonicalBrokerPolicy>> {
    const all = await this.ensureLoaded();
    const copy: Record<string, CanonicalBrokerPolicy> = {};
    for (const [handle, policy] of Object.entries(all)) {
      copy[handle] = cloneCanonicalPolicy(policy);
    }
    return copy;
  }

  async resolvePolicy(input: VoidNativePolicyResolutionInput): Promise<EffectivePolicyResolution> {
    const { canonical } = parseOpaqueHandle(input.handle);
    const all = await this.ensureLoaded();
    return resolveEffectivePolicy({ ...input, handle: canonical }, all[canonical]);
  }

  /**
   * Lists entries that are locally trusted AND have `brokerable === true`.
   * - If `candidates` is omitted, enumerates brokerable entries from the sidecar registry.
   * - If `candidates` is provided, evaluates both sidecar entries (for non-index backends)
   *   and trust-anchored entries (for `VoidNativeBackend`), strictly excluding any entry
   *   with an unapproved remote policy escalation.
   */
  async listBrokerableEntries(
    candidates?: readonly BrokerableCandidateEntry[]
  ): Promise<BrokerableEntryInfo[]> {
    const all = await this.ensureLoaded();
    const results: BrokerableEntryInfo[] = [];

    if (!candidates) {
      for (const [handle, policy] of Object.entries(all)) {
        if (!policy.brokerable) {
          continue;
        }
        try {
          const parsed = parseOpaqueHandle(handle);
          results.push({
            handle: parsed.canonical,
            vaultId: parsed.vaultId,
            path: parsed.entryId,
            injectMode: policy.inject_mode,
            allowedHosts: [...policy.allowed_hosts],
            requireTouch: policy.require_touch,
            maxLeaseSeconds: policy.max_lease_seconds,
          });
        } catch {
          // Ignore malformed entries
        }
      }
      return results.sort((a, b) => a.handle.localeCompare(b.handle));
    }

    for (const candidate of candidates) {
      let handle: string;
      try {
        handle = formatOpaqueHandle(candidate.vaultId, candidate.entryId);
      } catch {
        continue;
      }

      const resolution = resolveEffectivePolicy(
        {
          handle,
          supportsEncryptedIndex: candidate.supportsEncryptedIndex,
          entryPolicy: candidate.entryPolicy,
          trustedPolicy: candidate.trustedPolicy,
        },
        all[handle]
      );

      if (!resolution.trusted || !resolution.policy.brokerable) {
        continue;
      }

      results.push({
        handle,
        vaultId: candidate.vaultId,
        path: candidate.path,
        injectMode: resolution.policy.inject_mode,
        allowedHosts: [...resolution.policy.allowed_hosts],
        requireTouch: resolution.policy.require_touch,
        maxLeaseSeconds: resolution.policy.max_lease_seconds,
      });
    }

    return results.sort((a, b) => a.handle.localeCompare(b.handle));
  }

  /**
   * Forces a fresh read from disk on next operation (useful after external edits or tests).
   */
  invalidateCache(): void {
    this.cache = null;
  }

  private async ensureLoaded(): Promise<Record<string, CanonicalBrokerPolicy>> {
    if (this.cache !== null) {
      return this.cache;
    }
    if (!this.loadPromise) {
      this.loadPromise = this.readFromDisk().then((loaded) => {
        this.cache = loaded;
        return loaded;
      });
    }
    try {
      return await this.loadPromise;
    } finally {
      this.loadPromise = null;
    }
  }

  private async readFromDisk(): Promise<Record<string, CanonicalBrokerPolicy>> {
    let raw: string;
    try {
      raw = await fsPromises.readFile(this.filePath, 'utf8');
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        return {};
      }
      throw err;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return {};
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {};
    }

    const record = parsed as Partial<PolicyStoreFile>;
    const sourcePolicies =
      record.policies && typeof record.policies === 'object' && !Array.isArray(record.policies)
        ? record.policies
        : (parsed as Record<string, unknown>);

    const result: Record<string, CanonicalBrokerPolicy> = {};
    for (const [handle, rawPolicy] of Object.entries(sourcePolicies)) {
      if (handle === 'version' || handle === 'policies') {
        continue;
      }
      try {
        const { canonical } = parseOpaqueHandle(handle);
        result[canonical] = normalizeBrokerPolicy(rawPolicy as Partial<BrokerPolicy>);
      } catch {
        // Skip invalid entries defensively rather than crashing startup
      }
    }
    return result;
  }

  private async persist(policies: Record<string, CanonicalBrokerPolicy>): Promise<void> {
    const dir = path.dirname(this.filePath);
    await fsPromises.mkdir(dir, { recursive: true, mode: 0o700 });
    try {
      await fsPromises.chmod(dir, 0o700);
    } catch {
      // Ignore chmod failures on filesystems that do not support POSIX mode bits (e.g. Windows)
    }

    const payload: PolicyStoreFile = {
      version: 1,
      policies,
    };

    const tmpPath = `${this.filePath}.${randomBytes(6).toString('hex')}.tmp`;
    await fsPromises.writeFile(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    try {
      await fsPromises.chmod(tmpPath, 0o600);
    } catch {
      // Ignore on non-POSIX filesystems
    }
    await fsPromises.rename(tmpPath, this.filePath);
    try {
      await fsPromises.chmod(this.filePath, 0o600);
    } catch {
      // Ignore on non-POSIX filesystems
    }
  }
}
