import { randomUUID } from 'crypto';
import { PolicyViolationError } from '../core/errors';
import { parseOpaqueHandle } from './handles';
import { MAX_LEASE_SECONDS, MIN_LEASE_SECONDS } from './policy';
import type { BrokerInjectMode, BrokerLease } from './types';

export interface LeaseManagerOptions {
  now?: () => number;
  generateId?: () => string;
  maxLeaseSeconds?: number;
}

export interface GrantLeaseInput {
  callerFingerprint: string;
  callerName: string;
  callerPid?: number;
  handle: string;
  scope: string;
  injectMode: BrokerInjectMode;
  ttlSeconds: number;
  maxLeaseSeconds?: number;
  touchVerified: boolean;
  oneShot?: boolean;
}

function cloneLease(lease: BrokerLease): BrokerLease {
  return { ...lease };
}

/**
 * Strictly in-memory lease manager for scoped broker grants.
 * Leases are NEVER persisted to disk and are purged on lock-screen, suspend, and quit.
 */
export class LeaseManager {
  private readonly leases = new Map<string, BrokerLease>();
  private readonly now: () => number;
  private readonly generateId: () => string;
  private readonly globalMaxLeaseSeconds: number;

  constructor(options: LeaseManagerOptions = {}) {
    this.now = options.now ?? (() => Date.now());
    this.generateId = options.generateId ?? (() => randomUUID());
    const configuredMax = options.maxLeaseSeconds ?? MAX_LEASE_SECONDS;
    this.globalMaxLeaseSeconds = Math.max(
      MIN_LEASE_SECONDS,
      Math.min(MAX_LEASE_SECONDS, Math.floor(configuredMax))
    );
  }

  grant(input: GrantLeaseInput): BrokerLease {
    if (typeof input.callerFingerprint !== 'string' || input.callerFingerprint.trim().length === 0) {
      throw new PolicyViolationError('Lease callerFingerprint must be a non-empty string.');
    }
    if (typeof input.callerName !== 'string' || input.callerName.trim().length === 0) {
      throw new PolicyViolationError('Lease callerName must be a non-empty string.');
    }
    if (typeof input.scope !== 'string' || input.scope.trim().length === 0) {
      throw new PolicyViolationError('Lease scope must be a non-empty string.');
    }
    if (typeof input.ttlSeconds !== 'number' || !Number.isFinite(input.ttlSeconds) || input.ttlSeconds <= 0) {
      throw new PolicyViolationError('Lease ttlSeconds must be a positive finite number.');
    }

    const { canonical } = parseOpaqueHandle(input.handle);
    const cap =
      input.maxLeaseSeconds !== undefined && Number.isFinite(input.maxLeaseSeconds)
        ? Math.min(this.globalMaxLeaseSeconds, Math.max(MIN_LEASE_SECONDS, Math.floor(input.maxLeaseSeconds)))
        : this.globalMaxLeaseSeconds;
    const effectiveTtlSeconds = Math.min(cap, Math.max(MIN_LEASE_SECONDS, Math.floor(input.ttlSeconds)));

    const grantedAt = this.now();
    const expiresAt = grantedAt + effectiveTtlSeconds * 1000;
    const lease: BrokerLease = {
      leaseId: this.generateId(),
      callerFingerprint: input.callerFingerprint,
      callerName: input.callerName,
      ...(input.callerPid !== undefined ? { callerPid: input.callerPid } : {}),
      handle: canonical,
      scope: input.scope,
      injectMode: input.injectMode,
      grantedAt,
      expiresAt,
      touchVerified: Boolean(input.touchVerified),
      ...(input.oneShot ? { oneShot: true } : {}),
    };

    this.pruneExpired(grantedAt);
    this.leases.set(lease.leaseId, lease);
    return cloneLease(lease);
  }

  findActive(callerFingerprint: string, handle: string, scope: string): BrokerLease | null {
    let canonical: string;
    try {
      canonical = parseOpaqueHandle(handle).canonical;
    } catch {
      return null;
    }

    const currentTime = this.now();
    this.pruneExpired(currentTime);

    for (const lease of this.leases.values()) {
      if (
        lease.callerFingerprint === callerFingerprint &&
        lease.handle === canonical &&
        lease.scope === scope
      ) {
        return cloneLease(lease);
      }
    }
    return null;
  }

  /**
   * Finds an active lease matching `(callerFingerprint, handle, scope)`.
   * If the lease is `oneShot`, it is removed immediately upon consumption so it cannot be reused.
   */
  consumeOneShot(callerFingerprint: string, handle: string, scope: string): BrokerLease | null {
    let canonical: string;
    try {
      canonical = parseOpaqueHandle(handle).canonical;
    } catch {
      return null;
    }

    const currentTime = this.now();
    this.pruneExpired(currentTime);

    for (const [leaseId, lease] of this.leases.entries()) {
      if (
        lease.callerFingerprint === callerFingerprint &&
        lease.handle === canonical &&
        lease.scope === scope
      ) {
        if (lease.oneShot) {
          this.leases.delete(leaseId);
        }
        return cloneLease(lease);
      }
    }
    return null;
  }

  listActive(): BrokerLease[] {
    const currentTime = this.now();
    this.pruneExpired(currentTime);
    return Array.from(this.leases.values(), (lease) => cloneLease(lease));
  }

  revoke(leaseId: string): boolean {
    return this.leases.delete(leaseId);
  }

  revokeForCaller(callerFingerprint: string): number {
    let count = 0;
    for (const [leaseId, lease] of this.leases.entries()) {
      if (lease.callerFingerprint === callerFingerprint) {
        this.leases.delete(leaseId);
        count += 1;
      }
    }
    return count;
  }

  revokeForHandle(handle: string): number {
    let canonical: string;
    try {
      canonical = parseOpaqueHandle(handle).canonical;
    } catch {
      return 0;
    }
    let count = 0;
    for (const [leaseId, lease] of this.leases.entries()) {
      if (lease.handle === canonical) {
        this.leases.delete(leaseId);
        count += 1;
      }
    }
    return count;
  }

  purgeAll(): number {
    const count = this.leases.size;
    this.leases.clear();
    return count;
  }

  private pruneExpired(currentTime: number): void {
    for (const [leaseId, lease] of this.leases.entries()) {
      if (lease.expiresAt <= currentTime) {
        this.leases.delete(leaseId);
      }
    }
  }
}
