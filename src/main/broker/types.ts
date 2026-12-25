import type { BrokerIntentSummary } from '../core/ai/types';
import type { BrokerPolicy } from '../core/types';
import type { CallerAttribution } from '../gatekeeper/types';

export type BrokerInjectMode = 'http_header' | 'http_query' | 'env' | 'raw_break_glass';

export interface CanonicalBrokerPolicy extends Omit<BrokerPolicy, 'inject_mode'> {
  brokerable: boolean;
  allow_raw_read: boolean;
  allowed_hosts: string[];
  inject_mode: BrokerInjectMode;
  header_template?: string;
  query_param?: string;
  require_touch: boolean;
  max_lease_seconds: number;
}

export interface ParsedOpaqueHandle {
  raw: string;
  canonical: string;
  vaultId: string;
  entryId: string;
}

export interface BrokerableEntryInfo {
  handle: string;
  vaultId: string;
  path: string;
  injectMode: BrokerInjectMode;
  allowedHosts: string[];
  requireTouch: boolean;
  maxLeaseSeconds: number;
}

export interface BrokerLease {
  leaseId: string;
  callerFingerprint: string;
  callerName: string;
  callerPid?: number;
  handle: string;
  scope: string; // e.g. 'http:api.openai.com' or 'env:OPENAI_API_KEY'
  injectMode: BrokerInjectMode;
  grantedAt: number;
  expiresAt: number;
  touchVerified: boolean;
  oneShot?: boolean;
}

export interface BrokerHttpRequestInput {
  handle: string;
  method: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
}

export interface BrokerHttpResponseResult {
  ok: boolean;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: string;
  scrubbedCount: number;
  destinationHost: string;
  securitySignals?: string[];
  intentSummary?: BrokerIntentSummary;
  error?: string;
}

export interface BrokerExecRequestInput {
  secrets: Record<string, string>; // ENV_VAR_NAME -> void://<vault>/<entry>
  /** Optional non-secret static environment variables (e.g., PORT=3000 from .env.void). */
  env?: Record<string, string>;
  command: string;
  args?: string[];
  cwd?: string;
  timeoutMs?: number;
}

export interface BrokerExecResponseResult {
  ok: boolean;
  exitCode: number | null;
  signal?: string | null;
  stdout: string;
  stderr: string;
  scrubbedCount: number;
  error?: string;
}

export interface BrokerCallerContext {
  caller: CallerAttribution;
  fingerprint: string;
}

export interface SecretScrubberLike {
  scrubString(input: string): { text: string; replacements: number };
  scrubHeaders(headers: Record<string, string | string[] | undefined>): {
    headers: Record<string, string>;
    replacements: number;
  };
}
