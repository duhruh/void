import type { BrokerIntentSummary } from '../core/ai/types';

export interface CallerParentInfo {
  pid: number;
  processName?: string;
  executablePath?: string;
}

export interface CallerAttribution {
  pid: number;
  uid?: number;
  gid?: number;
  sid?: string;
  executablePath?: string;
  processName?: string;
  commandLine?: string;
  parentChain?: CallerParentInfo[];
  verified: boolean;
  transport: 'named-pipe' | 'unix-socket' | 'internal';
}

export type GatekeeperPromptMode =
  | 'legacy-pin'
  | 'age-plugin'
  | 'biometric'
  | 'agent-consent'
  | 'hardware-touch';

export type GatekeeperDecision =
  | 'approved'
  | 'approved_once'
  | 'approved_ttl'
  | 'denied'
  | 'cancelled'
  | 'timeout'
  | 'error';

export interface LegacyPinPromptPayload {
  action: 'getpin' | 'confirm' | 'message';
  title: string;
  desc: string;
  prompt: string;
  error: string;
  okLabel: string;
  cancelLabel: string;
  notOkLabel: string;
  repeatPrompt: string;
  repeatError: string;
  qualityBar: string;
  keyInfo: string;
}

export interface AgePluginPromptPayload {
  kind: 'request-secret' | 'msg' | 'confirm' | 'touch';
  plugin: string;
  message: string;
  title?: string;
  confirmLabel?: string;
  rejectLabel?: string;
  secretLabel?: string;
  allowDismiss?: boolean;
  afterPinAccepted?: boolean;
}

export interface BiometricPromptPayload {
  reason: string;
  title?: string;
  vaultId?: string;
  vaultAlias?: string;
  mechanism: 'windows-hello' | 'touch-id' | 'webauthn-prf' | 'platform';
  fallbackAvailable?: boolean;
}

export interface AgentConsentPromptPayload {
  targetHandle: string;
  allowedHosts: string[];
  injectMode: 'http_header' | 'env_subprocess' | 'raw_lease';
  requestedTtlSeconds: number;
  requireTouch?: boolean;
  reason?: string;
}

export interface HardwareTouchPromptPayload {
  title?: string;
  message: string;
  secretLabel?: string;
  mechanism: 'yubikey-openpgp' | 'yubikey-age' | 'security-key';
  policy?: string;
  afterPinAccepted?: boolean;
}

export type GatekeeperPromptRequest =
  | { id: string; mode: 'legacy-pin'; caller?: CallerAttribution; intentSummary?: BrokerIntentSummary; payload: LegacyPinPromptPayload; timeoutMs?: number }
  | { id: string; mode: 'age-plugin'; caller?: CallerAttribution; intentSummary?: BrokerIntentSummary; payload: AgePluginPromptPayload; timeoutMs?: number }
  | { id: string; mode: 'biometric'; caller?: CallerAttribution; intentSummary?: BrokerIntentSummary; payload: BiometricPromptPayload; timeoutMs?: number }
  | { id: string; mode: 'agent-consent'; caller?: CallerAttribution; intentSummary?: BrokerIntentSummary; payload: AgentConsentPromptPayload; timeoutMs?: number }
  | { id: string; mode: 'hardware-touch'; caller?: CallerAttribution; intentSummary?: BrokerIntentSummary; payload: HardwareTouchPromptPayload; timeoutMs?: number };

export interface GatekeeperPromptResponse {
  id?: string;
  ok: boolean;
  decision?: GatekeeperDecision;
  secret?: string;
  pin?: string;
  leaseTtlSeconds?: number;
  touchVerified?: boolean;
  errorCode?: number;
  errorMessage?: string;
}
