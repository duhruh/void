import { generateSecureId } from './voidDropCrypto';
import type { AppConfig, VoidDropIceServer } from '../../main/config';

export const LEGACY_DEFAULT_SIGNALING_URL = 'https://void-52b64-default-rtdb.firebaseio.com/';
export const DEFAULT_SIGNALING_URL = 'https://signal.void.duhruh.dev/';
export const DEFAULT_DROP_PAGE_URL = 'https://duhruh.me/void/drop.html';

function buildRecommendedFirebaseRules(requireAuth: boolean): string {
  const idCheck = '$sessionId.length >= 16 && $sessionId.length <= 64';
  const authPrefix = requireAuth ? 'auth != null && ' : '';
  const candidateRule = {
    '.validate': "newData.hasChildren(['candidate'])",
    candidate: {
      '.validate': 'newData.isString() && newData.val().length <= 1024',
    },
    sdpMid: {
      '.validate': 'newData.isString() && newData.val().length <= 64',
    },
    sdpMLineIndex: {
      '.validate': 'newData.isNumber()',
    },
    usernameFragment: {
      '.validate': 'newData.isString() && newData.val().length <= 128',
    },
    $other: {
      '.validate': false,
    },
  };

  return JSON.stringify(
    {
      rules: {
        '.read': false,
        '.write': false,
        sessions: {
          '.read': false,
          '.write': false,
          '.indexOn': ['metadata/expiresAt'],
          $sessionId: {
            '.read': `${authPrefix}${idCheck} && (!data.exists() || data.child('metadata/expiresAt').val() > now)`,
            '.write': `${authPrefix}${idCheck} && (!data.exists() || !newData.exists() || data.child('metadata/expiresAt').val() > now)`,
            '.validate': "newData.hasChildren(['metadata'])",
            protocolVersion: {
              '.validate': 'newData.isNumber() && newData.val() == 2',
            },
            metadata: {
              '.validate':
                "newData.hasChildren(['createdAt', 'expiresAt']) && newData.child('createdAt').isNumber() && newData.child('expiresAt').isNumber() && newData.child('expiresAt').val() > newData.child('createdAt').val() && (newData.child('expiresAt').val() - newData.child('createdAt').val()) <= 86400000 && newData.child('expiresAt').val() <= now + 86700000",
              createdAt: {
                '.validate': 'newData.isNumber()',
              },
              expiresAt: {
                '.read': `${authPrefix}${idCheck}`,
                '.validate': 'newData.isNumber()',
              },
              maxAccess: {
                '.validate': 'newData.isNumber() && newData.val() >= 1 && newData.val() <= 10',
              },
              senderHeartbeat: {
                '.validate': 'newData.isNumber()',
              },
              $other: {
                '.validate': false,
              },
            },
            peers: {
              $peerId: {
                '.validate': '$peerId.length >= 8 && $peerId.length <= 64',
                offer: {
                  '.validate': "newData.hasChildren(['type', 'sdp'])",
                  type: {
                    '.validate': "newData.isString() && newData.val() == 'offer'",
                  },
                  sdp: {
                    '.validate': 'newData.isString() && newData.val().length <= 16384',
                  },
                  $other: {
                    '.validate': false,
                  },
                },
                answer: {
                  '.validate': "newData.hasChildren(['type', 'sdp'])",
                  type: {
                    '.validate': "newData.isString() && newData.val() == 'answer'",
                  },
                  sdp: {
                    '.validate': 'newData.isString() && newData.val().length <= 16384',
                  },
                  $other: {
                    '.validate': false,
                  },
                },
                candidates: {
                  sender: {
                    $candId: candidateRule,
                  },
                  receiver: {
                    $candId: candidateRule,
                  },
                  $other: {
                    '.validate': false,
                  },
                },
                $other: {
                  '.validate': false,
                },
              },
            },
            $other: {
              '.validate': false,
            },
          },
        },
      },
    },
    null,
    2
  );
}

export const RECOMMENDED_FIREBASE_RULES_AUTH = buildRecommendedFirebaseRules(true);

export const RECOMMENDED_FIREBASE_RULES_OPEN = buildRecommendedFirebaseRules(false);

export type SignalingErrorCode =
  | 'auth_error'
  | 'not_found'
  | 'network_error'
  | 'timeout'
  | 'server_error'
  | 'invalid_config';

export class SignalingError extends Error {
  code: SignalingErrorCode;
  status?: number;
  actionableHint?: string;

  constructor(
    code: SignalingErrorCode,
    message: string,
    status?: number,
    actionableHint?: string
  ) {
    super(message);
    this.name = 'SignalingError';
    this.code = code;
    this.status = status;
    this.actionableHint = actionableHint;
  }
}

function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '::1' || lower === '[::1]';
}

export function isFirebaseDatabaseHost(host: string): boolean {
  const hostname = host.split(':')[0].toLowerCase();
  return (
    hostname === 'signal.void.duhruh.dev' ||
    hostname.endsWith('.firebaseio.com') ||
    hostname.endsWith('.firebasedatabase.app')
  );
}

export function normalizeSignalingUrl(rawUrl?: string): { baseUrl: string; host: string } {
  const candidate = (rawUrl || DEFAULT_SIGNALING_URL).trim() || DEFAULT_SIGNALING_URL;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new SignalingError(
      'invalid_config',
      `Invalid signaling database URL: "${candidate}"`,
      undefined,
      'Enter a valid HTTPS signaling URL (or http://localhost for local relays).'
    );
  }
  if (parsed.protocol === 'http:') {
    if (!isLoopbackHostname(parsed.hostname)) {
      throw new SignalingError(
        'invalid_config',
        `Insecure signaling URL rejected: "${candidate}"`,
        undefined,
        'Use https:// for remote signaling servers. Plain http:// is only allowed for localhost/127.0.0.1/::1.'
      );
    }
  } else if (parsed.protocol !== 'https:') {
    throw new SignalingError(
      'invalid_config',
      `Unsupported signaling URL protocol: "${parsed.protocol}"`,
      undefined,
      'Use an https:// signaling URL (or http://localhost for local relays).'
    );
  }
  const baseUrl = `${parsed.protocol}//${parsed.host}${parsed.pathname}`.replace(/\/+$/, '');
  return { baseUrl, host: parsed.host };
}

export interface IceServerValidationResult {
  valid: boolean;
  servers: RTCIceServer[];
  errors: string[];
}

const VALID_ICE_SCHEME_RE = /^(stuns?|turns?):/i;

export function validateIceServers(iceServers?: VoidDropIceServer[]): IceServerValidationResult {
  if (!iceServers || iceServers.length === 0) {
    return { valid: true, servers: [], errors: [] };
  }

  const servers: RTCIceServer[] = [];
  const errors: string[] = [];

  for (let i = 0; i < iceServers.length; i++) {
    const entry = iceServers[i];
    if (!entry || typeof entry !== 'object') {
      errors.push(`ICE server #${i + 1} must be an object.`);
      continue;
    }

    const rawUrls = Array.isArray(entry.urls) ? entry.urls : [entry.urls];
    const cleanUrls: string[] = [];
    for (const raw of rawUrls) {
      if (typeof raw !== 'string') {
        errors.push(`ICE server #${i + 1} contains a non-string URL.`);
        continue;
      }
      const trimmed = raw.trim();
      if (!trimmed) {
        errors.push(`ICE server #${i + 1} contains an empty URL.`);
        continue;
      }
      if (!VALID_ICE_SCHEME_RE.test(trimmed)) {
        errors.push(`ICE server #${i + 1} URL "${trimmed}" must start with stun:, stuns:, turn:, or turns:.`);
        continue;
      }
      const afterScheme = trimmed.replace(VALID_ICE_SCHEME_RE, '');
      if (!afterScheme || /^[\s/?#]/.test(afterScheme)) {
        errors.push(`ICE server #${i + 1} URL "${trimmed}" is missing a host.`);
        continue;
      }
      cleanUrls.push(trimmed);
    }

    if (cleanUrls.length === 0) {
      continue;
    }

    const server: RTCIceServer = {
      urls: cleanUrls.length === 1 ? cleanUrls[0] : cleanUrls,
    };
    if (typeof entry.username === 'string' && entry.username.trim().length > 0) {
      server.username = entry.username.trim();
    }
    if (typeof entry.credential === 'string' && entry.credential.length > 0) {
      server.credential = entry.credential;
    }
    servers.push(server);
  }

  return {
    valid: errors.length === 0,
    servers,
    errors,
  };
}

export interface ActiveSignalingConfig {
  mode: 'default' | 'self-hosted';
  databaseUrl: string;
  apiKey: string;
  iceServers: RTCIceServer[];
}

export function resolveActiveSignalingConfig(
  config?: Pick<AppConfig, 'void_drop_signaling' | 'developer'>
): ActiveSignalingConfig {
  const profile = config?.void_drop_signaling;
  const legacyUrl = config?.developer?.signaling_database_url?.trim() || '';
  const legacyKey = config?.developer?.signaling_api_key?.trim() || '';
  const legacyIce = config?.developer?.ice_servers || [];

  if (profile?.mode === 'self-hosted') {
    const customUrl = profile.custom_url?.trim() || '';
    const customKey = profile.custom_api_key?.trim() || '';
    const iceSource =
      Array.isArray(profile.ice_servers) && profile.ice_servers.length > 0
        ? profile.ice_servers
        : legacyIce;
    return {
      mode: 'self-hosted',
      databaseUrl: customUrl || legacyUrl || DEFAULT_SIGNALING_URL,
      apiKey: customKey,
      iceServers: validateIceServers(iceSource).servers,
    };
  }

  const iceSource =
    Array.isArray(profile?.ice_servers) && profile.ice_servers.length > 0
      ? profile.ice_servers
      : legacyIce;

  return {
    mode: 'default',
    databaseUrl: legacyUrl || DEFAULT_SIGNALING_URL,
    apiKey: legacyKey,
    iceServers: validateIceServers(iceSource).servers,
  };
}

export function buildVoidDropUrl(
  dbUrl: string,
  sessionId: string,
  aesKeyHex: string,
  apiKey?: string
): string {
  const { host } = normalizeSignalingUrl(dbUrl);
  const base = `${DEFAULT_DROP_PAGE_URL}#${host}.${sessionId}.${aesKeyHex}`;
  const trimmedKey = (apiKey || '').trim();
  if (trimmedKey) {
    return `${base}&k=${encodeURIComponent(trimmedKey)}`;
  }
  return base;
}

export interface ParsedDropHash {
  dbHost: string;
  sessionId: string;
  aesKeyHex: string;
  apiKey?: string;
}

export function parseVoidDropHash(hash: string): ParsedDropHash | null {
  const clean = (hash || '').replace(/^#/, '').trim();
  if (!clean) return null;

  const segments = clean.split('&');
  const mainPart = segments[0] || '';
  const parts = mainPart.split('.');
  if (parts.length < 3) return null;

  const aesKeyHex = parts.pop() || '';
  const sessionId = parts.pop() || '';
  const dbHost = parts.join('.');
  if (!dbHost || !sessionId || !aesKeyHex) return null;

  let apiKey: string | undefined;
  for (let i = 1; i < segments.length; i++) {
    const seg = segments[i];
    if (seg.startsWith('k=')) {
      const val = seg.slice(2);
      if (val) {
        try {
          apiKey = decodeURIComponent(val);
        } catch {
          apiKey = val;
        }
      }
    }
  }

  return { dbHost, sessionId, aesKeyHex, apiKey };
}

interface AuthTokenState {
  idToken: string;
  refreshToken: string;
  expiresAt: number;
}

export class FirebaseAnonAuth {
  private apiKey: string;
  private fetchImpl: typeof fetch;
  private tokenState: AuthTokenState | null = null;
  private inflight: Promise<string | null> | null = null;

  constructor(apiKey?: string, fetchImpl?: typeof fetch) {
    this.apiKey = (apiKey || '').trim();
    this.fetchImpl = fetchImpl || ((...args) => fetch(...args));
  }

  hasApiKey(): boolean {
    return this.apiKey.length > 0;
  }

  clearCache(): void {
    this.tokenState = null;
  }

  async getToken(forceRefresh = false): Promise<string | null> {
    if (!this.apiKey) return null;

    const now = Date.now();
    if (!forceRefresh && this.tokenState && now < this.tokenState.expiresAt - 60000) {
      return this.tokenState.idToken;
    }

    if (this.inflight) {
      return this.inflight;
    }

    this.inflight = this.fetchOrRefreshToken(forceRefresh).finally(() => {
      this.inflight = null;
    });

    return this.inflight;
  }

  private async fetchOrRefreshToken(forceRefresh: boolean): Promise<string> {
    // Try refresh token first if we have one
    if (this.tokenState?.refreshToken) {
      try {
        const res = await this.fetchImpl(
          `https://securetoken.googleapis.com/v1/token?key=${encodeURIComponent(this.apiKey)}`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: `grant_type=refresh_token&refresh_token=${encodeURIComponent(this.tokenState.refreshToken)}`,
          }
        );
        if (res.ok) {
          const data = await res.json();
          const idToken = data.id_token || data.idToken;
          const refreshToken = data.refresh_token || data.refreshToken || this.tokenState.refreshToken;
          const expiresIn = Number(data.expires_in || data.expiresIn || 3600);
          if (idToken) {
            this.tokenState = {
              idToken,
              refreshToken,
              expiresAt: Date.now() + expiresIn * 1000,
            };
            return idToken;
          }
        }
      } catch {
        // Fall through to fresh anonymous signUp
      }
      if (forceRefresh) {
        this.tokenState = null;
      }
    }

    const res = await this.fetchImpl(
      `https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${encodeURIComponent(this.apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ returnSecureToken: true }),
      }
    );

    if (!res.ok) {
      let fbCode = '';
      try {
        const errJson = await res.json();
        fbCode = errJson?.error?.message || '';
      } catch {
        // ignore JSON parse failure
      }

      if (fbCode.includes('OPERATION_NOT_ALLOWED') || fbCode.includes('ADMIN_RESTRICTED_OPERATION')) {
        throw new SignalingError(
          'auth_error',
          'Firebase Anonymous Sign-In is disabled for this project.',
          res.status,
          'In Firebase Console → Authentication → Sign-in method, enable "Anonymous", then retry.'
        );
      }
      if (fbCode.includes('API_KEY_INVALID')) {
        throw new SignalingError(
          'auth_error',
          'Invalid Firebase Web API Key.',
          res.status,
          'Verify the Web API key in Firebase Console → Project Settings → General.'
        );
      }
      throw new SignalingError(
        'auth_error',
        `Firebase anonymous auth failed (HTTP ${res.status}${fbCode ? `: ${fbCode}` : ''}).`,
        res.status,
        'Check your Firebase Web API key and Anonymous Sign-In settings.'
      );
    }

    const data = await res.json();
    const idToken = data.idToken;
    const refreshToken = data.refreshToken || '';
    const expiresIn = Number(data.expiresIn || 3600);
    if (!idToken) {
      throw new SignalingError(
        'auth_error',
        'Firebase anonymous auth response did not include an idToken.',
        res.status,
        'Check your Firebase Authentication configuration.'
      );
    }

    this.tokenState = {
      idToken,
      refreshToken,
      expiresAt: Date.now() + expiresIn * 1000,
    };
    return idToken;
  }
}

export type SignalingAuthMode = 'anonymous' | 'open' | 'bearer';

export interface SignalingClientOptions {
  databaseUrl?: string;
  apiKey?: string;
  mode?: 'default' | 'self-hosted';
  fetchImpl?: typeof fetch;
  EventSourceImpl?: typeof EventSource;
  timeoutMs?: number;
}

export interface SignalingHealthResult {
  ok: boolean;
  latencyMs: number;
  authMode: SignalingAuthMode;
  host: string;
  error?: SignalingError;
}

export interface PeerSubscriptionHandlers {
  onPeersSnapshot: (peers: Record<string, any> | null) => void;
  onSessionDeleted?: () => void;
  onError: (err: SignalingError) => void;
  onStateChange?: (state: 'sse' | 'polling' | 'reconnecting' | 'error') => void;
}

const DEFAULT_TIMEOUT_MS = 12000;
const RETRY_DELAYS_MS = [300, 900];

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class SignalingClient {
  readonly baseUrl: string;
  readonly host: string;
  readonly authMode: SignalingAuthMode;
  readonly mode: 'default' | 'self-hosted';
  private auth: FirebaseAnonAuth;
  private bearerToken: string;
  private fetchImpl: typeof fetch;
  private EventSourceImpl: typeof EventSource | undefined;
  private timeoutMs: number;

  constructor(options: SignalingClientOptions = {}) {
    const { baseUrl, host } = normalizeSignalingUrl(options.databaseUrl);
    this.baseUrl = baseUrl;
    this.host = host;
    this.fetchImpl = options.fetchImpl || ((...args) => fetch(...args));
    this.EventSourceImpl =
      options.EventSourceImpl || (typeof EventSource !== 'undefined' ? EventSource : undefined);
    const trimmedKey = (options.apiKey || '').trim();
    const inferredSelfHosted = options.mode === 'self-hosted' || (!isFirebaseDatabaseHost(host) && options.mode !== 'default');
    this.mode = inferredSelfHosted ? 'self-hosted' : 'default';

    if (this.mode === 'self-hosted') {
      this.bearerToken = trimmedKey;
      this.auth = new FirebaseAnonAuth('', this.fetchImpl);
      this.authMode = trimmedKey ? 'bearer' : 'open';
    } else {
      this.bearerToken = '';
      this.auth = new FirebaseAnonAuth(trimmedKey, this.fetchImpl);
      this.authMode = this.auth.hasApiKey() ? 'anonymous' : 'open';
    }
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  private buildUrl(path: string, token: string | null): string {
    const cleanPath = path.startsWith('/') ? path : `/${path}`;
    const url = `${this.baseUrl}${cleanPath}`;
    if (token) {
      return `${url}?auth=${encodeURIComponent(token)}`;
    }
    return url;
  }

  private makeAuthError(status: number): SignalingError {
    if (this.authMode === 'bearer') {
      return new SignalingError(
        'auth_error',
        `Signaling relay rejected API key (HTTP ${status}).`,
        status,
        'Verify your self-hosted VOID_SIGNALING_API_KEY in Settings → Security → Void Drop Signaling.'
      );
    }
    if (this.authMode === 'open') {
      return new SignalingError(
        'auth_error',
        `Signaling database rejected request (HTTP ${status}).`,
        status,
        this.mode === 'self-hosted'
          ? 'This signaling relay requires an API key. Add it in Settings → Security → Void Drop Signaling.'
          : 'Firebase rules likely expired or require authentication. Open Diagnostics & Recovery to update RTDB rules or add a Firebase Web API key.'
      );
    }
    return new SignalingError(
      'auth_error',
      `Signaling database rejected authenticated request (HTTP ${status}).`,
      status,
      'Ensure Firebase Anonymous Sign-In is enabled and your RTDB rules allow `auth != null` on `/sessions/$sessionId`.'
    );
  }

  async request<T = any>(
    method: 'GET' | 'PUT' | 'PATCH' | 'POST' | 'DELETE',
    path: string,
    body?: any,
    opts?: { retriedAuth?: boolean; attempt?: number }
  ): Promise<T> {
    const retriedAuth = opts?.retriedAuth ?? false;
    const attempt = opts?.attempt ?? 0;

    let token: string | null = null;
    if (this.auth.hasApiKey()) {
      token = await this.auth.getToken(false);
    }

    const url = this.buildUrl(path, token);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    const headers: Record<string, string> = {};
    if (this.bearerToken) {
      headers['Authorization'] = `Bearer ${this.bearerToken}`;
    }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    try {
      const init: RequestInit = {
        method,
        signal: controller.signal,
      };
      if (Object.keys(headers).length > 0) {
        init.headers = headers;
      }
      if (body !== undefined) {
        init.body = JSON.stringify(body);
      }

      const res = await this.fetchImpl(url, init);
      clearTimeout(timer);

      if (res.status === 401 || res.status === 403) {
        if (this.auth.hasApiKey() && !retriedAuth) {
          await this.auth.getToken(true);
          return this.request<T>(method, path, body, { retriedAuth: true, attempt });
        }
        throw this.makeAuthError(res.status);
      }

      if (res.status >= 500) {
        if (attempt < RETRY_DELAYS_MS.length) {
          await sleep(RETRY_DELAYS_MS[attempt]);
          return this.request<T>(method, path, body, { retriedAuth, attempt: attempt + 1 });
        }
        throw new SignalingError(
          'server_error',
          `Signaling server error (HTTP ${res.status}).`,
          res.status,
          'Firebase Realtime Database returned a temporary server error. Try again shortly.'
        );
      }

      if (res.status === 404) {
        throw new SignalingError(
          'not_found',
          `Signaling endpoint not found (HTTP 404).`,
          404,
          'Check that your Signaling Database URL is correct.'
        );
      }

      if (!res.ok) {
        throw new SignalingError(
          'server_error',
          `Signaling request failed (HTTP ${res.status}).`,
          res.status
        );
      }

      const text = await res.text();
      if (!text) return null as T;
      return JSON.parse(text) as T;
    } catch (err: any) {
      clearTimeout(timer);
      if (err instanceof SignalingError) {
        throw err;
      }
      if (err?.name === 'AbortError') {
        if (attempt < RETRY_DELAYS_MS.length) {
          await sleep(RETRY_DELAYS_MS[attempt]);
          return this.request<T>(method, path, body, { retriedAuth, attempt: attempt + 1 });
        }
        throw new SignalingError(
          'timeout',
          'Signaling request timed out.',
          undefined,
          'Check your internet connection or firewall settings.'
        );
      }
      if (attempt < RETRY_DELAYS_MS.length) {
        await sleep(RETRY_DELAYS_MS[attempt]);
        return this.request<T>(method, path, body, { retriedAuth, attempt: attempt + 1 });
      }
      throw new SignalingError(
        'network_error',
        err?.message || 'Network error while reaching signaling server.',
        undefined,
        'Check your internet connection, VPN, or firewall settings.'
      );
    }
  }

  publishSession(sessionId: string, data: Record<string, any>): Promise<any> {
    return this.request('PUT', `/sessions/${sessionId}.json`, data);
  }

  patchSession(sessionId: string, data: Record<string, any>): Promise<any> {
    return this.request('PATCH', `/sessions/${sessionId}.json`, data);
  }

  getSession<T = any>(sessionId: string): Promise<T | null> {
    return this.request<T | null>('GET', `/sessions/${sessionId}.json`);
  }

  deleteSession(sessionId: string): Promise<any> {
    return this.request('DELETE', `/sessions/${sessionId}.json`);
  }

  patchMetadata(sessionId: string, metadataPatch: Record<string, any>): Promise<any> {
    return this.request('PATCH', `/sessions/${sessionId}/metadata.json`, metadataPatch);
  }

  getPeers(sessionId: string): Promise<Record<string, any> | null> {
    return this.request<Record<string, any> | null>('GET', `/sessions/${sessionId}/peers.json`);
  }

  putPeerAnswer(sessionId: string, peerId: string, answer: { sdp?: string; type: string }): Promise<any> {
    return this.request('PUT', `/sessions/${sessionId}/peers/${peerId}/answer.json`, answer);
  }

  postPeerCandidate(
    sessionId: string,
    peerId: string,
    role: 'sender' | 'receiver',
    candidate: RTCIceCandidateInit
  ): Promise<any> {
    return this.request(
      'POST',
      `/sessions/${sessionId}/peers/${peerId}/candidates/${role}.json`,
      candidate
    );
  }

  deletePeer(sessionId: string, peerId: string): Promise<any> {
    return this.request('DELETE', `/sessions/${sessionId}/peers/${peerId}.json`);
  }

  async checkHealth(): Promise<SignalingHealthResult> {
    const start = Date.now();
    const probeId = `_health_${generateSecureId(12)}`;
    let written = false;
    let deleted = false;
    try {
      await this.request('PUT', `/sessions/${probeId}.json`, {
        protocolVersion: 2,
        metadata: {
          createdAt: start,
          expiresAt: start + 300000,
          maxAccess: 1,
          senderHeartbeat: start,
        },
      });
      written = true;
      await this.request('GET', `/sessions/${probeId}.json`);
      await this.request('DELETE', `/sessions/${probeId}.json`);
      deleted = true;
      return {
        ok: true,
        latencyMs: Date.now() - start,
        authMode: this.authMode,
        host: this.host,
      };
    } catch (err: any) {
      const sigErr =
        err instanceof SignalingError
          ? err
          : new SignalingError('network_error', err?.message || 'Signaling health check failed.');
      return {
        ok: false,
        latencyMs: Date.now() - start,
        authMode: this.authMode,
        host: this.host,
        error: sigErr,
      };
    } finally {
      if (written && !deleted) {
        try {
          await this.request('DELETE', `/sessions/${probeId}.json`);
        } catch {
          try {
            await sleep(300);
            await this.request('DELETE', `/sessions/${probeId}.json`);
          } catch {
            // Best effort cleanup exhausted
          }
        }
      }
    }
  }

  subscribeSessionPeers(sessionId: string, handlers: PeerSubscriptionHandlers): () => void {
    let closed = false;
    let es: EventSource | null = null;
    let sseOpen = false;
    let sseBackoffMs = 2000;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let pollIntervalMs = 2500;
    let currentPeers: Record<string, any> | null = null;
    let pollInFlight = false;

    const clearReconnectTimer = () => {
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
    };

    const setPollRate = (intervalMs: number) => {
      if (pollTimer && pollIntervalMs === intervalMs) return;
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      pollIntervalMs = intervalMs;
      pollTimer = setInterval(() => {
        pollPeers();
      }, intervalMs);
    };

    const emitSnapshot = (next: Record<string, any> | null) => {
      currentPeers = next;
      if (!closed) {
        handlers.onPeersSnapshot(next ? { ...next } : null);
      }
    };

    const applyPatchAtPath = (path: string, data: any) => {
      const cleanPath = (path || '/').replace(/\/+$/, '') || '/';
      if (cleanPath === '/') {
        emitSnapshot(data && typeof data === 'object' ? data : null);
        return;
      }
      const parts = cleanPath.split('/').filter(Boolean);
      const next: Record<string, any> = currentPeers ? JSON.parse(JSON.stringify(currentPeers)) : {};
      let cursor: Record<string, any> = next;
      for (let i = 0; i < parts.length - 1; i++) {
        const key = parts[i];
        if (!cursor[key] || typeof cursor[key] !== 'object') {
          cursor[key] = {};
        }
        cursor = cursor[key];
      }
      const leaf = parts[parts.length - 1];
      if (data === null || data === undefined) {
        delete cursor[leaf];
      } else {
        cursor[leaf] = data;
      }
      emitSnapshot(Object.keys(next).length > 0 ? next : null);
    };

    const mergePatchAtPath = (path: string, data: any) => {
      if (!data || typeof data !== 'object') return;
      const cleanPath = (path || '/').replace(/\/+$/, '') || '/';
      const next: Record<string, any> = currentPeers ? JSON.parse(JSON.stringify(currentPeers)) : {};
      const parts = cleanPath === '/' ? [] : cleanPath.split('/').filter(Boolean);
      let cursor: Record<string, any> = next;
      for (const key of parts) {
        if (!cursor[key] || typeof cursor[key] !== 'object') {
          cursor[key] = {};
        }
        cursor = cursor[key];
      }
      Object.entries(data).forEach(([k, v]) => {
        if (v === null || v === undefined) {
          delete cursor[k];
        } else if (k.includes('/')) {
          // Firebase multi-location patch key
          const subParts = k.split('/').filter(Boolean);
          let subCursor = cursor;
          for (let i = 0; i < subParts.length - 1; i++) {
            if (!subCursor[subParts[i]] || typeof subCursor[subParts[i]] !== 'object') {
              subCursor[subParts[i]] = {};
            }
            subCursor = subCursor[subParts[i]];
          }
          subCursor[subParts[subParts.length - 1]] = v;
        } else {
          cursor[k] = v;
        }
      });
      emitSnapshot(Object.keys(next).length > 0 ? next : null);
    };

    const pollPeers = async () => {
      if (closed || pollInFlight) return;
      pollInFlight = true;
      try {
        const peers = await this.getPeers(sessionId);
        if (!closed) {
          emitSnapshot(peers && typeof peers === 'object' ? peers : null);
        }
      } catch (err: any) {
        if (closed) return;
        if (err instanceof SignalingError && err.code === 'auth_error') {
          stopAll();
          handlers.onStateChange?.('error');
          handlers.onError(err);
        }
      } finally {
        pollInFlight = false;
      }
    };

    const stopAll = () => {
      closed = true;
      clearReconnectTimer();
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      if (es) {
        try {
          es.close();
        } catch {
          // ignore
        }
        es = null;
      }
    };

    const scheduleSseReconnect = () => {
      if (closed || reconnectTimer || !this.EventSourceImpl) return;
      const delay = sseBackoffMs;
      sseBackoffMs = Math.min(sseBackoffMs * 2, 15000);
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        if (!closed) {
          openSse();
        }
      }, delay);
    };

    const openSse = async () => {
      if (closed) return;
      if (!this.EventSourceImpl) {
        handlers.onStateChange?.('polling');
        setPollRate(2500);
        pollPeers();
        return;
      }

      if (es) {
        try {
          es.close();
        } catch {
          // ignore
        }
        es = null;
      }

      let token: string | null = null;
      if (this.bearerToken) {
        token = this.bearerToken;
      } else if (this.auth.hasApiKey()) {
        try {
          token = await this.auth.getToken(false);
        } catch (err: any) {
          if (closed) return;
          const sigErr =
            err instanceof SignalingError
              ? err
              : new SignalingError('auth_error', err?.message || 'Auth failed.');
          stopAll();
          handlers.onStateChange?.('error');
          handlers.onError(sigErr);
          return;
        }
      }
      if (closed) return;

      const url = this.buildUrl(`/sessions/${sessionId}/peers.json`, token);
      try {
        es = new this.EventSourceImpl(url);
      } catch {
        sseOpen = false;
        handlers.onStateChange?.('polling');
        setPollRate(2500);
        pollPeers();
        scheduleSseReconnect();
        return;
      }

      es.onopen = () => {
        if (closed) return;
        sseOpen = true;
        sseBackoffMs = 2000;
        handlers.onStateChange?.('sse');
        // Safety-net slow polling while SSE is open
        setPollRate(10000);
      };

      es.addEventListener('put', (e: any) => {
        if (closed) return;
        try {
          const payload = JSON.parse(e.data);
          if (!payload) return;
          applyPatchAtPath(payload.path, payload.data);
        } catch {
          // ignore malformed SSE chunk
        }
      });

      es.addEventListener('patch', (e: any) => {
        if (closed) return;
        try {
          const payload = JSON.parse(e.data);
          if (!payload) return;
          mergePatchAtPath(payload.path, payload.data);
        } catch {
          // ignore malformed SSE chunk
        }
      });

      es.onerror = async () => {
        if (closed) return;
        sseOpen = false;
        if (es) {
          try {
            es.close();
          } catch {
            // ignore
          }
          es = null;
        }
        handlers.onStateChange?.('reconnecting');
        setPollRate(2500);

        // Probe the session with fetch so auth errors (401/403) and deletions stop blind retries immediately
        try {
          const session = await this.getSession(sessionId);
          if (closed) return;
          if (session === null) {
            stopAll();
            handlers.onSessionDeleted?.();
            return;
          }
          handlers.onStateChange?.('polling');
          scheduleSseReconnect();
        } catch (err: any) {
          if (closed) return;
          if (err instanceof SignalingError && err.code === 'auth_error') {
            stopAll();
            handlers.onStateChange?.('error');
            handlers.onError(err);
            return;
          }
          handlers.onStateChange?.('polling');
          scheduleSseReconnect();
        }
      };
    };

    // Start fast polling immediately if SSE takes a moment, then upgrade to slow polling once SSE opens
    setPollRate(2500);
    pollPeers();
    openSse();

    return stopAll;
  }
}
