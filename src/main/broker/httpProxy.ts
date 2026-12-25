import * as http from 'http';
import * as https from 'https';
import {
  analyzeIntentDeterministically,
  inspectBrokerPayload,
  sanitizeAdvisoryIntentSummary,
  type IntentAnalysisInput,
} from '../core/ai/intentAnalyzer';
import type { BrokerIntentSummary } from '../core/ai/types';
import type { CallerAttribution, GatekeeperPromptResponse } from '../gatekeeper/types';
import {
  defaultCreateScrubber,
  defaultIsHostAllowed,
  defaultNormalizeHeaderTemplate,
  defaultParseHandle,
  defaultValidateQueryParamName,
} from './httpProxyDefaults';
import type {
  BrokerHttpRequestInput,
  BrokerHttpResponseResult,
  BrokerInjectMode,
  BrokerLease,
  CanonicalBrokerPolicy,
  ParsedOpaqueHandle,
  SecretScrubberLike,
} from './types';

export const ALLOWED_HTTP_METHODS = new Set([
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
]);

export const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
export const DEFAULT_MAX_REDIRECTS = 5;
export const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MB
export const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_TIMEOUT_MS = 120_000;
const MAX_LEASE_TTL_SECONDS = 86_400;

const CRLF_OR_NUL_RE = /[\r\n\0]/;
const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const STRIPPED_CALLER_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'transfer-encoding',
  'keep-alive',
  'upgrade',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
]);

export interface BrokerHttpAuditEvent {
  eventType: 'broker_request' | 'broker_lease' | 'policy_deny';
  decision: 'approved' | 'approved_once' | 'denied' | 'timeout' | 'error';
  caller: CallerAttribution;
  targetHandle: string;
  touchVerified: boolean;
  metadata?: Record<string, string | number | boolean>;
}

export interface BrokerConsentRequest {
  caller: CallerAttribution;
  handle: string;
  destinationHost: string;
  allowedHosts: string[];
  injectMode: 'http_header' | 'http_query';
  requestedTtlSeconds: number;
  requireTouch: boolean;
  method: string;
  url: string;
  /** Strictly advisory intent summary; never auto-approves or relaxes BrokerPolicy. */
  intentSummary?: BrokerIntentSummary;
}

export interface BrokerHttpProxyDeps {
  loadPolicy: (
    vaultId: string,
    entryId: string,
    caller: CallerAttribution
  ) => Promise<CanonicalBrokerPolicy | null>;
  resolveSecret: (
    vaultId: string,
    entryId: string,
    caller: CallerAttribution
  ) => Promise<string>;
  requestConsent: (request: BrokerConsentRequest) => Promise<GatekeeperPromptResponse>;
  recordAudit: (event: BrokerHttpAuditEvent) => void | Promise<void>;

  // Optional PR #26 lease hooks
  findLease?: (
    caller: CallerAttribution,
    handle: string,
    scope: string
  ) => Promise<BrokerLease | null> | BrokerLease | null;
  grantLease?: (lease: {
    caller: CallerAttribution;
    handle: string;
    scope: string;
    injectMode: BrokerInjectMode;
    ttlSeconds: number;
    touchVerified: boolean;
    oneShot?: boolean;
  }) => Promise<BrokerLease | void> | BrokerLease | void;

  // Optional PR #26 helper overrides
  parseHandle?: (raw: string) => ParsedOpaqueHandle;
  isHostAllowed?: (hostname: string, allowedHosts: string[]) => boolean;
  createScrubber?: (secrets: string[]) => SecretScrubberLike;
  normalizeHeaderTemplate?: (template?: string) => { name: string; valueTemplate: string };

  // Optional RFC 0002 M10 advisory intent analyzer (never skips consent or widens policy)
  analyzeIntent?: (
    input: IntentAnalysisInput
  ) => Promise<BrokerIntentSummary | undefined> | BrokerIntentSummary | undefined;

  // Safety / transport options
  allowInsecureLoopbackForDev?: boolean;
  maxRedirects?: number;
  maxResponseBytes?: number;
  defaultTimeoutMs?: number;
}

interface RawHttpExchangeResult {
  statusCode: number;
  statusMessage: string;
  headers: http.IncomingHttpHeaders;
  body: string;
  isRedirect: boolean;
  redirectLocation?: string;
}

class ResponseTooLargeError extends Error {
  constructor(limitBytes: number) {
    super(`Response body exceeded maximum allowed size of ${limitBytes} bytes.`);
    this.name = 'ResponseTooLargeError';
  }
}

function isLoopbackHostname(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

function sanitizeUrlForLog(parsed: URL): string {
  // Never include userinfo, query params, or fragments in audit/consent URLs.
  return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
}

function safeRecordAudit(
  recordAudit: BrokerHttpProxyDeps['recordAudit'],
  event: BrokerHttpAuditEvent
): void {
  try {
    const maybePromise = recordAudit(event);
    if (maybePromise && typeof (maybePromise as Promise<void>).catch === 'function') {
      (maybePromise as Promise<void>).catch(() => {
        // Do not fail the proxy response if an async audit hook rejects.
      });
    }
  } catch {
    // Do not leak internal audit hook exceptions or abort cleanup.
  }
}

function validateAndParseTargetUrl(
  rawUrl: string,
  allowInsecureLoopbackForDev: boolean,
  previousProtocol?: string
): { url?: URL; error?: string; reason?: string } {
  if (typeof rawUrl !== 'string' || rawUrl.trim().length === 0) {
    return { error: 'Request URL is required.', reason: 'invalid_url' };
  }
  if (CRLF_OR_NUL_RE.test(rawUrl)) {
    return { error: 'Request URL must not contain CR, LF, or NUL characters.', reason: 'crlf_injection' };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { error: 'Request URL is invalid.', reason: 'invalid_url' };
  }

  if (parsed.username !== '' || parsed.password !== '') {
    return { error: 'Request URL must not contain embedded userinfo credentials.', reason: 'url_userinfo_rejected' };
  }

  if (previousProtocol === 'https:' && parsed.protocol === 'http:') {
    return { error: 'HTTPS-to-HTTP redirect downgrade is blocked.', reason: 'protocol_downgrade_blocked' };
  }

  if (parsed.protocol === 'https:') {
    return { url: parsed };
  }

  if (parsed.protocol === 'http:' && allowInsecureLoopbackForDev && isLoopbackHostname(parsed.hostname)) {
    return { url: parsed };
  }

  return {
    error: `Insecure protocol '${parsed.protocol}' is not allowed; HTTPS is required.`,
    reason: 'insecure_protocol',
  };
}

function sanitizeCallerHeaders(
  rawHeaders: Record<string, string> | undefined,
  injectedHeaderName?: string
): { headers?: Record<string, string>; error?: string; reason?: string } {
  const sanitized: Record<string, string> = {};
  if (!rawHeaders) {
    return { headers: sanitized };
  }
  if (typeof rawHeaders !== 'object' || Array.isArray(rawHeaders)) {
    return { error: 'Request headers must be a key-value object.', reason: 'invalid_headers' };
  }

  const injectedLower = injectedHeaderName?.toLowerCase();

  for (const [name, value] of Object.entries(rawHeaders)) {
    if (typeof name !== 'string' || typeof value !== 'string') {
      return { error: 'Request header names and values must be strings.', reason: 'invalid_headers' };
    }
    if (CRLF_OR_NUL_RE.test(name) || CRLF_OR_NUL_RE.test(value)) {
      return {
        error: 'Header injection rejected: header name or value contains CR, LF, or NUL.',
        reason: 'crlf_injection',
      };
    }
    if (!HEADER_NAME_RE.test(name)) {
      return { error: `Invalid HTTP header name: ${name}`, reason: 'invalid_headers' };
    }
    const lower = name.toLowerCase();
    if (STRIPPED_CALLER_HEADERS.has(lower)) {
      continue;
    }
    if (injectedLower && lower === injectedLower) {
      // Never let caller headers shadow or conflict with the broker-injected credential header.
      continue;
    }
    sanitized[name] = value;
  }

  return { headers: sanitized };
}

function clampTimeoutMs(requested: number | undefined, fallback: number): number {
  const raw = typeof requested === 'number' && Number.isFinite(requested) && requested > 0 ? requested : fallback;
  return Math.min(Math.max(Math.floor(raw), 100), MAX_TIMEOUT_MS);
}

function performSingleHttpRequest(params: {
  url: URL;
  method: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
  maxResponseBytes: number;
}): Promise<RawHttpExchangeResult> {
  const { url, method, headers, body, timeoutMs, maxResponseBytes } = params;
  const transport = url.protocol === 'https:' ? https : http;

  const requestHeaders: Record<string, string> = { ...headers };
  const bodyBuf = body !== undefined && body.length > 0 ? Buffer.from(body, 'utf8') : undefined;
  if (bodyBuf && method !== 'GET' && method !== 'HEAD') {
    requestHeaders['content-length'] = String(bodyBuf.byteLength);
  }

  return new Promise<RawHttpExchangeResult>((resolve, reject) => {
    let settled = false;
    const finishResolve = (result: RawHttpExchangeResult) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    const finishReject = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = transport.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port ? Number(url.port) : undefined,
        path: `${url.pathname}${url.search}`,
        method,
        headers: requestHeaders,
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        const statusMessage = res.statusMessage ?? '';
        const locationHeader = res.headers.location;
        const redirectLocation = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;

        if (REDIRECT_STATUS_CODES.has(statusCode) && typeof redirectLocation === 'string') {
          // Immediately drain redirect response without buffering its body.
          res.resume();
          finishResolve({
            statusCode,
            statusMessage,
            headers: res.headers,
            body: '',
            isRedirect: true,
            redirectLocation,
          });
          return;
        }

        const chunks: Buffer[] = [];
        let receivedBytes = 0;

        res.on('data', (chunk: Buffer | string) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          receivedBytes += buf.byteLength;
          if (receivedBytes > maxResponseBytes) {
            res.destroy();
            req.destroy();
            finishReject(new ResponseTooLargeError(maxResponseBytes));
            return;
          }
          chunks.push(buf);
        });

        res.on('end', () => {
          const bodyStr = chunks.length > 0 ? Buffer.concat(chunks).toString('utf8') : '';
          for (const buf of chunks) {
            buf.fill(0);
          }
          finishResolve({
            statusCode,
            statusMessage,
            headers: res.headers,
            body: bodyStr,
            isRedirect: false,
          });
        });

        res.on('error', (err) => {
          finishReject(err instanceof Error ? err : new Error(String(err)));
        });
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`HTTP request timed out after ${timeoutMs}ms.`));
    });

    req.on('error', (err) => {
      finishReject(err instanceof Error ? err : new Error(String(err)));
    });

    if (bodyBuf && method !== 'GET' && method !== 'HEAD') {
      req.write(bodyBuf);
    }
    req.end();
  });
}

function makeDeniedResult(
  destinationHost: string,
  error: string,
  status = 0,
  statusText = 'Forbidden'
): BrokerHttpResponseResult {
  return {
    ok: false,
    status,
    statusText,
    headers: {},
    body: '',
    scrubbedCount: 0,
    destinationHost,
    error,
  };
}

export async function executeBrokeredHttpRequest(
  request: BrokerHttpRequestInput,
  caller: CallerAttribution,
  deps: BrokerHttpProxyDeps
): Promise<BrokerHttpResponseResult> {
  const parseHandle = deps.parseHandle ?? defaultParseHandle;
  const isHostAllowed = deps.isHostAllowed ?? defaultIsHostAllowed;
  const createScrubber = deps.createScrubber ?? defaultCreateScrubber;
  const normalizeHeaderTemplate = deps.normalizeHeaderTemplate ?? defaultNormalizeHeaderTemplate;
  const allowInsecureLoopbackForDev = Boolean(deps.allowInsecureLoopbackForDev);
  const maxRedirects = deps.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const maxResponseBytes = deps.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const timeoutMs = clampTimeoutMs(request?.timeoutMs, deps.defaultTimeoutMs ?? DEFAULT_TIMEOUT_MS);

  const safeRawHandle = typeof request?.handle === 'string' ? request.handle : 'unknown';

  // 1. Parse & validate canonical void:// handle
  let parsedHandle: ParsedOpaqueHandle;
  try {
    parsedHandle = parseHandle(request?.handle);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Invalid opaque handle.';
    safeRecordAudit(deps.recordAudit, {
      eventType: 'policy_deny',
      decision: 'denied',
      caller,
      targetHandle: safeRawHandle,
      touchVerified: false,
      metadata: { reason: 'invalid_handle' },
    });
    return makeDeniedResult('', message, 0, 'Bad Request');
  }

  // Load effective policy (default-deny)
  let policy: CanonicalBrokerPolicy | null;
  try {
    policy = await deps.loadPolicy(parsedHandle.vaultId, parsedHandle.entryId, caller);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to load broker policy.';
    safeRecordAudit(deps.recordAudit, {
      eventType: 'policy_deny',
      decision: 'error',
      caller,
      targetHandle: parsedHandle.canonical,
      touchVerified: false,
      metadata: { reason: 'policy_load_error' },
    });
    return makeDeniedResult('', message, 0, 'Policy Error');
  }

  if (!policy || policy.brokerable !== true) {
    safeRecordAudit(deps.recordAudit, {
      eventType: 'policy_deny',
      decision: 'denied',
      caller,
      targetHandle: parsedHandle.canonical,
      touchVerified: false,
      metadata: { reason: 'not_brokerable' },
    });
    return makeDeniedResult('', 'Credential is not brokerable by policy.', 0, 'Forbidden');
  }

  // 2. Validate HTTP method allowlist and destination URL strictly
  const method = typeof request.method === 'string' ? request.method.trim().toUpperCase() : '';
  if (!method || CRLF_OR_NUL_RE.test(method) || !ALLOWED_HTTP_METHODS.has(method)) {
    safeRecordAudit(deps.recordAudit, {
      eventType: 'policy_deny',
      decision: 'denied',
      caller,
      targetHandle: parsedHandle.canonical,
      touchVerified: false,
      metadata: { reason: 'invalid_method', method: method.replace(CRLF_OR_NUL_RE, '') || 'empty' },
    });
    return makeDeniedResult('', `HTTP method '${method || 'empty'}' is not allowed.`, 0, 'Method Not Allowed');
  }

  const urlCheck = validateAndParseTargetUrl(request.url, allowInsecureLoopbackForDev);
  if (!urlCheck.url) {
    safeRecordAudit(deps.recordAudit, {
      eventType: 'policy_deny',
      decision: 'denied',
      caller,
      targetHandle: parsedHandle.canonical,
      touchVerified: false,
      metadata: { reason: urlCheck.reason ?? 'invalid_url', method },
    });
    return makeDeniedResult('', urlCheck.error ?? 'Invalid destination URL.', 0, 'Bad Request');
  }

  const initialUrl = urlCheck.url;
  const destinationHost = initialUrl.hostname.toLowerCase();

  // 3. Validate destination hostname against policy.allowed_hosts BEFORE checking leases or decrypting!
  if (!Array.isArray(policy.allowed_hosts) || !isHostAllowed(destinationHost, policy.allowed_hosts)) {
    safeRecordAudit(deps.recordAudit, {
      eventType: 'policy_deny',
      decision: 'denied',
      caller,
      targetHandle: parsedHandle.canonical,
      touchVerified: false,
      metadata: { reason: 'host_not_allowed', destinationHost, method },
    });
    return makeDeniedResult(
      destinationHost,
      `Destination host '${destinationHost}' is not in the credential's allowed_hosts policy.`,
      0,
      'Forbidden'
    );
  }

  // 4. Validate inject_mode is 'http_header' or 'http_query' and validate template/headers before consent/decryption
  if (policy.inject_mode !== 'http_header' && policy.inject_mode !== 'http_query') {
    safeRecordAudit(deps.recordAudit, {
      eventType: 'policy_deny',
      decision: 'denied',
      caller,
      targetHandle: parsedHandle.canonical,
      touchVerified: false,
      metadata: { reason: 'invalid_inject_mode', destinationHost, method, injectMode: String(policy.inject_mode) },
    });
    return makeDeniedResult(
      destinationHost,
      `Credential inject_mode '${String(policy.inject_mode)}' is not permitted for the HTTP proxy.`,
      0,
      'Forbidden'
    );
  }

  let parsedHeaderTemplate: { name: string; valueTemplate: string } | undefined;
  let queryParamName: string | undefined;
  try {
    if (policy.inject_mode === 'http_header') {
      parsedHeaderTemplate = normalizeHeaderTemplate(policy.header_template);
    } else {
      queryParamName = defaultValidateQueryParamName(policy.query_param);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Invalid credential injection policy.';
    safeRecordAudit(deps.recordAudit, {
      eventType: 'policy_deny',
      decision: 'denied',
      caller,
      targetHandle: parsedHandle.canonical,
      touchVerified: false,
      metadata: { reason: 'crlf_injection', destinationHost, method },
    });
    return makeDeniedResult(destinationHost, message, 0, 'Bad Request');
  }

  const callerHeaderCheck = sanitizeCallerHeaders(request.headers, parsedHeaderTemplate?.name);
  if (!callerHeaderCheck.headers) {
    safeRecordAudit(deps.recordAudit, {
      eventType: 'policy_deny',
      decision: 'denied',
      caller,
      targetHandle: parsedHandle.canonical,
      touchVerified: false,
      metadata: { reason: callerHeaderCheck.reason ?? 'invalid_headers', destinationHost, method },
    });
    return makeDeniedResult(destinationHost, callerHeaderCheck.error ?? 'Invalid request headers.', 0, 'Bad Request');
  }

  // 5. Check active lease; if missing or require_touch === true, request Gatekeeper consent
  const scope = `http:${destinationHost}`;
  let touchVerified = false;
  let activeLease: BrokerLease | null = null;

  if (!policy.require_touch && deps.findLease) {
    const found = await deps.findLease(caller, parsedHandle.canonical, scope);
    if (found && found.handle === parsedHandle.canonical && found.expiresAt > Date.now()) {
      activeLease = found;
      touchVerified = Boolean(found.touchVerified);
    }
  }

  if (!activeLease || policy.require_touch) {
    const maxLease = Math.min(Math.max(Math.floor(policy.max_lease_seconds || 0), 0), MAX_LEASE_TTL_SECONDS);
    const requestedTtlSeconds = policy.require_touch ? 0 : maxLease;

    // Build advisory intent summary WITHOUT decrypting the secret.
    const intentInput: IntentAnalysisInput = {
      targetHandle: parsedHandle.canonical,
      method,
      url: sanitizeUrlForLog(initialUrl),
      destinationHost,
      allowedHosts: [...policy.allowed_hosts],
      injectMode: policy.inject_mode,
      headers: callerHeaderCheck.headers,
      body: request.body,
      caller,
      requestedTtlSeconds,
      requireTouch: Boolean(policy.require_touch),
      currentPolicy: {
        brokerable: policy.brokerable,
        allow_raw_read: policy.allow_raw_read,
        require_touch: policy.require_touch,
        max_lease_seconds: policy.max_lease_seconds,
        allowed_hosts: [...policy.allowed_hosts],
      },
    };
    const baselineIntent = analyzeIntentDeterministically(intentInput);
    let intentSummary: BrokerIntentSummary = baselineIntent;
    if (deps.analyzeIntent) {
      try {
        const candidate = await deps.analyzeIntent(intentInput);
        if (candidate) {
          intentSummary = sanitizeAdvisoryIntentSummary(
            candidate,
            baselineIntent,
            intentInput.currentPolicy
          );
        }
      } catch {
        // Advisory AI failures must never block or bypass Gatekeeper consent.
        intentSummary = baselineIntent;
      }
    }

    let consent: GatekeeperPromptResponse;
    try {
      consent = await deps.requestConsent({
        caller,
        handle: parsedHandle.canonical,
        destinationHost,
        allowedHosts: [...policy.allowed_hosts],
        injectMode: policy.inject_mode,
        requestedTtlSeconds,
        requireTouch: Boolean(policy.require_touch),
        method,
        url: sanitizeUrlForLog(initialUrl),
        intentSummary,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Consent prompt failed.';
      safeRecordAudit(deps.recordAudit, {
        eventType: 'policy_deny',
        decision: 'error',
        caller,
        targetHandle: parsedHandle.canonical,
        touchVerified: false,
        metadata: { reason: 'consent_error', destinationHost, method },
      });
      return makeDeniedResult(destinationHost, message, 0, 'Forbidden');
    }

    const approvedDecision =
      consent?.ok === true &&
      (consent.decision === 'approved' ||
        consent.decision === 'approved_once' ||
        consent.decision === 'approved_ttl');

    if (!approvedDecision) {
      const auditDecision =
        consent?.decision === 'timeout'
          ? 'timeout'
          : consent?.decision === 'error'
            ? 'error'
            : 'denied';
      safeRecordAudit(deps.recordAudit, {
        eventType: 'policy_deny',
        decision: auditDecision,
        caller,
        targetHandle: parsedHandle.canonical,
        touchVerified: false,
        metadata: { reason: `consent_${consent?.decision ?? 'denied'}`, destinationHost, method },
      });
      return makeDeniedResult(
        destinationHost,
        consent?.errorMessage || `Gatekeeper consent ${consent?.decision ?? 'denied'}.`,
        0,
        'Forbidden'
      );
    }

    touchVerified = Boolean(consent.touchVerified);

    if (consent.decision === 'approved_ttl' && !policy.require_touch && maxLease > 0 && deps.grantLease) {
      const requestedGrant =
        typeof consent.leaseTtlSeconds === 'number' && Number.isFinite(consent.leaseTtlSeconds)
          ? Math.floor(consent.leaseTtlSeconds)
          : maxLease;
      const ttlSeconds = Math.min(Math.max(requestedGrant, 0), maxLease);
      if (ttlSeconds > 0) {
        await deps.grantLease({
          caller,
          handle: parsedHandle.canonical,
          scope,
          injectMode: policy.inject_mode,
          ttlSeconds,
          touchVerified,
        });
        safeRecordAudit(deps.recordAudit, {
          eventType: 'broker_lease',
          decision: 'approved',
          caller,
          targetHandle: parsedHandle.canonical,
          touchVerified,
          metadata: { destinationHost, scope, ttlSeconds },
        });
      }
    }
  }

  // 6. Decrypt secret in main-process RAM only & copy into temporary Buffer for zeroization
  let secretBuf: Buffer | null = null;
  let scrubber: SecretScrubberLike | null = null;

  try {
    let rawSecret = await deps.resolveSecret(parsedHandle.vaultId, parsedHandle.entryId, caller);
    if (typeof rawSecret !== 'string') {
      rawSecret = '';
      safeRecordAudit(deps.recordAudit, {
        eventType: 'broker_request',
        decision: 'error',
        caller,
        targetHandle: parsedHandle.canonical,
        touchVerified,
        metadata: { destinationHost, method, reason: 'invalid_secret_value' },
      });
      return makeDeniedResult(destinationHost, 'Resolved secret value is invalid.', 0, 'Internal Error');
    }

    secretBuf = Buffer.from(rawSecret, 'utf8');
    rawSecret = '';

    const secretText = secretBuf.toString('utf8');
    scrubber = createScrubber([secretText]);

    const outgoingHeaders: Record<string, string> = { ...callerHeaderCheck.headers };
    const startUrl = new URL(initialUrl.toString());

    if (policy.inject_mode === 'http_header' && parsedHeaderTemplate) {
      const injectedValue = parsedHeaderTemplate.valueTemplate.replace('{{secret}}', secretText);
      if (CRLF_OR_NUL_RE.test(parsedHeaderTemplate.name) || CRLF_OR_NUL_RE.test(injectedValue)) {
        safeRecordAudit(deps.recordAudit, {
          eventType: 'policy_deny',
          decision: 'denied',
          caller,
          targetHandle: parsedHandle.canonical,
          touchVerified,
          metadata: { destinationHost, method, reason: 'crlf_injection' },
        });
        return makeDeniedResult(
          destinationHost,
          'Header injection rejected: injected header value contains CR, LF, or NUL.',
          0,
          'Bad Request'
        );
      }
      outgoingHeaders[parsedHeaderTemplate.name] = injectedValue;
    } else if (policy.inject_mode === 'http_query' && queryParamName) {
      startUrl.searchParams.set(queryParamName, secretText);
    }

    // 7. Execute request with manual redirect handling (max hops, allowlist re-check, no downgrade)
    let currentUrl = startUrl;
    let currentMethod = method;
    let currentBody = request.body;
    let currentHeaders = outgoingHeaders;
    let redirectCount = 0;

    while (true) {
      const currentHost = currentUrl.hostname.toLowerCase();
      let exchange: RawHttpExchangeResult;
      try {
        exchange = await performSingleHttpRequest({
          url: currentUrl,
          method: currentMethod,
          headers: currentHeaders,
          body: currentBody,
          timeoutMs,
          maxResponseBytes,
        });
      } catch (err) {
        const rawMessage = err instanceof Error ? err.message : String(err);
        const scrubbedErr = scrubber.scrubString(rawMessage);
        const reason = err instanceof ResponseTooLargeError ? 'response_too_large' : 'network_error';
        safeRecordAudit(deps.recordAudit, {
          eventType: 'broker_request',
          decision: 'error',
          caller,
          targetHandle: parsedHandle.canonical,
          touchVerified,
          metadata: {
            destinationHost: currentHost,
            method: currentMethod,
            redirectCount,
            scrubbedCount: scrubbedErr.replacements,
            reason,
          },
        });
        return {
          ok: false,
          status: 0,
          statusText: err instanceof ResponseTooLargeError ? 'Payload Too Large' : 'Request Failed',
          headers: {},
          body: '',
          scrubbedCount: scrubbedErr.replacements,
          destinationHost: currentHost,
          error: scrubbedErr.text,
        };
      }

      if (exchange.isRedirect && exchange.redirectLocation !== undefined) {
        const scrubbedRedirectHeaders = scrubber.scrubHeaders(exchange.headers);
        const scrubbedRedirectStatus = scrubber.scrubString(exchange.statusMessage);
        const redirectScrubCount =
          scrubbedRedirectHeaders.replacements + scrubbedRedirectStatus.replacements;

        if (redirectCount >= maxRedirects) {
          safeRecordAudit(deps.recordAudit, {
            eventType: 'broker_request',
            decision: 'error',
            caller,
            targetHandle: parsedHandle.canonical,
            touchVerified,
            metadata: {
              destinationHost: currentHost,
              method: currentMethod,
              status: exchange.statusCode,
              redirectCount,
              scrubbedCount: redirectScrubCount,
              reason: 'too_many_redirects',
            },
          });
          return {
            ok: false,
            status: exchange.statusCode,
            statusText: scrubbedRedirectStatus.text,
            headers: scrubbedRedirectHeaders.headers,
            body: '',
            scrubbedCount: redirectScrubCount,
            destinationHost: currentHost,
            error: `Exceeded maximum redirect limit (${maxRedirects}).`,
          };
        }

        let resolvedRedirect: string;
        try {
          resolvedRedirect = new URL(exchange.redirectLocation, currentUrl).toString();
        } catch {
          safeRecordAudit(deps.recordAudit, {
            eventType: 'broker_request',
            decision: 'error',
            caller,
            targetHandle: parsedHandle.canonical,
            touchVerified,
            metadata: {
              destinationHost: currentHost,
              method: currentMethod,
              status: exchange.statusCode,
              redirectCount,
              scrubbedCount: redirectScrubCount,
              reason: 'invalid_redirect_location',
            },
          });
          return {
            ok: false,
            status: exchange.statusCode,
            statusText: scrubbedRedirectStatus.text,
            headers: scrubbedRedirectHeaders.headers,
            body: '',
            scrubbedCount: redirectScrubCount,
            destinationHost: currentHost,
            error: 'Redirect response contained an invalid Location header.',
          };
        }

        const nextUrlCheck = validateAndParseTargetUrl(
          resolvedRedirect,
          allowInsecureLoopbackForDev,
          currentUrl.protocol
        );
        if (!nextUrlCheck.url) {
          safeRecordAudit(deps.recordAudit, {
            eventType: 'policy_deny',
            decision: 'denied',
            caller,
            targetHandle: parsedHandle.canonical,
            touchVerified,
            metadata: {
              destinationHost: currentHost,
              method: currentMethod,
              status: exchange.statusCode,
              redirectCount,
              scrubbedCount: redirectScrubCount,
              reason: nextUrlCheck.reason ?? 'redirect_blocked',
            },
          });
          return {
            ok: false,
            status: exchange.statusCode,
            statusText: scrubbedRedirectStatus.text,
            headers: scrubbedRedirectHeaders.headers,
            body: '',
            scrubbedCount: redirectScrubCount,
            destinationHost: currentHost,
            error: nextUrlCheck.error ?? 'Redirect blocked by security policy.',
          };
        }

        const nextHost = nextUrlCheck.url.hostname.toLowerCase();
        if (!isHostAllowed(nextHost, policy.allowed_hosts)) {
          safeRecordAudit(deps.recordAudit, {
            eventType: 'policy_deny',
            decision: 'denied',
            caller,
            targetHandle: parsedHandle.canonical,
            touchVerified,
            metadata: {
              destinationHost: currentHost,
              redirectHost: nextHost,
              method: currentMethod,
              status: exchange.statusCode,
              redirectCount,
              scrubbedCount: redirectScrubCount,
              reason: 'redirect_host_not_allowed',
            },
          });
          return {
            ok: false,
            status: exchange.statusCode,
            statusText: scrubbedRedirectStatus.text,
            headers: scrubbedRedirectHeaders.headers,
            body: '',
            scrubbedCount: redirectScrubCount,
            destinationHost: currentHost,
            error: `Redirect to non-allowlisted host '${nextHost}' was blocked without forwarding credentials.`,
          };
        }

        // Redirect target passed protocol and allowlist checks.
        redirectCount += 1;
        if (
          exchange.statusCode === 303 ||
          ((exchange.statusCode === 301 || exchange.statusCode === 302) && currentMethod === 'POST')
        ) {
          currentMethod = 'GET';
          currentBody = undefined;
          const nextHeaders: Record<string, string> = {};
          for (const [k, v] of Object.entries(currentHeaders)) {
            if (k.toLowerCase() === 'content-type' || k.toLowerCase() === 'content-length') {
              continue;
            }
            nextHeaders[k] = v;
          }
          currentHeaders = nextHeaders;
        }

        if (policy.inject_mode === 'http_query' && queryParamName) {
          nextUrlCheck.url.searchParams.set(queryParamName, secretText);
        }
        currentUrl = nextUrlCheck.url;
        continue;
      }

      // 8. Inspect caller request + raw response for prompt injection & obfuscated exfiltration
      //    (never inspects broker-injected auth headers to avoid false positives; never stores secret text).
      const payloadInspection = inspectBrokerPayload({
        url: request.url,
        headers: callerHeaderCheck.headers,
        body: request.body,
        responseHeaders: exchange.headers,
        responseBody: exchange.body,
        activeSecrets: [secretText],
      });
      const securitySignals = payloadInspection.signals;
      const responseIntentSummary =
        securitySignals.length > 0
          ? analyzeIntentDeterministically({
              targetHandle: parsedHandle.canonical,
              method: currentMethod,
              url: sanitizeUrlForLog(currentUrl),
              destinationHost: currentHost,
              allowedHosts: [...policy.allowed_hosts],
              injectMode: policy.inject_mode,
              headers: callerHeaderCheck.headers,
              body: request.body,
              responseHeaders: exchange.headers,
              responseBody: exchange.body,
              caller,
              activeSecrets: [secretText],
              requireTouch: Boolean(policy.require_touch),
            })
          : undefined;

      // 8b. Scrub ALL response headers, statusText, and response body
      const scrubbedHeaders = scrubber.scrubHeaders(exchange.headers);
      const scrubbedBody = scrubber.scrubString(exchange.body);
      const scrubbedStatusText = scrubber.scrubString(exchange.statusMessage);
      const scrubbedCount =
        scrubbedHeaders.replacements + scrubbedBody.replacements + scrubbedStatusText.replacements;

      // 10. Emit audit log event (never includes secret)
      safeRecordAudit(deps.recordAudit, {
        eventType: 'broker_request',
        decision: activeLease ? 'approved' : 'approved_once',
        caller,
        targetHandle: parsedHandle.canonical,
        touchVerified,
        metadata: {
          destinationHost: currentHost,
          method: currentMethod,
          status: exchange.statusCode,
          touchVerified,
          scrubbedCount,
          redirectCount,
          ...(securitySignals.length > 0
            ? { securitySignals: securitySignals.join(',') }
            : {}),
        },
      });

      return {
        ok: exchange.statusCode >= 200 && exchange.statusCode < 300,
        status: exchange.statusCode,
        statusText: scrubbedStatusText.text,
        headers: scrubbedHeaders.headers,
        body: scrubbedBody.text,
        scrubbedCount,
        destinationHost: currentHost,
        ...(securitySignals.length > 0 ? { securitySignals } : {}),
        ...(responseIntentSummary ? { intentSummary: responseIntentSummary } : {}),
      };
    }
  } catch (err) {
    const rawMessage = err instanceof Error ? err.message : 'Failed to resolve credential.';
    const safeError = scrubber ? scrubber.scrubString(rawMessage).text : rawMessage;
    safeRecordAudit(deps.recordAudit, {
      eventType: 'broker_request',
      decision: 'error',
      caller,
      targetHandle: parsedHandle.canonical,
      touchVerified,
      metadata: { destinationHost, method, reason: 'secret_resolve_error' },
    });
    return makeDeniedResult(destinationHost, safeError, 0, 'Internal Error');
  } finally {
    // 9. Zeroize temporary secret Buffer deterministically
    if (secretBuf) {
      secretBuf.fill(0);
      secretBuf = null;
    }
  }
}
