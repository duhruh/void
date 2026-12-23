import http from 'node:http';
import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const DEFAULT_MAX_BODY_BYTES = 64 * 1024; // 64 KB
const DEFAULT_MAX_SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const DEFAULT_SESSION_TTL_MS = 60 * 60 * 1000; // 1 hour
const DEFAULT_PRUNE_INTERVAL_MS = 60 * 1000; // 1 minute
const DEFAULT_KEEPALIVE_INTERVAL_MS = 15 * 1000; // 15 seconds
const DEFAULT_MAX_SESSIONS = 10_000;

const SESSION_ID_RE = /^[a-zA-Z0-9_-]{8,128}$/;
const SAFE_KEY_RE = /^[a-zA-Z0-9_-]{1,128}$/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function timingSafeEquals(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function cloneJson(value) {
  if (value === undefined || value === null) return null;
  return JSON.parse(JSON.stringify(value));
}

function hasForbiddenObjectKeys(value) {
  if (Array.isArray(value)) {
    return value.some(hasForbiddenObjectKeys);
  }
  if (!isPlainObject(value)) return false;
  for (const [k, v] of Object.entries(value)) {
    if (FORBIDDEN_KEYS.has(k) || hasForbiddenObjectKeys(v)) {
      return true;
    }
  }
  return false;
}

function setCorsHeaders(res, corsOrigin) {
  res.setHeader('Access-Control-Allow-Origin', corsOrigin);
  res.setHeader('Access-Control-Allow-Methods', 'GET, PUT, PATCH, POST, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, Accept');
  res.setHeader('Access-Control-Max-Age', '86400');
}

function sendJson(res, statusCode, data, corsOrigin) {
  setCorsHeaders(res, corsOrigin);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(data === undefined ? null : data));
}

function readJsonBody(req, maxBodyBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let aborted = false;

    req.on('data', (chunk) => {
      if (aborted) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBodyBytes) {
        aborted = true;
        const err = new Error(`Payload exceeds limit of ${maxBodyBytes} bytes.`);
        err.statusCode = 413;
        reject(err);
        req.resume();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (aborted) return;
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve(null);
        return;
      }
      try {
        const parsed = JSON.parse(raw);
        if (hasForbiddenObjectKeys(parsed)) {
          const err = new Error('Forbidden object key in payload.');
          err.statusCode = 400;
          reject(err);
          return;
        }
        resolve(parsed);
      } catch {
        const err = new Error('Invalid JSON payload.');
        err.statusCode = 400;
        reject(err);
      }
    });

    req.on('error', (err) => {
      if (!aborted) {
        aborted = true;
        reject(err);
      }
    });
  });
}

function getAtPath(root, segments) {
  let cursor = root;
  for (const seg of segments) {
    if (!isPlainObject(cursor) || !(seg in cursor)) {
      return undefined;
    }
    cursor = cursor[seg];
  }
  return cursor;
}

function setAtPath(root, segments, value) {
  if (segments.length === 0) return;
  let cursor = root;
  for (let i = 0; i < segments.length - 1; i++) {
    const key = segments[i];
    if (!isPlainObject(cursor[key])) {
      cursor[key] = {};
    }
    cursor = cursor[key];
  }
  const leaf = segments[segments.length - 1];
  if (value === null || value === undefined) {
    delete cursor[leaf];
  } else {
    cursor[leaf] = value;
  }
}

function deleteAtPath(root, segments) {
  if (segments.length === 0) return false;
  const parents = [];
  let cursor = root;
  for (let i = 0; i < segments.length - 1; i++) {
    const key = segments[i];
    if (!isPlainObject(cursor[key])) {
      return false;
    }
    parents.push([cursor, key]);
    cursor = cursor[key];
  }
  const leaf = segments[segments.length - 1];
  if (!isPlainObject(cursor) || !(leaf in cursor)) {
    return false;
  }
  delete cursor[leaf];
  // Match Firebase RTDB semantics: prune empty ancestor objects up to session root.
  for (let i = parents.length - 1; i >= 0; i--) {
    const [parent, key] = parents[i];
    if (isPlainObject(parent[key]) && Object.keys(parent[key]).length === 0) {
      delete parent[key];
    } else {
      break;
    }
  }
  return true;
}

function applyPatchObject(target, patch) {
  if (!isPlainObject(target) || !isPlainObject(patch)) {
    return patch;
  }
  for (const [key, value] of Object.entries(patch)) {
    if (FORBIDDEN_KEYS.has(key)) continue;
    if (key.includes('/')) {
      const parts = key.split('/').filter(Boolean);
      if (parts.some((p) => FORBIDDEN_KEYS.has(p) || !SAFE_KEY_RE.test(p))) continue;
      if (value === null || value === undefined) {
        deleteAtPath(target, parts);
      } else {
        setAtPath(target, parts, cloneJson(value));
      }
    } else if (value === null || value === undefined) {
      delete target[key];
    } else {
      target[key] = cloneJson(value);
    }
  }
  return target;
}

/**
 * Parse a Void Drop signaling REST path into a structured descriptor.
 * Supported routes:
 * - /sessions/:id.json
 * - /sessions/:id/metadata.json
 * - /sessions/:id/peers.json
 * - /sessions/:id/peers/:peerId.json
 * - /sessions/:id/peers/:peerId/offer.json
 * - /sessions/:id/peers/:peerId/answer.json
 * - /sessions/:id/peers/:peerId/candidates/:role.json
 * - /sessions/:id/peers/:peerId/candidates/:role/:candId.json
 */
function parseSignalingRoute(pathname) {
  if (!pathname.startsWith('/sessions/')) return null;

  const stripped = pathname.endsWith('.json') ? pathname.slice(0, -5) : pathname;
  const parts = stripped.split('/').filter(Boolean);
  // parts[0] === 'sessions'
  if (parts.length < 2) return null;

  const sessionId = parts[1];
  if (!SESSION_ID_RE.test(sessionId)) {
    return { invalid: true, message: 'Invalid session ID.' };
  }

  const subParts = parts.slice(2);
  if (subParts.length === 0) {
    return { sessionId, scope: 'session', subParts: [] };
  }

  const head = subParts[0];
  if (head === 'metadata') {
    if (subParts.length > 1) return null;
    return { sessionId, scope: 'metadata', subParts };
  }

  if (head === 'peers') {
    if (subParts.length === 1) {
      return { sessionId, scope: 'peers', subParts };
    }
    const peerId = subParts[1];
    if (!SAFE_KEY_RE.test(peerId)) {
      return { invalid: true, message: 'Invalid peer ID.' };
    }
    if (subParts.length === 2) {
      return { sessionId, scope: 'peer', peerId, subParts };
    }
    const field = subParts[2];
    if ((field === 'offer' || field === 'answer') && subParts.length === 3) {
      return { sessionId, scope: field, peerId, subParts };
    }
    if (field === 'candidates' && subParts.length >= 4) {
      const role = subParts[3];
      if (role !== 'sender' && role !== 'receiver') {
        return { invalid: true, message: 'Invalid candidate role.' };
      }
      if (subParts.length === 4) {
        return { sessionId, scope: 'candidates', peerId, role, subParts };
      }
      if (subParts.length === 5) {
        const candId = subParts[4];
        if (!SAFE_KEY_RE.test(candId)) {
          return { invalid: true, message: 'Invalid candidate ID.' };
        }
        return { sessionId, scope: 'candidate', peerId, role, candId, subParts };
      }
    }
  }

  return null;
}

/**
 * Create a zero-dependency, strictly in-memory Void Drop signaling relay server
 * implementing the Firebase RTDB REST + SSE subset used by `SignalingClient`.
 *
 * @param {object} [options]
 * @param {string} [options.apiKey] Optional shared API key (Bearer header or `?auth=`).
 * @param {number} [options.maxBodyBytes] Max request body size in bytes (default: 65536).
 * @param {number} [options.maxSessionTtlMs] Max session TTL in ms (default: 86400000 / 24h).
 * @param {number} [options.defaultSessionTtlMs] Default TTL when omitted (default: 3600000 / 1h).
 * @param {number} [options.pruneIntervalMs] Expired session pruning interval in ms (default: 60000).
 * @param {number} [options.keepaliveIntervalMs] SSE keep-alive interval in ms (default: 15000).
 * @param {number} [options.maxSessions] Maximum concurrent in-memory sessions (default: 10000).
 * @param {string} [options.corsOrigin] Access-Control-Allow-Origin header (default: '*').
 * @param {() => number} [options.now] Optional clock override returning epoch ms.
 * @returns {http.Server}
 */
export function createSignalingRelayServer(options = {}) {
  const apiKey = String(options.apiKey ?? '').trim();
  const maxBodyBytes = Number(options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES);
  const maxSessionTtlMs = Math.min(
    Number(options.maxSessionTtlMs ?? DEFAULT_MAX_SESSION_TTL_MS),
    DEFAULT_MAX_SESSION_TTL_MS
  );
  const defaultSessionTtlMs = Math.min(
    Number(options.defaultSessionTtlMs ?? DEFAULT_SESSION_TTL_MS),
    maxSessionTtlMs
  );
  const pruneIntervalMs = Number(options.pruneIntervalMs ?? DEFAULT_PRUNE_INTERVAL_MS);
  const keepaliveIntervalMs = Number(options.keepaliveIntervalMs ?? DEFAULT_KEEPALIVE_INTERVAL_MS);
  const maxSessions = Number(options.maxSessions ?? DEFAULT_MAX_SESSIONS);
  const corsOrigin = String(options.corsOrigin ?? '*');
  const now = typeof options.now === 'function' ? options.now : () => Date.now();

  const startedAtMs = now();
  /** @type {Map<string, { data: Record<string, any>, expiresAt: number }>} */
  const sessions = new Map();
  /** @type {Map<string, Set<http.ServerResponse>>} */
  const peerSubscribers = new Map();

  function emitSse(res, event, payload) {
    if (res.writableEnded || res.destroyed) return;
    try {
      res.write(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
    } catch {
      // Ignore write errors on closing sockets
    }
  }

  function broadcastPeersEvent(sessionId, event, relativePath, data) {
    const subs = peerSubscribers.get(sessionId);
    if (!subs || subs.size === 0) return;
    const normalizedPath = relativePath.startsWith('/') ? relativePath : `/${relativePath}`;
    for (const res of subs) {
      emitSse(res, event, { path: normalizedPath, data: data === undefined ? null : data });
    }
  }

  function closeSessionSubscribers(sessionId) {
    const subs = peerSubscribers.get(sessionId);
    if (!subs) return;
    for (const res of subs) {
      emitSse(res, 'put', { path: '/', data: null });
      if (!res.writableEnded && !res.destroyed) {
        res.end();
      }
    }
    peerSubscribers.delete(sessionId);
  }

  function deleteSessionInternal(sessionId) {
    const existed = sessions.delete(sessionId);
    closeSessionSubscribers(sessionId);
    return existed;
  }

  function pruneExpiredSessions() {
    const ts = now();
    let pruned = 0;
    for (const [id, entry] of sessions.entries()) {
      if (ts >= entry.expiresAt) {
        deleteSessionInternal(id);
        pruned += 1;
      }
    }
    return pruned;
  }

  function getActiveSession(sessionId) {
    const entry = sessions.get(sessionId);
    if (!entry) return null;
    if (now() >= entry.expiresAt) {
      deleteSessionInternal(sessionId);
      return null;
    }
    return entry;
  }

  function computeEffectiveExpiresAt(data, ts) {
    const metadata = isPlainObject(data?.metadata) ? data.metadata : null;
    const rawCreatedAt =
      metadata && typeof metadata.createdAt === 'number' && Number.isFinite(metadata.createdAt)
        ? metadata.createdAt
        : ts;
    const rawExpiresAt =
      metadata && typeof metadata.expiresAt === 'number' && Number.isFinite(metadata.expiresAt)
        ? metadata.expiresAt
        : rawCreatedAt + defaultSessionTtlMs;

    const maxAllowed = Math.min(rawCreatedAt + maxSessionTtlMs, ts + maxSessionTtlMs);
    const expiresAt = Math.min(rawExpiresAt, maxAllowed);
    return expiresAt;
  }

  function isAuthorized(req, url) {
    if (!apiKey) return true;
    const authHeader = req.headers.authorization;
    if (typeof authHeader === 'string' && authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim();
      if (token && timingSafeEquals(token, apiKey)) {
        return true;
      }
    }
    const queryAuth = url.searchParams.get('auth');
    if (queryAuth && timingSafeEquals(queryAuth, apiKey)) {
      return true;
    }
    return false;
  }

  function peersRelativePath(subParts) {
    // subParts starts with 'peers'
    const rest = subParts.slice(1);
    return rest.length === 0 ? '/' : `/${rest.join('/')}`;
  }

  const pruneTimer = setInterval(pruneExpiredSessions, Math.max(1000, pruneIntervalMs));
  pruneTimer.unref?.();

  const keepaliveTimer = setInterval(() => {
    for (const subs of peerSubscribers.values()) {
      for (const res of subs) {
        emitSse(res, 'keep-alive', null);
      }
    }
  }, Math.max(1000, keepaliveIntervalMs));
  keepaliveTimer.unref?.();

  const server = http.createServer(async (req, res) => {
    let url;
    try {
      url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    } catch {
      sendJson(res, 400, { error: 'Invalid request URL.' }, corsOrigin);
      return;
    }

    const method = (req.method || 'GET').toUpperCase();

    if (method === 'OPTIONS') {
      setCorsHeaders(res, corsOrigin);
      res.statusCode = 204;
      res.end();
      return;
    }

    if (url.pathname === '/health' && method === 'GET') {
      pruneExpiredSessions();
      const uptimeSeconds = Math.max(0, Math.floor((now() - startedAtMs) / 1000));
      sendJson(
        res,
        200,
        { ok: true, activeSessions: sessions.size, uptimeSeconds },
        corsOrigin
      );
      return;
    }

    const route = parseSignalingRoute(url.pathname);
    if (!route) {
      sendJson(res, 404, { error: 'Not found.' }, corsOrigin);
      return;
    }
    if (route.invalid) {
      sendJson(res, 400, { error: route.message }, corsOrigin);
      return;
    }

    if (!isAuthorized(req, url)) {
      sendJson(res, 401, { error: 'Unauthorized.' }, corsOrigin);
      return;
    }

    const { sessionId, scope, subParts } = route;

    // SSE stream for peers
    const acceptHeader = String(req.headers.accept || '');
    if (method === 'GET' && acceptHeader.includes('text/event-stream') && scope === 'peers') {
      setCorsHeaders(res, corsOrigin);
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.flushHeaders?.();

      const entry = getActiveSession(sessionId);
      const initialPeers = entry && isPlainObject(entry.data.peers) ? entry.data.peers : null;
      emitSse(res, 'put', { path: '/', data: initialPeers });

      let subs = peerSubscribers.get(sessionId);
      if (!subs) {
        subs = new Set();
        peerSubscribers.set(sessionId, subs);
      }
      subs.add(res);

      req.on('close', () => {
        const currentSubs = peerSubscribers.get(sessionId);
        if (currentSubs) {
          currentSubs.delete(res);
          if (currentSubs.size === 0) {
            peerSubscribers.delete(sessionId);
          }
        }
      });
      return;
    }

    try {
      if (method === 'GET') {
        const entry = getActiveSession(sessionId);
        if (!entry) {
          sendJson(res, 200, null, corsOrigin);
          return;
        }
        const value = scope === 'session' ? entry.data : getAtPath(entry.data, subParts);
        sendJson(res, 200, value === undefined ? null : value, corsOrigin);
        return;
      }

      if (method === 'DELETE') {
        if (scope === 'session') {
          deleteSessionInternal(sessionId);
          sendJson(res, 200, null, corsOrigin);
          return;
        }
        const entry = getActiveSession(sessionId);
        if (!entry) {
          sendJson(res, 200, null, corsOrigin);
          return;
        }
        const deleted = deleteAtPath(entry.data, subParts);
        if (deleted && subParts[0] === 'peers') {
          broadcastPeersEvent(sessionId, 'put', peersRelativePath(subParts), null);
        }
        sendJson(res, 200, null, corsOrigin);
        return;
      }

      const body = await readJsonBody(req, maxBodyBytes);

      if (method === 'PUT') {
        const ts = now();
        if (scope === 'session') {
          if (!isPlainObject(body)) {
            sendJson(res, 400, { error: 'Session body must be a JSON object.' }, corsOrigin);
            return;
          }
          if (!sessions.has(sessionId) && sessions.size >= maxSessions) {
            pruneExpiredSessions();
            if (sessions.size >= maxSessions) {
              sendJson(res, 503, { error: 'Maximum session capacity reached.' }, corsOrigin);
              return;
            }
          }
          const expiresAt = computeEffectiveExpiresAt(body, ts);
          if (expiresAt <= ts) {
            sendJson(res, 400, { error: 'Session expiresAt must be in the future.' }, corsOrigin);
            return;
          }
          const nextData = cloneJson(body);
          if (!isPlainObject(nextData.metadata)) {
            nextData.metadata = {};
          }
          if (typeof nextData.metadata.createdAt !== 'number') {
            nextData.metadata.createdAt = ts;
          }
          nextData.metadata.expiresAt = expiresAt;
          sessions.set(sessionId, { data: nextData, expiresAt });
          if (isPlainObject(nextData.peers)) {
            broadcastPeersEvent(sessionId, 'put', '/', nextData.peers);
          }
          sendJson(res, 200, nextData, corsOrigin);
          return;
        }

        const entry = getActiveSession(sessionId);
        if (!entry) {
          sendJson(res, 404, { error: 'Session not found or expired.' }, corsOrigin);
          return;
        }

        setAtPath(entry.data, subParts, cloneJson(body));
        if (scope === 'metadata') {
          const nextExpiresAt = computeEffectiveExpiresAt(entry.data, ts);
          entry.expiresAt = nextExpiresAt;
          if (isPlainObject(entry.data.metadata)) {
            entry.data.metadata.expiresAt = nextExpiresAt;
          }
        }
        if (subParts[0] === 'peers') {
          broadcastPeersEvent(sessionId, 'put', peersRelativePath(subParts), body);
        }
        sendJson(res, 200, body, corsOrigin);
        return;
      }

      if (method === 'PATCH') {
        const ts = now();
        if (!isPlainObject(body)) {
          sendJson(res, 400, { error: 'PATCH body must be a JSON object.' }, corsOrigin);
          return;
        }
        const entry = getActiveSession(sessionId);
        if (!entry) {
          sendJson(res, 404, { error: 'Session not found or expired.' }, corsOrigin);
          return;
        }

        if (scope === 'session') {
          applyPatchObject(entry.data, body);
          const nextExpiresAt = computeEffectiveExpiresAt(entry.data, ts);
          if (nextExpiresAt <= ts) {
            deleteSessionInternal(sessionId);
            sendJson(res, 400, { error: 'Session expiresAt must be in the future.' }, corsOrigin);
            return;
          }
          entry.expiresAt = nextExpiresAt;
          if (isPlainObject(entry.data.metadata)) {
            entry.data.metadata.expiresAt = nextExpiresAt;
          }
          if (isPlainObject(body.peers)) {
            broadcastPeersEvent(sessionId, 'patch', '/', body.peers);
          }
          sendJson(res, 200, body, corsOrigin);
          return;
        }

        let current = getAtPath(entry.data, subParts);
        if (!isPlainObject(current)) {
          current = {};
          setAtPath(entry.data, subParts, current);
        }
        applyPatchObject(current, body);

        if (scope === 'metadata') {
          const nextExpiresAt = computeEffectiveExpiresAt(entry.data, ts);
          if (nextExpiresAt <= ts) {
            deleteSessionInternal(sessionId);
            sendJson(res, 400, { error: 'Session expiresAt must be in the future.' }, corsOrigin);
            return;
          }
          entry.expiresAt = nextExpiresAt;
          if (isPlainObject(entry.data.metadata)) {
            entry.data.metadata.expiresAt = nextExpiresAt;
          }
        }

        if (subParts[0] === 'peers') {
          broadcastPeersEvent(sessionId, 'patch', peersRelativePath(subParts), body);
        }
        sendJson(res, 200, body, corsOrigin);
        return;
      }

      if (method === 'POST') {
        if (scope !== 'candidates') {
          sendJson(res, 405, { error: 'POST is only supported on candidate collections.' }, corsOrigin);
          return;
        }
        const entry = getActiveSession(sessionId);
        if (!entry) {
          sendJson(res, 404, { error: 'Session not found or expired.' }, corsOrigin);
          return;
        }
        const candId = crypto.randomBytes(12).toString('base64url');
        const nextSubParts = [...subParts, candId];
        setAtPath(entry.data, nextSubParts, cloneJson(body));
        broadcastPeersEvent(sessionId, 'put', peersRelativePath(nextSubParts), body);
        sendJson(res, 200, { name: candId }, corsOrigin);
        return;
      }

      sendJson(res, 405, { error: `Method ${method} not allowed.` }, corsOrigin);
    } catch (err) {
      const statusCode = Number(err?.statusCode || 500);
      const message = statusCode >= 500 ? 'Internal server error.' : err.message;
      sendJson(res, statusCode, { error: message }, corsOrigin);
    }
  });

  server.on('close', () => {
    clearInterval(pruneTimer);
    clearInterval(keepaliveTimer);
    for (const sessionId of Array.from(peerSubscribers.keys())) {
      closeSessionSubscribers(sessionId);
    }
    sessions.clear();
  });

  return server;
}

const isDirectExecution =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  const host = process.env.HOST || '0.0.0.0';
  const port = Number(process.env.PORT || 8787);
  const apiKey = process.env.VOID_SIGNALING_API_KEY || '';
  const maxBodyBytes = Number(process.env.MAX_BODY_BYTES || DEFAULT_MAX_BODY_BYTES);
  const corsOrigin = process.env.VOID_SIGNALING_CORS_ORIGIN || '*';

  const server = createSignalingRelayServer({
    apiKey,
    maxBodyBytes,
    corsOrigin,
  });

  server.listen(port, host, () => {
    const authLabel = apiKey ? 'enabled' : 'disabled';
    console.log(`Void Drop signaling relay listening on http://${host}:${port} (API key auth: ${authLabel})`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
