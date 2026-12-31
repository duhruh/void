const DEFAULT_UPSTREAM_ORIGIN = 'https://void-52b64-default-rtdb.firebaseio.com';
const ALLOWED_METHODS = new Set(['OPTIONS', 'GET', 'HEAD', 'PUT', 'PATCH', 'POST', 'DELETE']);
const SESSION_PATH_RE = /^\/sessions\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*\.json$/;
const FORWARDED_REQUEST_HEADERS = [
  'Accept',
  'Content-Type',
  'Origin',
  'Last-Event-ID',
  'If-Match',
  'X-HTTP-Method-Override',
];

function appendVaryOrigin(headers) {
  const existing = headers.get('Vary');
  if (!existing) {
    headers.set('Vary', 'Origin');
    return;
  }
  const values = existing.split(',').map((v) => v.trim().toLowerCase());
  if (!values.includes('origin')) {
    headers.set('Vary', `${existing}, Origin`);
  }
}

function buildCorsHeaders(request, isPreflight = false) {
  const origin = request.headers.get('Origin') || '*';
  const headers = new Headers();
  headers.set('Access-Control-Allow-Origin', origin);
  headers.set('Vary', 'Origin');
  if (isPreflight) {
    headers.set('Access-Control-Allow-Methods', 'OPTIONS, GET, HEAD, POST, PUT, PATCH, DELETE');
    headers.set(
      'Access-Control-Allow-Headers',
      request.headers.get('Access-Control-Request-Headers') || 'Content-Type, Accept'
    );
    headers.set('Access-Control-Max-Age', '86400');
  }
  return headers;
}

function jsonResponse(request, status, body, extraHeaders = {}) {
  const headers = buildCorsHeaders(request, false);
  headers.set('Content-Type', 'application/json; charset=utf-8');
  headers.set('Cache-Control', 'no-store');
  headers.set('X-Robots-Tag', 'noindex, nofollow');
  for (const [key, value] of Object.entries(extraHeaders)) {
    headers.set(key, value);
  }
  return new Response(request.method === 'HEAD' ? null : JSON.stringify(body), {
    status,
    headers,
  });
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: buildCorsHeaders(request, true),
      });
    }

    if (!ALLOWED_METHODS.has(request.method)) {
      return jsonResponse(
        request,
        405,
        { error: 'Method not allowed' },
        { Allow: 'OPTIONS, GET, HEAD, POST, PUT, PATCH, DELETE' }
      );
    }

    const url = new URL(request.url);

    if ((request.method === 'GET' || request.method === 'HEAD') && (url.pathname === '/' || url.pathname === '/health')) {
      return jsonResponse(request, 200, {
        service: 'void-signaling-proxy',
        status: 'ok',
      });
    }

    if (!SESSION_PATH_RE.test(url.pathname)) {
      return jsonResponse(request, 404, { error: 'Not found' });
    }

    const upstreamOrigin = (env.UPSTREAM_RTDB_ORIGIN || DEFAULT_UPSTREAM_ORIGIN).replace(/\/+$/, '');
    const upstreamUrl = new URL(`${url.pathname}${url.search}`, upstreamOrigin);

    const upstreamHeaders = new Headers();
    for (const headerName of FORWARDED_REQUEST_HEADERS) {
      const value = request.headers.get(headerName);
      if (value !== null) {
        upstreamHeaders.set(headerName, value);
      }
    }

    try {
      const upstreamResponse = await fetch(upstreamUrl.toString(), {
        method: request.method,
        headers: upstreamHeaders,
        body: request.method !== 'GET' && request.method !== 'HEAD' ? request.body : undefined,
        redirect: 'follow',
      });

      const responseHeaders = new Headers(upstreamResponse.headers);
      responseHeaders.set('Access-Control-Allow-Origin', request.headers.get('Origin') || '*');
      appendVaryOrigin(responseHeaders);
      responseHeaders.set('X-Robots-Tag', 'noindex, nofollow');

      const contentType = responseHeaders.get('Content-Type') || '';
      if (contentType.includes('text/event-stream')) {
        responseHeaders.set('Cache-Control', 'no-cache, no-transform');
      } else {
        responseHeaders.set('Cache-Control', 'no-store');
      }

      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        statusText: upstreamResponse.statusText,
        headers: responseHeaders,
      });
    } catch (err) {
      console.error(
        JSON.stringify({
          message: 'upstream_fetch_failed',
          method: request.method,
          error: err instanceof Error ? err.message : String(err),
        })
      );
      return jsonResponse(request, 502, { error: 'Signaling upstream unreachable' });
    }
  },
};
