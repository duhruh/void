# Void Signaling Proxy

Cloudflare Worker reverse proxy serving `https://signal.void.duhruh.dev/` for Void Drop WebRTC signaling.

## Why

Firebase Realtime Database does not natively support custom domains. Void Desktop and `docs/drop.html` communicate with RTDB strictly over HTTPS REST and Server-Sent Events (`EventSource`), so this Worker streams requests on `/sessions/*.json` directly to `https://void-52b64-default-rtdb.firebaseio.com` with CORS headers preserved and all other paths blocked (`404`).

## Endpoints

- `GET /` or `GET /health` — Returns `{ "service": "void-signaling-proxy", "status": "ok" }`.
- `/sessions/<sessionId>[/<subpath>].json` — Proxied (streaming) to Firebase RTDB for `OPTIONS`, `GET`, `HEAD`, `PUT`, `PATCH`, `POST`, and `DELETE`.
- All other paths — Returns `404 Not Found`.

## Deployment

Deploy from this directory with Wrangler:

```bash
cd workers/signaling-proxy
npx wrangler deploy
```

Query string redaction is enabled in observability settings so Firebase auth tokens passed via `?auth=...` are not recorded in logs or traces.
