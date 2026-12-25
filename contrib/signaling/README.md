<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../src/assets/products/void-relay-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="../../src/assets/products/void-relay-lockup-light.svg">
    <img src="../../src/assets/products/void-relay-lockup-light.svg" alt="Void Relay" height="64">
  </picture>
</p>

<p align="center">
  <strong>Minimal, zero-dependency, strictly in-memory self-hostable WebRTC signaling relay for Void Drop.</strong>
</p>

---

A minimal, zero-dependency, strictly in-memory signaling relay for **Void Drop** WebRTC session negotiation in [Void Desktop](../../README.md) (our local-first, post-quantum, AI-native secrets manager). Built on Node.js 20+ built-in modules (`http`, `crypto`, `url`) with zero disk persistence and zero external npm packages.

## Quick Start

### Node.js 20+ (single command)

```bash
node contrib/signaling/server.mjs
```

With optional shared API key authentication:

```bash
VOID_SIGNALING_API_KEY="your-random-secret-key" PORT=8787 node contrib/signaling/server.mjs
```

### Docker

```bash
docker build -t void-signaling contrib/signaling
docker run --rm -p 8787:8787 -e VOID_SIGNALING_API_KEY="your-random-secret-key" void-signaling
```

Verify it is running:

```bash
curl http://127.0.0.1:8787/health
# {"ok":true,"activeSessions":0,"uptimeSeconds":2}
```

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `HOST` | `0.0.0.0` | Interface to bind |
| `PORT` | `8787` | Listening port |
| `VOID_SIGNALING_API_KEY` | *(empty)* | Optional shared key required via `Authorization: Bearer <key>` or `?auth=<key>` |
| `MAX_BODY_BYTES` | `65536` | Maximum JSON request body size (64 KB) |
| `VOID_SIGNALING_CORS_ORIGIN` | `*` | Value for `Access-Control-Allow-Origin` |

## Reverse Proxy & TLS

Void requires `https://` for non-loopback signaling endpoints (`http://localhost` and `http://127.0.0.1` are allowed for local VMs and sandboxes). Terminate TLS with a reverse proxy and disable response buffering for SSE streaming.

### Caddy

```caddy
drop-signal.example.com {
    reverse_proxy 127.0.0.1:8787 {
        flush_interval -1
    }
}
```

### Nginx

```nginx
server {
    listen 443 ssl http2;
    server_name drop-signal.example.com;

    ssl_certificate     /etc/letsencrypt/live/drop-signal.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/drop-signal.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }
}
```

## Configuring Void Desktop

1. Open **Settings → Security → Void Drop Signaling**.
2. Select **Self-Hosted**.
3. Enter your relay URL (for example `https://drop-signal.example.com` or `http://127.0.0.1:8787`).
4. Enter your `VOID_SIGNALING_API_KEY` if enabled.
5. Optionally add custom STUN/TURN servers.
6. Click **Test Connection** to run a live write/read/delete probe.

## STUN / TURN Notes

- The signaling relay only brokers WebRTC session offers, answers, and ICE candidates — encrypted payload bytes flow directly peer-to-peer over a WebRTC DataChannel.
- On symmetric NATs or restrictive corporate firewalls, configure a TURN relay such as [coturn](https://github.com/coturn/coturn) in **Settings → Security → Void Drop Signaling** (e.g. `turns:turn.example.com:5349` with username and credential).

## Security Guarantees

- **Zero payload exposure:** AES-256-GCM decryption keys remain strictly inside the URL `#` fragment and never leave the client.
- **Strictly in-memory:** Sessions live exclusively in a `Map` in RAM and are never written to disk, SQLite, or logs.
- **Automatic expiry:** Session TTL is capped at 24 hours; expired sessions are pruned periodically and on access.
- **Bounded memory & payload size:** 64 KB max body size, safe ID validation, prototype-key rejection, and concurrent session cap.
- **Constant-time auth:** API keys are verified with `crypto.timingSafeEqual`.
