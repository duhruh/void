# Void Origin Bridge (Optional MV3 Companion)

Minimal, opt-in browser extension that lets **Void Desktop's Privacy Firewall** detect exact domain mismatches when pasting secrets (for example, warning when a `github.com` token is about to be pasted into `chatgpt.com`).

## Privacy Guarantees

- **Origin only:** Reports strictly `{ origin, hostname, updatedAt }` (e.g., `https://chatgpt.com`). Paths, query strings, fragments, and page titles are discarded before leaving the service worker.
- **Zero DOM / content permissions:** No `content_scripts`, no `<all_urls>` host permissions, no `scripting` permission.
- **Local-only:** Sends messages exclusively to the OS-native messaging host `com.duhruh.void.origin_bridge` over stdio. Zero network requests, zero telemetry.
- **Graceful degradation:** Void Desktop's OS foreground-app inspector works standalone if this extension is not installed.

## Permissions

| Permission | Reason |
| :--- | :--- |
| `nativeMessaging` | Sends origin reports strictly to `com.duhruh.void.origin_bridge`. |
| `tabs` | Reads `tab.url` strictly inside `background.js` to extract `new URL(tab.url).origin`. |

## Development / Unpacked Install

1. Open `chrome://extensions` (Chrome/Brave/Edge) or `about:debugging#/runtime/this-firefox` (Firefox).
2. Enable **Developer mode** and load `extensions/void-origin-bridge` as an unpacked extension.
3. Register the local native messaging host manifest pointing to Void's `com.duhruh.void.origin_bridge` host executable.
