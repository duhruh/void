'use strict';

const HOST_NAME = 'com.duhruh.void.origin_bridge';
const HEARTBEAT_INTERVAL_MS = 4000;

const extApi = typeof browser !== 'undefined' ? browser : chrome;

let lastSentOrigin = null;
let lastSentAt = 0;

/**
 * Extracts strictly `{ origin, hostname, updatedAt }` from a tab URL.
 * Rejects non-HTTP(S) schemes and embedded credentials.
 * Discards path, query string, fragment, and page title.
 */
function buildOriginReport(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return null;
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return null;
  }
  if (!parsed.hostname || parsed.origin === 'null') {
    return null;
  }
  return {
    origin: parsed.origin.toLowerCase(),
    hostname: parsed.hostname.toLowerCase(),
    updatedAt: Date.now(),
  };
}

function sendOriginReport(report, force = false) {
  if (!report) {
    return;
  }
  const now = Date.now();
  if (!force && report.origin === lastSentOrigin && now - lastSentAt < HEARTBEAT_INTERVAL_MS) {
    return;
  }
  lastSentOrigin = report.origin;
  lastSentAt = now;

  try {
    const result = extApi.runtime.sendNativeMessage(HOST_NAME, report, () => {
      // Suppress disconnected host errors cleanly when Void Desktop is closed.
      void extApi.runtime.lastError;
    });
    if (result && typeof result.catch === 'function') {
      result.catch(() => {
        // Void Desktop native host not running or not registered.
      });
    }
  } catch {
    // Native messaging unavailable; degrade silently.
  }
}

function reportActiveTab(force = false) {
  try {
    if (typeof browser !== 'undefined' && browser.tabs && browser.tabs.query) {
      browser.tabs
        .query({ active: true, lastFocusedWindow: true })
        .then((tabs) => {
          if (Array.isArray(tabs) && tabs[0] && tabs[0].url) {
            sendOriginReport(buildOriginReport(tabs[0].url), force);
          }
        })
        .catch(() => {});
      return;
    }

    extApi.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
      void extApi.runtime.lastError;
      if (Array.isArray(tabs) && tabs[0] && tabs[0].url) {
        sendOriginReport(buildOriginReport(tabs[0].url), force);
      }
    });
  } catch {
    // Ignore tab query failures in restricted contexts.
  }
}

extApi.tabs.onActivated.addListener(() => reportActiveTab(true));
extApi.tabs.onUpdated.addListener((_tabId, changeInfo, tab) => {
  if (tab && tab.active && (changeInfo.url || changeInfo.status === 'complete')) {
    sendOriginReport(buildOriginReport(tab.url), Boolean(changeInfo.url));
  }
});
extApi.windows.onFocusChanged.addListener((windowId) => {
  if (windowId !== extApi.windows.WINDOW_ID_NONE) {
    reportActiveTab(true);
  }
});

// Refresh origin while active so Void's short TTL stays current.
setInterval(() => reportActiveTab(false), HEARTBEAT_INTERVAL_MS);
reportActiveTab(true);
