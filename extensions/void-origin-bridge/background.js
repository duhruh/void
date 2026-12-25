'use strict';

const HOST_NAME = 'com.duhruh.void.origin_bridge';
const HEARTBEAT_INTERVAL_MS = 4000;

const extApi = typeof browser !== 'undefined' ? browser : chrome;

let lastSentOrigin = null;
let lastSentAt = 0;

const bridgeState = {
  connected: false,
  lastOrigin: null,
  lastHostname: null,
  lastReportedAt: null,
  lastError: null,
  lastTabNonWeb: false,
};

function updateToolbarBadge() {
  const actionApi = extApi.action || extApi.browserAction;
  if (!actionApi || typeof actionApi.setBadgeText !== 'function') {
    return;
  }
  try {
    if (bridgeState.connected) {
      actionApi.setBadgeText({ text: '●' });
      actionApi.setBadgeBackgroundColor({ color: '#10B981' });
    } else if (bridgeState.lastError) {
      actionApi.setBadgeText({ text: '!' });
      actionApi.setBadgeBackgroundColor({ color: '#F59E0B' });
    } else {
      actionApi.setBadgeText({ text: '' });
    }
  } catch {
    // Badge API optional on restricted contexts.
  }
}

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

function getStatusSnapshot() {
  return {
    connected: bridgeState.connected,
    lastOrigin: bridgeState.lastOrigin,
    lastHostname: bridgeState.lastHostname,
    lastReportedAt: bridgeState.lastReportedAt,
    lastError: bridgeState.lastError,
    lastTabNonWeb: bridgeState.lastTabNonWeb,
    extensionId: extApi.runtime && extApi.runtime.id ? extApi.runtime.id : '',
  };
}

function sendNativePayload(payload, onSuccess, onDone) {
  let settled = false;
  const finish = (errMessage, res) => {
    if (settled) return;
    settled = true;
    if (errMessage) {
      bridgeState.connected = false;
      bridgeState.lastError = errMessage;
    } else if (res && res.ok) {
      bridgeState.connected = true;
      bridgeState.lastReportedAt = Date.now();
      bridgeState.lastError = null;
      if (typeof onSuccess === 'function') onSuccess(res);
    } else {
      bridgeState.connected = false;
      bridgeState.lastError = (res && res.error) || 'Void Desktop is not running';
    }
    updateToolbarBadge();
    if (typeof onDone === 'function') onDone(getStatusSnapshot());
  };

  try {
    const maybePromise = extApi.runtime.sendNativeMessage(HOST_NAME, payload, (res) => {
      const err = extApi.runtime.lastError;
      if (err) {
        finish(err.message || 'Native bridge unreachable', null);
      } else {
        finish(null, res);
      }
    });
    if (maybePromise && typeof maybePromise.then === 'function') {
      maybePromise
        .then((res) => finish(null, res))
        .catch((err) => finish((err && err.message) || 'Native bridge unreachable', null));
    }
  } catch (err) {
    finish((err && err.message) || 'Native messaging unavailable', null);
  }
}

function sendPing(onDone) {
  sendNativePayload({ ping: true }, null, onDone);
}

function sendOriginReport(report, force = false, onDone) {
  if (!report) {
    bridgeState.lastTabNonWeb = true;
    bridgeState.lastOrigin = null;
    bridgeState.lastHostname = null;
    if (force) {
      sendPing(onDone);
      return;
    }
    if (typeof onDone === 'function') onDone(getStatusSnapshot());
    return;
  }
  bridgeState.lastTabNonWeb = false;
  const now = Date.now();
  if (!force && report.origin === lastSentOrigin && now - lastSentAt < HEARTBEAT_INTERVAL_MS) {
    if (typeof onDone === 'function') onDone(getStatusSnapshot());
    return;
  }
  lastSentOrigin = report.origin;
  lastSentAt = now;

  sendNativePayload(
    report,
    (res) => {
      bridgeState.lastOrigin = res.origin || report.origin;
      bridgeState.lastHostname = report.hostname;
    },
    onDone
  );
}

function reportActiveTab(force = false, onDone) {
  try {
    if (typeof browser !== 'undefined' && browser.tabs && browser.tabs.query) {
      browser.tabs
        .query({ active: true, lastFocusedWindow: true })
        .then((tabs) => {
          const url = Array.isArray(tabs) && tabs[0] ? tabs[0].url : '';
          sendOriginReport(buildOriginReport(url), force, onDone);
        })
        .catch(() => {
          if (typeof onDone === 'function') onDone(getStatusSnapshot());
        });
      return;
    }

    extApi.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
      void extApi.runtime.lastError;
      const url = Array.isArray(tabs) && tabs[0] ? tabs[0].url : '';
      sendOriginReport(buildOriginReport(url), force, onDone);
    });
  } catch {
    if (typeof onDone === 'function') onDone(getStatusSnapshot());
  }
}

if (extApi.runtime && extApi.runtime.onMessage) {
  extApi.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (!message || typeof message !== 'object') {
      return false;
    }
    if (message.type === 'get-status') {
      sendResponse(getStatusSnapshot());
      return false;
    }
    if (message.type === 'ping-now') {
      reportActiveTab(true, (snapshot) => sendResponse(snapshot));
      return true;
    }
    return false;
  });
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
