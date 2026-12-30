'use strict';

const extApi = typeof browser !== 'undefined' ? browser : chrome;

function formatRelativeTime(ts) {
  if (!ts) return 'Not synced yet';
  const sec = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (sec <= 2) return 'Just now';
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  return new Date(ts).toLocaleTimeString();
}

function renderStatus(snapshot) {
  const shell = document.getElementById('popup-shell');
  const badge = document.getElementById('status-badge');
  const statusText = document.getElementById('status-text');
  const originEl = document.getElementById('origin-value');
  const syncEl = document.getElementById('sync-value');
  const errorHint = document.getElementById('error-hint');
  const extIdEl = document.getElementById('ext-id');

  const connected = Boolean(snapshot && snapshot.connected);
  if (shell) {
    shell.dataset.state = connected ? 'connected' : 'disconnected';
  }
  badge.classList.toggle('connected', connected);
  badge.classList.toggle('disconnected', !connected);
  statusText.textContent = connected ? 'Connected' : 'Not Connected';

  if (snapshot && snapshot.lastTabNonWeb) {
    originEl.textContent = 'Non-web tab — nothing sent';
    originEl.classList.add('is-muted');
  } else if (snapshot && snapshot.lastOrigin) {
    originEl.textContent = snapshot.lastOrigin;
    originEl.classList.remove('is-muted');
  } else {
    originEl.textContent = 'Waiting for active web tab…';
    originEl.classList.add('is-muted');
  }

  syncEl.textContent = formatRelativeTime(snapshot && snapshot.lastReportedAt);

  if (snapshot && snapshot.extensionId) {
    extIdEl.textContent = snapshot.extensionId;
    extIdEl.title = snapshot.extensionId;
  } else if (extApi.runtime && extApi.runtime.id) {
    extIdEl.textContent = extApi.runtime.id;
    extIdEl.title = extApi.runtime.id;
  }

  if (!connected && snapshot && snapshot.lastError) {
    errorHint.hidden = false;
    errorHint.textContent =
      `${snapshot.lastError}. Make sure Void Desktop is running and register your Extension ID under Integrations → Browser Extension.`;
  } else {
    errorHint.hidden = true;
    errorHint.textContent = '';
  }
}

function sendMessage(msg, cb) {
  try {
    const maybePromise = extApi.runtime.sendMessage(msg, (res) => {
      void extApi.runtime.lastError;
      if (typeof cb === 'function') cb(res);
    });
    if (maybePromise && typeof maybePromise.then === 'function') {
      maybePromise.then((res) => {
        if (typeof cb === 'function') cb(res);
      }).catch(() => {});
    }
  } catch {
    // Ignore restricted context errors
  }
}

document.addEventListener('DOMContentLoaded', () => {
  sendMessage({ type: 'get-status' }, renderStatus);
  sendMessage({ type: 'ping-now' }, renderStatus);

  const refreshBtn = document.getElementById('refresh-btn');
  refreshBtn.addEventListener('click', () => {
    refreshBtn.disabled = true;
    refreshBtn.classList.add('is-spinning');
    sendMessage({ type: 'ping-now' }, (res) => {
      refreshBtn.disabled = false;
      refreshBtn.classList.remove('is-spinning');
      renderStatus(res);
    });
  });

  const copyIdBtn = document.getElementById('copy-id-btn');
  const copyIdLabel = copyIdBtn.querySelector('.btn-label');
  copyIdBtn.addEventListener('click', () => {
    const idText = document.getElementById('ext-id').textContent || '';
    if (!idText || idText === '—') return;
    navigator.clipboard.writeText(idText).then(() => {
      copyIdBtn.classList.add('is-copied');
      if (copyIdLabel) {
        copyIdLabel.textContent = 'Copied';
      } else {
        copyIdBtn.textContent = 'Copied';
      }
      setTimeout(() => {
        copyIdBtn.classList.remove('is-copied');
        if (copyIdLabel) {
          copyIdLabel.textContent = 'Copy';
        } else {
          copyIdBtn.textContent = 'Copy';
        }
      }, 1500);
    }).catch(() => {});
  });
});
