const { chromium } = require('@playwright/test');
const path = require('path');
const fs = require('fs');
const QRCode = require('qrcode');
const {
  base32Decode,
  buildTotpUri,
  generateTotpCode,
  parseTotpInput,
} = require(path.resolve(__dirname, '../dist-electron/main/totp'));
const {
  decodeGoogleAuthMigrationUri,
  encodeGoogleAuthMigrationUris,
} = require(path.resolve(__dirname, '../dist-electron/main/googleAuthMigration'));

const pkg = require(path.resolve(__dirname, '../package.json'));
const pkgVersion = pkg.version || '1.2.0';

function encodeVarint(n) {
  const bytes = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v > 0) b |= 0x80;
    bytes.push(b);
  } while (v > 0);
  return Buffer.from(bytes);
}

function encodeBytesField(field, data) {
  return Buffer.concat([encodeVarint((field << 3) | 2), encodeVarint(data.length), data]);
}

function encodeVarintField(field, val) {
  return Buffer.concat([encodeVarint((field << 3) | 0), encodeVarint(val)]);
}

async function buildTotpFixtures() {
  const githubUri = 'otpauth://totp/GitHub:void_user?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30';
  const awsUri = 'otpauth://totp/AWS:prod-admin?secret=KRUGS4ZANFZSAYJA&issuer=AWS&algorithm=SHA256&digits=8&period=30';
  const protonUri = 'otpauth://totp/Proton:alex%40proton.me?secret=MFRGGZDFMZTWQ2LK&issuer=Proton&algorithm=SHA512&digits=6&period=30';
  const steamUri = 'otpauth://totp/Steam:void_gamer?secret=GEZDGNBVGY3TQOJQ&issuer=Steam&algorithm=SHA1&digits=5&period=30&encoder=steam';

  const secretsMap = {
    'work/infra/github-deploy-key': githubUri,
    'work/infra/aws-prod': awsUri,
    'personal/email/protonmail': protonUri,
    'personal/gaming/steam': steamUri,
  };

  // Fixed showcase timestamp where remainingSeconds === 22 (period 30s) for crisp balanced ring
  const fixedNowMs = 1735000028000 - ((1735000028 % 30) - 8) * 1000;

  const configsByUri = {};
  const codesByUri = {};
  const qrByText = {};

  for (const uri of Object.values(secretsMap)) {
    const cfg = parseTotpInput(uri);
    const canonical = buildTotpUri(cfg);
    configsByUri[uri] = cfg;
    configsByUri[canonical] = cfg;
    codesByUri[uri] = generateTotpCode(cfg, fixedNowMs);
    codesByUri[canonical] = codesByUri[uri];
    qrByText[uri] = await QRCode.toDataURL(uri, { errorCorrectionLevel: 'M', margin: 2, width: 260 });
    qrByText[canonical] = qrByText[uri];
  }

  const exportEncoded = encodeGoogleAuthMigrationUris([githubUri, awsUri], 10);
  const exportMigrationUri = exportEncoded.migrationUris[0];
  qrByText[exportMigrationUri] = await QRCode.toDataURL(exportMigrationUri, {
    errorCorrectionLevel: 'M',
    margin: 2,
    width: 260,
  });

  const totpParams = [githubUri, awsUri, protonUri].map((uri) => {
    const cfg = parseTotpInput(uri);
    const algoMap = { SHA1: 1, SHA256: 2, SHA512: 3, MD5: 4 };
    const parts = [
      encodeBytesField(1, base32Decode(cfg.secret)),
      encodeBytesField(2, Buffer.from(cfg.account || 'user', 'utf8')),
      encodeBytesField(3, Buffer.from(cfg.issuer || '', 'utf8')),
      encodeVarintField(4, algoMap[cfg.algorithm] || 1),
      encodeVarintField(5, cfg.digits === 8 ? 2 : 1),
      encodeVarintField(6, 2),
    ];
    return encodeBytesField(1, Buffer.concat(parts));
  });
  const hotpParam = encodeBytesField(
    1,
    Buffer.concat([
      encodeBytesField(1, base32Decode('NB2W45DFOIZA')),
      encodeBytesField(2, Buffer.from('legacy-token', 'utf8')),
      encodeBytesField(3, Buffer.from('OldBank', 'utf8')),
      encodeVarintField(4, 1),
      encodeVarintField(5, 1),
      encodeVarintField(6, 1),
      encodeVarintField(7, 17),
    ])
  );
  const importPayload = Buffer.concat([
    ...totpParams,
    hotpParam,
    encodeVarintField(2, 1),
    encodeVarintField(3, 1),
    encodeVarintField(4, 0),
    encodeVarintField(5, 42107),
  ]);
  const importMigrationUri = `otpauth-migration://offline?data=${encodeURIComponent(importPayload.toString('base64'))}`;
  const importDecoded = decodeGoogleAuthMigrationUri(importMigrationUri);
  for (const entry of importDecoded.entries) {
    configsByUri[entry.uri] = entry.config;
    codesByUri[entry.uri] = generateTotpCode(entry.config, fixedNowMs);
  }

  return {
    secretsMap,
    configsByUri,
    codesByUri,
    qrByText,
    exportEncoded,
    exportMigrationUri,
    importMigrationUri,
    importDecoded,
    fixedNowMs,
  };
}

async function capture() {
  const onlyArg = process.argv.find((arg) => arg.startsWith('--only='));
  const onlyTargets = onlyArg
    ? new Set(onlyArg.slice('--only='.length).split(',').map((s) => s.trim()).filter(Boolean))
    : null;
  const shouldCapture = (name) => !onlyTargets || onlyTargets.has(name);

  const browser = await chromium.launch({
    args: ['--disable-web-security']
  });

  const docsAssetsDir = path.resolve(__dirname, '../docs/assets');
  if (!fs.existsSync(docsAssetsDir)) {
    fs.mkdirSync(docsAssetsDir, { recursive: true });
  }

  const indexPath = path.resolve(__dirname, '../dist/index.html');
  const fileUrl = `file://${indexPath}`;

  const createContext = async (viewport) => {
    return browser.newContext({
      viewport,
      deviceScaleFactor: 2,
      colorScheme: 'dark',
    });
  };

  const assertNoSeasonalEffects = async (page, targetName) => {
    const overlayCount = await page.locator('[data-testid="seasonal-overlay"]').count();
    if (overlayCount > 0) {
      throw new Error(`Holiday/seasonal overlay is unexpectedly active while capturing ${targetName}`);
    }
  };

  // Helper to mock IPC APIs and offline network routes
  const mockApis = async (page, overrides = {}) => {
    await page.route('**/*', (route) => {
      const url = route.request().url();
      if (url.includes('fonts.googleapis.com') || url.includes('fonts.gstatic.com')) {
        route.abort();
      } else if (url.includes('firebaseio.com') || url.includes('signal.void.duhruh.dev')) {
        const accept = route.request().headers()['accept'] || '';
        if (accept.includes('text/event-stream')) {
          route.fulfill({
            status: 200,
            contentType: 'text/event-stream',
            body: 'event: put\ndata: {"path":"/","data":null}\n\n',
          });
        } else {
          route.fulfill({
            status: 200,
            contentType: 'application/json',
            body: '{}',
          });
        }
      } else {
        route.continue();
      }
    });

    await page.addInitScript(({ version, pinentryPrompt, gatekeeperPrompt, updateStatus, includeTotp, totpFixtures }) => {
      try {
        Object.defineProperty(document.fonts, 'status', {
          get: () => 'loaded',
          configurable: true
        });
        Object.defineProperty(document.fonts, 'ready', {
          get: () => Promise.resolve(),
          configurable: true
        });
      } catch (e) {
        console.error('Failed to mock document.fonts in initScript:', e);
      }

      const defaultUpdateStatus = updateStatus || {
        phase: 'up-to-date',
        currentVersion: version,
        message: 'Void is up to date',
        isManagedInstall: true,
      };

      window.gopass = {
        listSecrets: () => Promise.resolve(
          includeTotp
            ? [
                'personal/banking/chase',
                'personal/entertainment/netflix',
                'personal/email/protonmail',
                'personal/gaming/steam',
                'work/infra/aws-prod',
                'work/infra/github-deploy-key',
              ]
            : [
                'personal/banking/chase',
                'personal/entertainment/netflix',
                'personal/email/protonmail',
                'work/infra/aws-prod',
                'work/infra/github-deploy-key',
              ]
        ),
        showSecret: (secretPath) => {
          const isGithub = secretPath === 'work/infra/github-deploy-key';
          const isAws = secretPath === 'work/infra/aws-prod';
          const isSteam = secretPath === 'personal/gaming/steam';
          const totpUri = includeTotp && totpFixtures?.secretsMap?.[secretPath]
            ? totpFixtures.secretsMap[secretPath]
            : undefined;
          const username = isGithub
            ? 'void_user'
            : isAws
              ? 'prod-admin'
              : isSteam
                ? 'void_gamer'
                : 'void_user';
          const url = isGithub
            ? 'https://github.com/duhruh/void'
            : isAws
              ? 'https://console.aws.amazon.com'
              : isSteam
                ? 'https://store.steampowered.com'
                : 'https://github.com/duhruh/void';
          return Promise.resolve({
            password: 'sUp3r-S3cr3t-P@ssw0rd-2026!',
            metadata: {
              username,
              url,
              created: '2026-12-21',
            },
            rawBody: `## Secure Notes\nThis is a secure note for **${secretPath}**.\n- Markdown notes render right inside the inspector.\n- TOTP secrets stay synced offline with Google Authenticator.`,
            ...(totpUri ? { totpUri } : {}),
          });
        },
        insertSecret: () => Promise.resolve(),
        quickCreateSecret: () => Promise.resolve(),
        deleteSecret: () => Promise.resolve(),
        moveSecret: () => Promise.resolve(),
        moveSecrets: () => Promise.resolve({ succeeded: [], failed: [] }),
        syncSecrets: () => Promise.resolve(),
        pwgen: (argsStr) => {
          if (argsStr && argsStr.includes('--symbols')) {
            return Promise.resolve('kR9m!P4x#Q7v@N2wL8bT5jH3');
          }
          if (argsStr && argsStr.includes('-1')) {
            return Promise.resolve('kR9mP4xQ7vN2wL8bT5jH3cF6');
          }
          return Promise.resolve('sUp3r-S3cr3t-P@ssw0rd-2026!');
        },
        listMounts: () => Promise.resolve([]),
        addMount: () => Promise.resolve(),
        removeMount: () => Promise.resolve(),
        readBinarySecret: () => Promise.resolve(''),
        importBinarySecret: () => Promise.resolve(),
        exportBinarySecret: () => Promise.resolve(),
        getVersion: () => Promise.resolve(version),
        checkForUpdates: () => Promise.resolve({ updateAvailable: false, status: defaultUpdateStatus }),
        getUpdateStatus: () => Promise.resolve(defaultUpdateStatus),
        downloadUpdate: () => Promise.resolve(defaultUpdateStatus),
        applyUpdate: () => Promise.resolve(),
        installUpdate: () => Promise.resolve(),
        previewUpdateSplash: () => Promise.resolve(),
        onUpdateStatus: () => () => {},
        onUpdateProgress: () => () => {},
        onSecretsChanged: () => () => {},
      };

      const mockNow = Date.now();

      window.windowControl = {
        hideQuickAccess: () => Promise.resolve(),
        openQuickCreate: () => Promise.resolve(),
        hideQuickCreate: () => Promise.resolve(),
        resizeQuickCreate: () => Promise.resolve(),
        getQuickCreateDraft: () => Promise.resolve({
          type: 'website',
          domain: 'github.com',
          username: 'alex@void.dev',
        }),
        openDashboard: () => Promise.resolve(),
        minimize: () => Promise.resolve(),
        maximize: () => Promise.resolve(),
        close: () => Promise.resolve(),
        hidePwgen: () => Promise.resolve(),
        selectDirectory: () => Promise.resolve('/mocked/directory'),
        openExternal: () => Promise.resolve(true),
        onShowQuickAccess: () => () => {},
        onShowQuickCreate: () => () => {},
        onDashboardAction: () => () => {},
        onShowPwgen: () => () => {},
        onSystemResume: () => () => {},
        onPurgeVolatileState: () => () => {},
      };

      window.vault = {
        copyField: () => Promise.resolve({ ok: true, copied: true }),
      };

      window.fileTokens = {
        selectFile: () => Promise.resolve(null),
        readBase64: () => Promise.resolve(''),
        release: () => Promise.resolve(),
      };

      window.security = {
        getPostureAudit: () => Promise.resolve({
          overallStatus: 'pass',
          checkedAt: new Date(mockNow).toISOString(),
          checks: [
            {
              id: 'yubikey-touch',
              title: 'YubiKey Touch Policy (UIF)',
              severity: 'pass',
              statusLabel: 'Pass',
              summary: 'Decrypt touch policy is enforced (on). Physical presence is required for each decryption.',
              detail: 'Decrypt: on · Sign: on · Authenticate: on',
            },
            {
              id: 'gpg-agent-ttl',
              title: 'GPG Agent PIN Cache TTL',
              severity: 'pass',
              statusLabel: 'Pass',
              summary: 'GPG agent PIN cache TTLs are within hardened limits.',
              detail: 'default-cache-ttl: 60s (configured) · max-cache-ttl: 300s (configured)',
            },
            {
              id: 'vault-recipients',
              title: 'Vault Recipient Redundancy',
              severity: 'pass',
              statusLabel: 'Pass',
              summary: 'Multi-recipient vault configured with 2 recipients for recovery redundancy.',
              detail: '2 recipients configured in root .gpg-id',
            },
            {
              id: 'crypto-algorithms',
              title: 'Algorithm & Post-Quantum Readiness',
              severity: 'info',
              statusLabel: 'Classical',
              summary: 'Using classical OpenPGP keys. Plan migration to hybrid post-quantum age (age1pq1...) for Harvest-Now-Decrypt-Later protection.',
              detail: 'Detected: Ed25519, X25519 · Target: age1pq1... (ML-KEM-768 + X25519)',
            },
            {
              id: 'pinentry-void',
              title: 'Void Pinentry Integration',
              severity: 'pass',
              statusLabel: 'Active',
              summary: 'pinentry-void is active as your default GPG passphrase prompt.',
            },
          ],
          yubikey: {
            dec: 'on',
            sig: 'on',
            aut: 'on',
            detected: true,
            ykmanAvailable: true,
          },
          gpgAgent: {
            defaultCacheTtl: 60,
            maxCacheTtl: 300,
            defaultCacheTtlExplicit: true,
            maxCacheTtlExplicit: true,
          },
          recipientCount: 2,
          algorithms: {
            available: true,
            algorithms: ['Ed25519', 'X25519'],
            hasClassicalOnly: true,
            hasPostQuantum: false,
            keyCount: 2,
          },
          pinentryActive: true,
        }),
      };

      window.voidDrop = {
        list: () => Promise.resolve([
          {
            sessionId: 'session-active-1',
            name: 'chase-credentials.txt',
            isFile: true,
            size: 245,
            created: mockNow - 600000,
            expiresAt: mockNow + 3000000,
            url: 'https://duhruh.me/void/drop.html#signal.void.duhruh.dev.session-active-1.aeskey',
            status: 'pending',
            envelopeVersion: 3,
            recipientEncryptionMode: 'age-pq',
            signatureAlgorithm: 'ed25519-ssh',
            gpgSign: false,
            maxAccess: 1,
            accessCount: 0,
          },
        ]),
        upsert: (record) => Promise.resolve(record),
        update: () => Promise.resolve(null),
        consume: () => Promise.resolve(null),
        remove: () => Promise.resolve(true),
        clear: () => Promise.resolve(0),
        getFileBytesBase64: () => Promise.resolve(null),
        encryptForRecipient: () => Promise.resolve({
          mode: 'age-pq',
          ciphertextBase64: 'YWJj',
          isPostQuantum: true,
          extension: '.age',
        }),
        signOpenPgp: () => Promise.resolve({
          algorithm: 'openpgp',
          signature: '-----BEGIN PGP SIGNATURE-----\nMOCK\n-----END PGP SIGNATURE-----',
          armored: true,
          createdAt: mockNow,
        }),
        listSigningIdentities: () => Promise.resolve({
          identities: [
            {
              id: 'void-local:mock',
              label: 'Void Local Signing Key',
              algorithm: 'ed25519-ssh',
              fingerprint: 'SHA256:mockfingerprint',
              publicKeyOpenSsh: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMOCK void@local',
              hardwareBacked: false,
              source: 'void-local',
            },
          ],
          algorithms: [
            { algorithm: 'ed25519-ssh', label: 'Ed25519 / SSH-Sig', available: true },
            { algorithm: 'openpgp', label: 'OpenPGP (Legacy)', available: true },
            { algorithm: 'ml-dsa', label: 'ML-DSA (FIPS 204)', available: false },
          ],
        }),
        signPayload: () => Promise.resolve({
          algorithm: 'ed25519-ssh',
          signature: 'AAAA',
          publicKeyBase64: 'AAAA',
          keyFingerprint: 'SHA256:mockfingerprint',
          hardwareBacked: false,
          signedAt: mockNow,
        }),
        onChanged: () => () => {},
      };

      window.gpg = {
        check: () => Promise.resolve({
          available: true,
          version: '2.4.7',
          secretKeyCount: 2,
          publicKeyCount: 4,
        }),
        listKeys: () => Promise.resolve([
          { keyId: '8A4F9C2E1B7D0356', uid: 'David Rivera <david@duhruh.com>' },
          { keyId: '4C91E0F3A2B87D12', uid: 'Void Signing Bot <bot@duhruh.com>' },
        ]),
        sign: () => Promise.resolve('-----BEGIN PGP SIGNATURE-----\nMOCK\n-----END PGP SIGNATURE-----'),
        signDetached: () => Promise.resolve('-----BEGIN PGP SIGNATURE-----\nMOCK\n-----END PGP SIGNATURE-----'),
        encrypt: () => Promise.resolve('-----BEGIN PGP MESSAGE-----\nMOCK\n-----END PGP MESSAGE-----'),
      };

      window.broker = {
        getPolicy: (handle) => {
          if (handle && handle.includes('aws-prod')) {
            return Promise.resolve({
              brokerable: true,
              allow_raw_read: false,
              allowed_hosts: ['api.openai.com', '*.github.com'],
              inject_mode: 'http_header',
              header_template: 'Authorization: Bearer {{secret}}',
              require_touch: true,
              max_lease_seconds: 600,
            });
          }
          return Promise.resolve({
            brokerable: false,
            allow_raw_read: false,
            allowed_hosts: [],
            inject_mode: 'http_header',
            require_touch: true,
            max_lease_seconds: 600,
          });
        },
        setPolicy: (_handle, policy) => Promise.resolve(policy),
        deletePolicy: () => Promise.resolve(true),
        listBrokerable: () => Promise.resolve([]),
        listLeases: () => Promise.resolve([]),
        revokeLease: () => Promise.resolve(true),
        revokeAllLeases: () => Promise.resolve(0),
        httpRequest: () => Promise.resolve({
          ok: true,
          status: 200,
          statusText: 'OK',
          headers: {},
          body: '{}',
          scrubbedCount: 0,
          destinationHost: 'api.openai.com',
        }),
      };

      window.audit = {
        query: () => Promise.resolve([
          {
            timestamp: new Date(mockNow - 45_000).toISOString(),
            eventId: 'evt-broker-1',
            prevHash: 'a3f19b2c0d8e71a45b6c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f30',
            entryHash: '91e4c2a8f7b6d5034e2a1f9c8b7d6e5a4f3c2b1a0e9d8c7b6a5f4e3d2c1b0a9f',
            eventType: 'broker_request',
            caller: { id: 'codex-agent', pid: 14210, executablePath: '/usr/local/bin/codex', verified: true },
            targetHandle: 'void://work/openai-api-key',
            decision: 'denied',
            touchVerified: false,
            metadata: { mode: 'agent-consent' },
          },
          {
            timestamp: new Date(mockNow - 180_000).toISOString(),
            eventId: 'evt-gk-1',
            prevHash: '4d2a1b0c9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a21',
            entryHash: 'a3f19b2c0d8e71a45b6c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f30',
            eventType: 'gatekeeper_prompt',
            caller: { id: 'gpg-agent', pid: 4821, executablePath: '/usr/bin/gpg-agent', verified: true },
            targetHandle: 'pinentry://getpin',
            decision: 'approved',
            touchVerified: true,
            metadata: { mode: 'legacy-pin' },
          },
          {
            timestamp: new Date(mockNow - 320_000).toISOString(),
            eventId: 'evt-copy-1',
            prevHash: '7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b89',
            entryHash: '4d2a1b0c9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a21',
            eventType: 'clipboard_copy',
            caller: { id: 'void-ui', verified: true },
            targetHandle: 'void://personal/banking/chase',
            decision: 'approved',
            touchVerified: false,
            metadata: { field: 'password' },
          },
          {
            timestamp: new Date(mockNow - 325_000).toISOString(),
            eventId: 'evt-read-1',
            prevHash: '0'.repeat(64),
            entryHash: '7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b89',
            eventType: 'vault_read',
            caller: { id: 'void-ui', verified: true },
            targetHandle: 'void://personal/banking/chase',
            decision: 'approved',
            touchVerified: true,
          },
        ]),
        verify: () => Promise.resolve({
          valid: true,
          totalEntries: 4,
          lastHash: '91e4c2a8f7b6d5034e2a1f9c8b7d6e5a4f3c2b1a0e9d8c7b6a5f4e3d2c1b0a9f',
        }),
        export: () => Promise.resolve({ ok: true, canceled: false, entryCount: 4 }),
        rotate: () => Promise.resolve({
          archivePath: '~/.config/Void/audit-log.2026-12-23.jsonl',
          archiveFileName: 'audit-log.2026-12-23.jsonl',
          archivedEntries: 4,
          checkpointHash: '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff',
          rotatedAt: new Date(mockNow).toISOString(),
        }),
        getStats: () => Promise.resolve({
          totalEntries: 4,
          fileSizeBytes: 1842,
          lastEventTimestamp: new Date(mockNow - 45_000).toISOString(),
          chainValid: true,
          lastHash: '91e4c2a8f7b6d5034e2a1f9c8b7d6e5a4f3c2b1a0e9d8c7b6a5f4e3d2c1b0a9f',
          filePath: '~/.config/Void/audit-log.jsonl',
        }),
      };

      window.gatekeeper = {
        getActivePrompt: () => Promise.resolve(gatekeeperPrompt || null),
        onPrompt: () => () => {},
        onDismiss: () => () => {},
        resize: () => Promise.resolve(),
        respond: () => Promise.resolve(),
        getStatus: () => Promise.resolve({
          enabled: true,
          launchWhenClosed: true,
          gpgAvailable: true,
          active: true,
          binaryExists: true,
          binaryPath: '~/.local/bin/pinentry-void',
          installedVersion: version,
          configuredPinentry: '~/.local/bin/pinentry-void',
          previousPinentry: '/usr/bin/pinentry-curses',
          homedir: '~/.gnupg',
        }),
        testPrompt: () => Promise.resolve({ ok: true }),
        requestBiometric: () => Promise.resolve({ ok: true, decision: 'approved' }),
        requestAgentConsent: () => Promise.resolve({ ok: false, decision: 'denied' }),
      };

      window.pinentry = {
        getActivePrompt: () => Promise.resolve(pinentryPrompt || null),
        onPrompt: () => () => {},
        resize: () => Promise.resolve(),
        respond: () => Promise.resolve(),
        getStatus: () => Promise.resolve({
          enabled: true,
          launchWhenClosed: true,
          gpgAvailable: true,
          active: true,
          binaryExists: true,
          binaryPath: '~/.local/bin/pinentry-void',
          installedVersion: version,
          configuredPinentry: '~/.local/bin/pinentry-void',
          previousPinentry: '/usr/bin/pinentry-curses',
          homedir: '~/.gnupg',
        }),
        testPrompt: () => Promise.resolve({ ok: true }),
      };

      window.config = {
        loadConfig: () => {
          const now = Date.now();
          return Promise.resolve({
            version,
            application: {
              start_at_login: false,
              hide_on_blur: true,
              clipboard_purge_delay_seconds: 45,
              global_hotkey: 'Ctrl+Shift+P',
              show_dashboard_on_startup: true,
              default_home_view: 'vault',
              shortcut_copy_password: 'Control+C',
              shortcut_copy_username: 'Alt+U',
              shortcut_copy_totp: 'Alt+O',
              shortcut_edit_secret: 'Alt+E',
              global_pwgen_hotkey: 'CommandOrControl+Shift+G',
              pwgen_arguments: '20',
            },
            gopass_core: {
              executable_path: 'gopass',
              auto_sync_on_write: true,
              default_store: 'root',
            },
            pinentry: {
              enabled: true,
              launch_when_closed: true,
              installed_version: version,
              binary_path: '~/.local/bin/pinentry-void',
              previous_pinentry: '/usr/bin/pinentry-curses',
            },
            theme: {
              mode: 'dark',
              profile: 'custom',
              allow_dynamic_system_accent: true,
              seasonal_effects: 'off',
              custom_profile_seed: {
                light: { seed_color: '#6750A4', tokens: {} },
                dark: { seed_color: '#D0BCFF', tokens: {} },
              },
            },
            developer: {
              enabled: false,
              simulate_updates: false,
              enable_screenshots: false,
              preview_holiday: 'none',
            },
            void_drops: [
              {
                sessionId: 'session-delivered-2',
                name: 'Secure Vault Shared Note',
                isFile: false,
                size: 45,
                created: now - 1800000,
                expiresAt: now + 1800000,
                status: 'consumed',
                consumedAt: now - 1200000,
                maxAccess: 3,
                accessCount: 3,
              }
            ]
          });
        },
        saveConfig: () => Promise.resolve(),
        onConfigChanged: () => () => {},
      };

      window.clipboard = {
        writeText: () => Promise.resolve(),
      };

      if (totpFixtures) {
        const buildUriInPage = (cfg) => {
          const isSteam = cfg.encoder === 'steam';
          const issuer = cfg.issuer || (isSteam ? 'Steam' : '');
          const account = cfg.account || 'Account';
          const label = issuer ? `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}` : encodeURIComponent(account);
          const params = new URLSearchParams();
          params.set('secret', cfg.secret);
          if (issuer) params.set('issuer', issuer);
          params.set('algorithm', isSteam ? 'SHA1' : (cfg.algorithm || 'SHA1'));
          params.set('digits', String(isSteam ? 5 : (cfg.digits || 6)));
          params.set('period', String(isSteam ? 30 : (cfg.period || 30)));
          if (isSteam) params.set('encoder', 'steam');
          return `otpauth://totp/${label}?${params.toString()}`;
        };

        const parseInPage = (input) => {
          if (totpFixtures.configsByUri[input]) return { ...totpFixtures.configsByUri[input] };
          const url = new URL(input);
          const rawLabel = decodeURIComponent(url.pathname.replace(/^\/+/, ''));
          const [labelIssuer, labelAccount] = rawLabel.includes(':') ? rawLabel.split(':') : ['', rawLabel];
          const isSteam = url.searchParams.get('encoder') === 'steam';
          return {
            secret: (url.searchParams.get('secret') || '').toUpperCase(),
            issuer: url.searchParams.get('issuer') || labelIssuer || undefined,
            account: labelAccount || undefined,
            algorithm: isSteam ? 'SHA1' : (url.searchParams.get('algorithm') || 'SHA1'),
            digits: isSteam ? 5 : Number(url.searchParams.get('digits') || 6),
            period: isSteam ? 30 : Number(url.searchParams.get('period') || 30),
            encoder: isSteam ? 'steam' : 'default',
          };
        };

        window.totp = {
          parse: (input) => {
            try {
              return Promise.resolve(parseInPage(input));
            } catch (e) {
              return Promise.reject(new Error('Invalid TOTP URI'));
            }
          },
          buildUri: (cfg) => Promise.resolve(buildUriInPage(cfg)),
          generate: (uriOrCfg) => {
            const key = typeof uriOrCfg === 'string' ? uriOrCfg : buildUriInPage(uriOrCfg);
            if (totpFixtures.codesByUri[key]) return Promise.resolve(totpFixtures.codesByUri[key]);
            return Promise.resolve(Object.values(totpFixtures.codesByUri)[0]);
          },
          generateQr: (text) => {
            if (totpFixtures.qrByText[text]) return Promise.resolve(totpFixtures.qrByText[text]);
            return Promise.resolve(Object.values(totpFixtures.qrByText)[0]);
          },
          decodeMigration: (uri) => {
            if (uri.trim() === totpFixtures.importMigrationUri) {
              return Promise.resolve(totpFixtures.importDecoded);
            }
            return Promise.reject(new Error('Unknown migration URI in mock'));
          },
          encodeMigration: (uris) => {
            const skippedIncompatible = [];
            for (const u of uris) {
              if (u.includes('encoder=steam')) {
                skippedIncompatible.push({
                  uri: u,
                  reason: 'Steam Guard uses a custom 5-character alphabet not supported by Google Authenticator.',
                });
              }
            }
            return Promise.resolve({
              migrationUris: [totpFixtures.exportMigrationUri],
              skippedIncompatible,
            });
          },
          copyCodeForSecret: () => Promise.resolve({
            copied: true,
            code: '483388',
            remainingSeconds: 22,
            period: 30,
          }),
          decodeQrImage: () => Promise.resolve(null),
          decodeQrRgba: () => Promise.resolve(null),
        };
      }
    }, {
      version: pkgVersion,
      pinentryPrompt: overrides.pinentryPrompt || null,
      gatekeeperPrompt: overrides.gatekeeperPrompt || null,
      updateStatus: overrides.updateStatus || null,
      includeTotp: Boolean(overrides.includeTotp),
      totpFixtures: overrides.totpFixtures || null,
    });
  };

  // 1-3b. Dashboard, Broker Policy, Void Drop, Activity Log & Pinentry Settings
  if (shouldCapture('dashboard') || shouldCapture('broker-policy') || shouldCapture('void-drop') || shouldCapture('audit-log') || shouldCapture('pinentry-settings')) {
    const dashCtx = await createContext({ width: 1180, height: 740 });
    const page = await dashCtx.newPage();
    page.on('console', msg => console.log('DASHBOARD PAGE LOG:', msg.text()));
    page.on('pageerror', err => console.log('DASHBOARD PAGE ERROR:', err.message));

    await mockApis(page);
    await page.goto(`${fileUrl}#/dashboard`);
    await page.waitForTimeout(1000);
    if (shouldCapture('dashboard')) {
      try {
        const personalFolder = page.locator('.nav-tree-item >> text="personal"');
        await personalFolder.click();
        await page.waitForTimeout(300);

        const bankingFolder = page.locator('.nav-tree-item >> text="banking"');
        await bankingFolder.click();
        await page.waitForTimeout(300);

        const secretItem = page.locator('text="chase"');
        await secretItem.click();
        await page.waitForTimeout(500);
      } catch (err) {
        console.error('Error selecting elements in tree:', err);
      }
      await assertNoSeasonalEffects(page, 'dashboard.png');
      await page.screenshot({ path: path.join(docsAssetsDir, 'dashboard.png') });
      console.log('Captured dashboard.png');
    }

    if (shouldCapture('broker-policy')) {
      try {
        const workFolder = page.locator('.nav-tree-item >> text="work"');
        await workFolder.click();
        await page.waitForTimeout(300);

        const infraFolder = page.locator('.nav-tree-item >> text="infra"');
        await infraFolder.click();
        await page.waitForTimeout(300);

        const awsItem = page.locator('text="aws-prod"');
        await awsItem.click();
        await page.waitForTimeout(400);

        const editor = page.locator('[data-testid="broker-policy-editor"]');
        await editor.scrollIntoViewIfNeeded();
        await page.waitForTimeout(300);

        const editorToggle = editor.locator('[role="button"]').first();
        await editorToggle.click();
        await page.waitForTimeout(600);

        await editor.scrollIntoViewIfNeeded();
        await page.waitForTimeout(300);
      } catch (err) {
        console.error('Error capturing broker-policy.png:', err);
      }
      await assertNoSeasonalEffects(page, 'broker-policy.png');
      await page.screenshot({ path: path.join(docsAssetsDir, 'broker-policy.png') });
      console.log('Captured broker-policy.png');
    }

    if (shouldCapture('void-drop')) {
      try {
        await page.click('button[aria-label="Void Drop"]');
        await page.mouse.move(650, 380);
        await page.waitForTimeout(900);
        await assertNoSeasonalEffects(page, 'void-drop.png');
        await page.screenshot({ path: path.join(docsAssetsDir, 'void-drop.png') });
        console.log('Captured void-drop.png');
      } catch (err) {
        console.error('Error switching to Void Drop tab:', err);
      }
    }

    if (shouldCapture('audit-log')) {
      try {
        await page.click('button[aria-label="Activity Log"]');
        await page.mouse.move(650, 380);
        await page.waitForTimeout(700);
        await assertNoSeasonalEffects(page, 'audit-log.png');
        await page.screenshot({ path: path.join(docsAssetsDir, 'audit-log.png') });
        console.log('Captured audit-log.png');
      } catch (err) {
        console.error('Error capturing audit-log.png:', err);
      }
    }

    if (shouldCapture('pinentry-settings')) {
      try {
        await page.click('button[aria-label="Settings"]');
        await page.waitForTimeout(400);
        await page.click('text="GPG Pinentry"');
        await page.waitForTimeout(500);
        await assertNoSeasonalEffects(page, 'pinentry-settings.png');
        await page.screenshot({ path: path.join(docsAssetsDir, 'pinentry-settings.png') });
        console.log('Captured pinentry-settings.png');
      } catch (err) {
        console.error('Error capturing pinentry-settings.png:', err);
      }
    }
    await dashCtx.close();
  }

  // 4. Quick Access View
  if (shouldCapture('quick-access')) {
    const qaCtx = await createContext({ width: 600, height: 450 });
    const pageQA = await qaCtx.newPage();
    pageQA.on('console', msg => console.log('QA PAGE LOG:', msg.text()));
    pageQA.on('pageerror', err => console.log('QA PAGE ERROR:', err.message));

    await mockApis(pageQA);
    await pageQA.goto(`${fileUrl}#/quick-access`);
    await pageQA.waitForTimeout(800);
    try {
      await pageQA.fill('input[placeholder*="Search"]', 'netflix');
      await pageQA.waitForTimeout(400);
    } catch (err) {
      console.error('Error filling input in quick access:', err);
    }
    await assertNoSeasonalEffects(pageQA, 'quick-access.png');
    await pageQA.screenshot({ path: path.join(docsAssetsDir, 'quick-access.png'), omitBackground: true });
    console.log('Captured quick-access.png');
    await qaCtx.close();
  }

  // 4b. Instant Create View (Quick Access with /new domain user)
  if (shouldCapture('instant-create')) {
    const icCtx = await createContext({ width: 600, height: 450 });
    const pageIC = await icCtx.newPage();
    pageIC.on('console', msg => console.log('IC PAGE LOG:', msg.text()));
    pageIC.on('pageerror', err => console.log('IC PAGE ERROR:', err.message));

    await mockApis(pageIC);
    await pageIC.goto(`${fileUrl}#/quick-access`);
    await pageIC.waitForTimeout(800);
    try {
      await pageIC.fill('input[placeholder*="Search"]', '/new github.com alex@void.dev');
      await pageIC.waitForTimeout(400);
    } catch (err) {
      console.error('Error filling input in instant create:', err);
    }
    await assertNoSeasonalEffects(pageIC, 'instant-create.png');
    await pageIC.screenshot({ path: path.join(docsAssetsDir, 'instant-create.png'), omitBackground: true });
    console.log('Captured instant-create.png');
    await icCtx.close();
  }

  // 4c. Quick Create Popup View
  if (shouldCapture('quick-create')) {
    const qcCtx = await createContext({ width: 560, height: 420 });
    const pageQC = await qcCtx.newPage();
    pageQC.on('console', msg => console.log('QC PAGE LOG:', msg.text()));
    pageQC.on('pageerror', err => console.log('QC PAGE ERROR:', err.message));

    await mockApis(pageQC);
    await pageQC.goto(`${fileUrl}#/quick-create`);
    await pageQC.waitForTimeout(800);
    const measuredHeight = await pageQC.evaluate(() => {
      const card = document.querySelector('.glass-panel');
      if (!card) return 420;
      return Math.ceil(card.getBoundingClientRect().height) + 16;
    });
    await pageQC.setViewportSize({ width: 560, height: measuredHeight });
    await pageQC.waitForTimeout(300);
    await assertNoSeasonalEffects(pageQC, 'quick-create.png');
    await pageQC.screenshot({ path: path.join(docsAssetsDir, 'quick-create.png'), omitBackground: true });
    console.log(`Captured quick-create.png (560x${measuredHeight} @2x)`);
    await qcCtx.close();
  }

  // 5. Pwgen View
  if (shouldCapture('pwgen')) {
    const pwCtx = await createContext({ width: 400, height: 220 });
    const pagePw = await pwCtx.newPage();
    pagePw.on('console', msg => console.log('PWGEN PAGE LOG:', msg.text()));
    pagePw.on('pageerror', err => console.log('PWGEN PAGE ERROR:', err.message));

    await mockApis(pagePw);
    await pagePw.goto(`${fileUrl}#/pwgen`);
    await pagePw.waitForTimeout(800);
    await assertNoSeasonalEffects(pagePw, 'pwgen.png');
    await pagePw.screenshot({ path: path.join(docsAssetsDir, 'pwgen.png'), omitBackground: true });
    console.log('Captured pwgen.png');
    await pwCtx.close();
  }

  // 6. Pinentry Unlock View
  if (shouldCapture('pinentry')) {
    const pinCtx = await createContext({ width: 460, height: 360 });
    const pagePin = await pinCtx.newPage();
    pagePin.on('console', msg => console.log('PINENTRY PAGE LOG:', msg.text()));
    pagePin.on('pageerror', err => console.log('PINENTRY PAGE ERROR:', err.message));

    await mockApis(pagePin, {
      pinentryPrompt: {
        action: 'getpin',
        title: 'Void Pinentry — Unlock GPG Key',
        desc: 'Please enter the passphrase to unlock this OpenPGP key:\n"David Rivera <david@duhruh.com>"\nID 8A4F9C2E1B7D0356 (4096-bit RSA)',
        prompt: 'Passphrase:',
        error: '',
        okLabel: '_Unlock',
        cancelLabel: '_Cancel',
        notOkLabel: '',
        repeatPrompt: '',
        repeatError: '',
        qualityBar: '',
        keyInfo: 'n/8A4F9C2E1B7D0356',
      },
    });
    await pagePin.goto(`${fileUrl}#/pinentry`);
    await pagePin.waitForTimeout(600);
    try {
      await pagePin.fill('input[type="password"]', 'correct-horse-battery-staple');
      await pagePin.waitForTimeout(400);
    } catch (err) {
      console.error('Error filling pinentry password:', err);
    }
    await assertNoSeasonalEffects(pagePin, 'pinentry.png');
    await pagePin.screenshot({ path: path.join(docsAssetsDir, 'pinentry.png'), omitBackground: true });
    console.log('Captured pinentry.png');
    await pinCtx.close();
  }

  // 7. Pinentry New Passphrase / Quality Meter View
  if (shouldCapture('pinentry-create')) {
    const pinCreateCtx = await createContext({ width: 460, height: 450 });
    const pagePinCreate = await pinCreateCtx.newPage();
    pagePinCreate.on('console', msg => console.log('PINENTRY-CREATE PAGE LOG:', msg.text()));
    pagePinCreate.on('pageerror', err => console.log('PINENTRY-CREATE PAGE ERROR:', err.message));

    await mockApis(pagePinCreate, {
      pinentryPrompt: {
        action: 'getpin',
        title: 'Void Pinentry — New Passphrase',
        desc: 'Please enter a new passphrase to protect your OpenPGP key:\n"David Rivera <david@duhruh.com>"',
        prompt: 'New Passphrase:',
        error: '',
        okLabel: '_Set Passphrase',
        cancelLabel: '_Cancel',
        notOkLabel: '',
        repeatPrompt: 'Repeat Passphrase:',
        repeatError: 'Passphrases do not match',
        qualityBar: 'Passphrase Quality:',
        keyInfo: 'n/8A4F9C2E1B7D0356',
      },
    });
    await pagePinCreate.goto(`${fileUrl}#/pinentry`);
    await pagePinCreate.waitForTimeout(600);
    try {
      const pwInputs = pagePinCreate.locator('input[type="password"]');
      await pwInputs.nth(0).fill('V0id-Str0ng!Passphrase#2026');
      await pwInputs.nth(1).fill('V0id-Str0ng!Passphrase#2026');
      await pagePinCreate.waitForTimeout(400);
    } catch (err) {
      console.error('Error filling pinentry-create passwords:', err);
    }
    await assertNoSeasonalEffects(pagePinCreate, 'pinentry-create.png');
    await pagePinCreate.screenshot({ path: path.join(docsAssetsDir, 'pinentry-create.png'), omitBackground: true });
    console.log('Captured pinentry-create.png');
    await pinCreateCtx.close();
  }

  // 8. Pinentry Confirm Dialog View
  if (shouldCapture('pinentry-confirm')) {
    const pinConfirmCtx = await createContext({ width: 460, height: 300 });
    const pagePinConfirm = await pinConfirmCtx.newPage();
    pagePinConfirm.on('console', msg => console.log('PINENTRY-CONFIRM PAGE LOG:', msg.text()));
    pagePinConfirm.on('pageerror', err => console.log('PINENTRY-CONFIRM PAGE ERROR:', err.message));

    await mockApis(pagePinConfirm, {
      pinentryPrompt: {
        action: 'confirm',
        title: 'Void Pinentry — Confirm Action',
        desc: 'Allow access to secret key for signing?\n"David Rivera <david@duhruh.com>"\nID 8A4F9C2E1B7D0356',
        prompt: '',
        error: '',
        okLabel: '_Allow',
        cancelLabel: '_Cancel',
        notOkLabel: '_Deny',
        repeatPrompt: '',
        repeatError: '',
        qualityBar: '',
        keyInfo: 'n/8A4F9C2E1B7D0356',
      },
    });
    await pagePinConfirm.goto(`${fileUrl}#/pinentry`);
    await pagePinConfirm.waitForTimeout(600);
    await assertNoSeasonalEffects(pagePinConfirm, 'pinentry-confirm.png');
    await pagePinConfirm.screenshot({ path: path.join(docsAssetsDir, 'pinentry-confirm.png'), omitBackground: true });
    console.log('Captured pinentry-confirm.png');
    await pinConfirmCtx.close();
  }

  // 8b. Void Gatekeeper Agent Consent View
  if (shouldCapture('gatekeeper-consent')) {
    const gkCtx = await createContext({ width: 480, height: 560 });
    const pageGk = await gkCtx.newPage();
    pageGk.on('console', msg => console.log('GATEKEEPER PAGE LOG:', msg.text()));
    pageGk.on('pageerror', err => console.log('GATEKEEPER PAGE ERROR:', err.message));

    await mockApis(pageGk, {
      gatekeeperPrompt: {
        id: 'gk-consent-demo',
        mode: 'agent-consent',
        caller: {
          pid: 14210,
          processName: 'codex-agent',
          executablePath: '/usr/local/bin/codex',
          verified: true,
          transport: 'unix-socket',
          parentChain: [{ pid: 9012, processName: 'zsh' }],
        },
        payload: {
          targetHandle: 'void://work/openai-api-key',
          allowedHosts: ['api.openai.com'],
          injectMode: 'http_header',
          requestedTtlSeconds: 600,
          requireTouch: true,
          reason: 'Execute scoped HTTPS request with injected bearer auth',
        },
        intentSummary: {
          summary: 'Scoped HTTPS request to api.openai.com with injected bearer header',
          riskLevel: 'low',
          signals: ['host_verified', 'read_only'],
        },
      },
    });
    await pageGk.goto(`${fileUrl}#/gatekeeper`);
    await pageGk.waitForTimeout(900);
    const measuredHeight = await pageGk.evaluate(() => {
      const card = document.querySelector('[data-testid="gatekeeper-card"]') || document.querySelector('.glass-panel') || document.body.firstElementChild;
      if (!card) return 560;
      return Math.max(480, Math.ceil(card.getBoundingClientRect().height) + 24);
    });
    await pageGk.setViewportSize({ width: 480, height: measuredHeight });
    await pageGk.waitForTimeout(250);
    await assertNoSeasonalEffects(pageGk, 'gatekeeper-consent.png');
    await pageGk.screenshot({ path: path.join(docsAssetsDir, 'gatekeeper-consent.png'), omitBackground: true });
    console.log(`Captured gatekeeper-consent.png (480x${measuredHeight} @2x)`);
    await gkCtx.close();
  }

  // 9. Update Splash View
  if (shouldCapture('update-splash')) {
    const splashCtx = await createContext({ width: 340, height: 380 });
    const pageSplash = await splashCtx.newPage();
    pageSplash.on('console', msg => console.log('SPLASH PAGE LOG:', msg.text()));
    pageSplash.on('pageerror', err => console.log('SPLASH PAGE ERROR:', err.message));

    await mockApis(pageSplash, {
      updateStatus: {
        phase: 'downloading',
        currentVersion: '2.1.0',
        targetVersion: pkgVersion,
        progress: 68,
        message: `Downloading Void v${pkgVersion}...`,
        isManagedInstall: true,
      },
    });
    await pageSplash.goto(`${fileUrl}#/splash`);
    await pageSplash.waitForTimeout(700);
    await assertNoSeasonalEffects(pageSplash, 'update-splash.png');
    await pageSplash.screenshot({ path: path.join(docsAssetsDir, 'update-splash.png'), omitBackground: true });
    console.log('Captured update-splash.png');
    await splashCtx.close();
  }

  // 10. TOTP & Google Authenticator Transfer Marketing Screenshots
  if (
    shouldCapture('totp-dashboard') ||
    shouldCapture('totp-edit') ||
    shouldCapture('totp-qr-sync') ||
    shouldCapture('totp-import') ||
    shouldCapture('totp-export')
  ) {
    const totpFixtures = await buildTotpFixtures();

    const selectGithubSecret = async (page) => {
      const workFolder = page.locator('.nav-tree-item >> text="work"');
      await workFolder.click();
      await page.waitForTimeout(250);
      const infraFolder = page.locator('.nav-tree-item >> text="infra"');
      await infraFolder.click();
      await page.waitForTimeout(250);
      const secretItem = page.locator('text="github-deploy-key"');
      await secretItem.click();
      await page.waitForTimeout(500);
    };

    if (shouldCapture('totp-dashboard') || shouldCapture('totp-edit') || shouldCapture('totp-qr-sync')) {
      const totpCtx = await createContext({ width: 1180, height: 740 });
      const page = await totpCtx.newPage();
      page.on('pageerror', err => console.log('TOTP PAGE ERROR:', err.message));

      await mockApis(page, { includeTotp: true, totpFixtures });
      await page.goto(`${fileUrl}#/dashboard`);
      await page.waitForTimeout(1000);
      await selectGithubSecret(page);
      await assertNoSeasonalEffects(page, 'totp-dashboard.png');

      if (shouldCapture('totp-dashboard')) {
        await page.screenshot({ path: path.join(docsAssetsDir, 'totp-dashboard.png') });
        console.log('Captured totp-dashboard.png');
      }

      if (shouldCapture('totp-qr-sync')) {
        await page.click('button[aria-label="Show TOTP QR code"]');
        await page.waitForTimeout(500);
        const dialogPaper = page.locator('.MuiDialog-paper');
        await dialogPaper.screenshot({ path: path.join(docsAssetsDir, 'totp-qr-sync.png') });
        console.log('Captured totp-qr-sync.png');
        await page.click('.MuiDialogActions-root button:has-text("Close")');
        await page.waitForTimeout(250);
      }

      if (shouldCapture('totp-edit')) {
        await page.click('button.MuiButton-outlined:has-text("Edit")');
        await page.waitForTimeout(350);
        await page.click('button:has-text("Advanced")');
        await page.waitForTimeout(450);
        await page.locator('label:has-text("Period (sec)")').scrollIntoViewIfNeeded();
        await page.waitForTimeout(250);
        await assertNoSeasonalEffects(page, 'totp-edit.png');
        await page.screenshot({ path: path.join(docsAssetsDir, 'totp-edit.png') });
        console.log('Captured totp-edit.png');
      }

      await totpCtx.close();
    }

    if (shouldCapture('totp-import') || shouldCapture('totp-export')) {
      const migCtx = await createContext({ width: 1180, height: 1120 });
      const page = await migCtx.newPage();
      page.on('pageerror', err => console.log('TOTP MIGRATION PAGE ERROR:', err.message));

      await mockApis(page, { includeTotp: true, totpFixtures });
      await page.goto(`${fileUrl}#/dashboard`);
      await page.waitForTimeout(1000);
      await assertNoSeasonalEffects(page, 'totp-migration');

      await page.click('button[aria-label="Google Authenticator Sync"]');
      await page.waitForTimeout(400);

      if (shouldCapture('totp-import')) {
        await page.fill('.MuiDialog-paper input[type="text"]', totpFixtures.importMigrationUri);
        await page.click('.MuiDialog-paper button:has-text("Decode")');
        await page.waitForTimeout(600);
        const dialogPaper = page.locator('.MuiDialog-paper');
        await dialogPaper.screenshot({ path: path.join(docsAssetsDir, 'totp-import.png') });
        console.log('Captured totp-import.png');
      }

      if (shouldCapture('totp-export')) {
        await page.click('[role="tab"]:has-text("Export to Google Authenticator")');
        await page.waitForTimeout(350);
        await page.locator('.MuiDialog-paper >> text="work/infra/github-deploy-key"').click();
        await page.locator('.MuiDialog-paper >> text="work/infra/aws-prod"').click();
        await page.locator('.MuiDialog-paper >> text="personal/gaming/steam"').click();
        await page.waitForTimeout(250);
        await page.click('.MuiDialog-paper button:has-text("Generate Transfer QR")');
        await page.waitForTimeout(600);
        await page.locator('.MuiDialog-paper .MuiAlert-root').scrollIntoViewIfNeeded();
        await page.waitForTimeout(200);
        const dialogPaper = page.locator('.MuiDialog-paper');
        await dialogPaper.screenshot({ path: path.join(docsAssetsDir, 'totp-export.png') });
        console.log('Captured totp-export.png');
      }

      await migCtx.close();
    }
  }

  await browser.close();
}

capture().catch((err) => {
  console.error(err);
  process.exit(1);
});
