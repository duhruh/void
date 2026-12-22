const { chromium } = require('@playwright/test');
const path = require('path');
const fs = require('fs');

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

  // Setup HTML path
  const indexPath = path.resolve(__dirname, '../dist/index.html');
  const fileUrl = `file://${indexPath}`;

  // Helper to mock APIs
  const mockApis = async (page) => {
    // Intercept and block Google Fonts requests to prevent hanging offline
    await page.route('**/*', (route) => {
      const url = route.request().url();
      if (url.includes('fonts.googleapis.com') || url.includes('fonts.gstatic.com')) {
        route.abort();
      } else {
        route.continue();
      }
    });

    await page.addInitScript(() => {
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

      window.gopass = {
        listSecrets: () => Promise.resolve([
          'personal/banking/chase',
          'personal/entertainment/netflix',
          'work/infra/aws-root',
        ]),
        showSecret: (path) => Promise.resolve({
          password: 'sUp3r-S3cr3t-P@ssw0rd-2026!',
          metadata: { username: 'void_user', url: 'https://github.com/duhruh/void', created: '2026-05-30' },
          rawBody: `## Secure Notes\nThis is a secure note for **${path}**.\n- You can use markdown here.\n- Custom HSL accent colors apply automatically.`,
        }),
        insertSecret: () => Promise.resolve(),
        quickCreateSecret: () => Promise.resolve(),
        deleteSecret: () => Promise.resolve(),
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
        getVersion: () => Promise.resolve('1.1.6'),
        checkForUpdates: () => Promise.resolve({ updateAvailable: false }),
        installUpdate: () => Promise.resolve(),
        onUpdateProgress: (cb) => () => {},
        onSecretsChanged: (cb) => () => {},
      };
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
        onShowQuickAccess: (cb) => () => {},
        onShowQuickCreate: (cb) => () => {},
        onDashboardAction: (cb) => () => {},
        onShowPwgen: (cb) => () => {},
      };
      window.config = {
        loadConfig: () => {
          const now = Date.now();
          return Promise.resolve({
            version: '1.0.3',
            application: {
              start_at_login: false,
              hide_on_blur: true,
              clipboard_purge_delay_seconds: 45,
              global_hotkey: 'Ctrl+Shift+P',
              show_dashboard_on_startup: true,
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
            theme: {
              mode: 'dark',
              profile: 'custom',
              allow_dynamic_system_accent: true,
              custom_profile_seed: {
                light: { seed_color: '#6750A4', tokens: {} },
                dark: { seed_color: '#D0BCFF', tokens: {} },
              },
            },
            void_drops: [
              {
                sessionId: 'session-1',
                name: 'chase-credentials.txt',
                isFile: true,
                size: 245,
                created: now - 600000,
                expiresAt: now + 3000000,
                url: 'https://duhruh.me/void/drop.html#void-rtdb.firebaseio.com.session-1.aeskey',
                status: 'pending',
                maxAccess: 1,
                accessCount: 0,
              },
              {
                sessionId: 'session-2',
                name: 'Secure Vault Shared Note',
                isFile: false,
                size: 45,
                created: now - 1800000,
                expiresAt: now + 1800000,
                url: 'https://duhruh.me/void/drop.html#void-rtdb.firebaseio.com.session-2.aeskey',
                status: 'consumed',
                consumedAt: now - 1200000,
                maxAccess: 3,
                accessCount: 3,
              }
            ]
          });
        },
        saveConfig: () => Promise.resolve(),
        onConfigChanged: (cb) => () => {},
      };
      window.clipboard = {
        writeText: () => Promise.resolve(),
      };
    });
  };

  // 1. Dashboard View & Void Drop
  if (shouldCapture('dashboard') || shouldCapture('void-drop')) {
    const page = await browser.newPage();
    page.on('console', msg => console.log('DASHBOARD PAGE LOG:', msg.text()));
    page.on('pageerror', err => console.log('DASHBOARD PAGE ERROR:', err.message));

    await mockApis(page);
    await page.goto(`${fileUrl}#/dashboard`);
    await page.setViewportSize({ width: 1024, height: 700 });
    await page.waitForTimeout(1000); // let animations settle
    if (shouldCapture('dashboard')) {
      // Expand tree elements
      try {
        const personalFolder = page.locator('.nav-tree-item >> text="personal"');
        await personalFolder.click();
        await page.waitForTimeout(300);
        
        const bankingFolder = page.locator('.nav-tree-item >> text="banking"');
        await bankingFolder.click();
        await page.waitForTimeout(300);
        
        const secretItem = page.locator('text="chase"');
        await secretItem.click();
        await page.waitForTimeout(500); // let secret load
      } catch (err) {
        console.error('Error selecting elements in tree:', err);
      }
      await page.screenshot({ path: path.join(docsAssetsDir, 'dashboard.png') });
      console.log('Captured dashboard.png');
    }

    if (shouldCapture('void-drop')) {
      // Click the Void Drop rail button to switch tabs and capture Void Drop screen
      try {
        await page.click('button[aria-label="Void Drop"]');
        await page.waitForTimeout(1000); // let transition settle
        await page.screenshot({ path: path.join(docsAssetsDir, 'void-drop.png') });
        console.log('Captured void-drop.png');
      } catch (err) {
        console.error('Error switching to Void Drop tab:', err);
      }
    }
    await page.close();
  }

  // 2. Quick Access View
  if (shouldCapture('quick-access')) {
    const pageQA = await browser.newPage();
    pageQA.on('console', msg => console.log('QA PAGE LOG:', msg.text()));
    pageQA.on('pageerror', err => console.log('QA PAGE ERROR:', err.message));

    await mockApis(pageQA);
    await pageQA.goto(`${fileUrl}#/quick-access`);
    await pageQA.setViewportSize({ width: 600, height: 450 });
    await pageQA.waitForTimeout(1000);
    // Type 'netflix' in search to show a filtered search
    try {
      await pageQA.fill('input[placeholder*="Search"]', 'netflix');
      await pageQA.waitForTimeout(500);
    } catch (err) {
      console.error('Error filling input in quick access:', err);
    }
    await pageQA.screenshot({ path: path.join(docsAssetsDir, 'quick-access.png'), omitBackground: true });
    console.log('Captured quick-access.png');
    await pageQA.close();
  }

  // 3. Instant Create View (Quick Access with /new domain user)
  if (shouldCapture('instant-create')) {
    const pageIC = await browser.newPage();
    pageIC.on('console', msg => console.log('IC PAGE LOG:', msg.text()));
    pageIC.on('pageerror', err => console.log('IC PAGE ERROR:', err.message));

    await mockApis(pageIC);
    await pageIC.goto(`${fileUrl}#/quick-access`);
    await pageIC.setViewportSize({ width: 600, height: 450 });
    await pageIC.waitForTimeout(1000);
    try {
      await pageIC.fill('input[placeholder*="Search"]', '/new github.com alex@void.dev');
      await pageIC.waitForTimeout(500);
    } catch (err) {
      console.error('Error filling input in instant create:', err);
    }
    await pageIC.screenshot({ path: path.join(docsAssetsDir, 'instant-create.png'), omitBackground: true });
    console.log('Captured instant-create.png');
    await pageIC.close();
  }

  // 4. Quick Create Popup View
  if (shouldCapture('quick-create')) {
    const pageQC = await browser.newPage();
    pageQC.on('console', msg => console.log('QC PAGE LOG:', msg.text()));
    pageQC.on('pageerror', err => console.log('QC PAGE ERROR:', err.message));

    await mockApis(pageQC);
    await pageQC.setViewportSize({ width: 560, height: 420 });
    await pageQC.goto(`${fileUrl}#/quick-create`);
    await pageQC.waitForTimeout(1000);
    const measuredHeight = await pageQC.evaluate(() => {
      const card = document.querySelector('.glass-panel');
      if (!card) return 420;
      return Math.ceil(card.getBoundingClientRect().height) + 16;
    });
    await pageQC.setViewportSize({ width: 560, height: measuredHeight });
    await pageQC.waitForTimeout(300);
    await pageQC.screenshot({ path: path.join(docsAssetsDir, 'quick-create.png'), omitBackground: true });
    console.log(`Captured quick-create.png (560x${measuredHeight})`);
    await pageQC.close();
  }

  // 5. Pwgen View
  if (shouldCapture('pwgen')) {
    const pagePw = await browser.newPage();
    pagePw.on('console', msg => console.log('PWGEN PAGE LOG:', msg.text()));
    pagePw.on('pageerror', err => console.log('PWGEN PAGE ERROR:', err.message));

    await mockApis(pagePw);
    await pagePw.goto(`${fileUrl}#/pwgen`);
    await pagePw.setViewportSize({ width: 400, height: 220 });
    await pagePw.waitForTimeout(1000);
    await pagePw.screenshot({ path: path.join(docsAssetsDir, 'pwgen.png'), omitBackground: true });
    console.log('Captured pwgen.png');
    await pagePw.close();
  }

  await browser.close();
}

capture().catch(console.error);

