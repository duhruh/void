vi.mock('pdfjs-dist/build/pdf.worker.min.mjs?raw', () => ({ default: '' }));

vi.mock('react-pdf', () => {
  return {
    Document: ({ children }: any) => <div data-testid="mock-pdf-document">{children}</div>,
    Page: ({ pageNumber }: any) => <div data-testid="mock-pdf-page">Page {pageNumber}</div>,
    pdfjs: {
      GlobalWorkerOptions: {
        workerSrc: '',
      },
    },
  };
});

import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import Dashboard from './Dashboard';

describe('Dashboard Component', () => {
  const mockConfig = {
    version: '1.0.0',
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
    theme: { mode: 'system', seasonal_effects: 'off' }
  } as any;

  const mockSetConfig = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();

    // Mock localStorage
    const store: Record<string, string> = {};
    const mockLocalStorage = {
      getItem: vi.fn((key) => store[key] || null),
      setItem: vi.fn((key, value) => { store[key] = value.toString(); }),
      removeItem: vi.fn((key) => { delete store[key]; }),
      clear: vi.fn(() => { for (const k in store) delete store[k]; }),
      length: 0,
      key: vi.fn((idx) => Object.keys(store)[idx] || null),
    };
    Object.defineProperty(window, 'localStorage', {
      value: mockLocalStorage,
      writable: true,
      configurable: true,
    });

    window.clipboard = undefined as any;
    window.vault = undefined;
    window.windowControl = undefined as any;
    window.gopass = {
      listSecrets: vi.fn().mockResolvedValue([
        'personal/banking/chase',
        'personal/entertainment/netflix',
        'work/infra/aws-root',
      ]),
      showSecret: vi.fn().mockResolvedValue({
        password: 'mypassword123',
        metadata: { username: 'testuser', url: 'https://test.com' },
        rawBody: 'secure notes content',
      }),
      insertSecret: vi.fn().mockResolvedValue(undefined),
      deleteSecret: vi.fn().mockResolvedValue(undefined),
      mergeSecrets: vi.fn().mockResolvedValue({
        destinationPath: 'personal/banking/chase',
        sourcePath: 'personal/entertainment/netflix',
        deletedSource: true,
      }),
      moveSecret: vi.fn().mockResolvedValue(undefined),
      moveSecrets: vi.fn().mockResolvedValue({ moved: [], failed: [] }),
      syncSecrets: vi.fn().mockResolvedValue(undefined),
      listMounts: vi.fn().mockResolvedValue([
        { alias: 'root', path: '/mock/root', isRoot: true }
      ]),
      addMount: vi.fn().mockResolvedValue(undefined),
      removeMount: vi.fn().mockResolvedValue(undefined),
      readBinarySecret: vi.fn().mockResolvedValue(''),
      importBinarySecret: vi.fn().mockResolvedValue(undefined),
      exportBinarySecret: vi.fn().mockResolvedValue(undefined),
      getVersion: vi.fn().mockResolvedValue('1.0.2'),
      checkForUpdates: vi.fn().mockResolvedValue({ updateAvailable: false }),
      installUpdate: vi.fn().mockResolvedValue(undefined),
      onUpdateProgress: vi.fn().mockReturnValue(vi.fn()),
    };

    window.config = {
      loadConfig: vi.fn().mockResolvedValue(mockConfig),
      saveConfig: vi.fn().mockResolvedValue(undefined),
      onConfigChanged: vi.fn().mockReturnValue(vi.fn()),
    };

    window.pinentry = {
      getActivePrompt: vi.fn().mockResolvedValue(null),
      onPrompt: vi.fn().mockReturnValue(vi.fn()),
      respond: vi.fn().mockResolvedValue(undefined),
      getStatus: vi.fn().mockResolvedValue({
        enabled: true,
        launchWhenClosed: true,
        gpgAvailable: true,
        active: true,
        binaryExists: true,
        binaryPath: '/mock/pinentry',
        installedVersion: '1.0.2',
        configuredPinentry: '/mock/pinentry',
        homedir: '/mock/.gnupg',
      }),
      testPrompt: vi.fn().mockResolvedValue({ ok: true }),
    };
  });

  it('renders navigation folders tree and secret list in pane 2', async () => {
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    // Verify folder hierarchy
    expect(screen.getByText('personal')).toBeInTheDocument();
    expect(screen.getByText('work')).toBeInTheDocument();

    // Select personal/banking folder (rendered as "banking")
    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });

    // Secrets in folder should display in Pane 2 (but not work folder secrets)
    expect(screen.queryByText('chase')).toBeInTheDocument();
    expect(screen.queryByText('aws-root')).not.toBeInTheDocument();
  });

  it('loads and displays details when a secret is clicked', async () => {
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    // Select banking folder
    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });

    // Click secret
    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });

    expect(window.gopass.showSecret).toHaveBeenCalledWith('personal/banking/chase');

    // Pane 3 should display secret path and detail editor fields
    expect(screen.getAllByText('personal/banking/chase')[0]).toBeInTheDocument();
    expect(screen.getByDisplayValue('testuser')).toBeInTheDocument();
    expect(screen.getByText('secure notes content')).toBeInTheDocument();
  });

  it('triggers git sync when Sync button is clicked', async () => {
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    const syncButton = screen.getByText('Sync Now');
    await act(async () => {
      fireEvent.click(syncButton);
    });

    expect(window.gopass.syncSecrets).toHaveBeenCalled();
  });

  it('renders custom menu bar and opens help menu options', async () => {
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    // Check menu buttons exist in custom title bar
    expect(screen.getByText('File')).toBeInTheDocument();
    expect(screen.getByText('Edit')).toBeInTheDocument();
    expect(screen.getByText('Help')).toBeInTheDocument();

    // Click Help to open menu dropdown
    const helpButton = screen.getByText('Help');
    await act(async () => {
      fireEvent.click(helpButton);
    });

    // About item should show up in menu
    expect(screen.getByText('About')).toBeInTheDocument();
  });

  it('renders image previews correctly for image file secrets', async () => {
    window.gopass.showSecret = vi.fn().mockResolvedValue({
      password: '[Void Secure File]',
      metadata: {
        'Content-Disposition': 'attachment; filename="screenshot.png"',
        'Content-Transfer-Encoding': 'Base64',
        'mimeType': 'image/png',
        'size': '1024',
      },
      rawBody: '',
    });
    window.gopass.readBinarySecret = vi.fn().mockResolvedValue('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==');

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getAllByText('banking')[0]);
    });

    await act(async () => {
      fireEvent.click(screen.getAllByText('chase')[0]);
    });

    expect(await screen.findByText('screenshot.png')).toBeInTheDocument();
    expect(screen.getByText('Download File')).toBeInTheDocument();
    
    const img = await screen.findByRole('img', { name: /preview/i });
    expect(img).toBeInTheDocument();
    expect(img).toHaveAttribute('src', expect.stringContaining('data:image/png;base64,'));
  });

  it('renders pdf document preview correctly for PDF secrets', async () => {
    window.gopass.showSecret = vi.fn().mockResolvedValue({
      password: '[Void Secure File]',
      metadata: {
        'Content-Disposition': 'attachment; filename="document.pdf"',
        'mimeType': 'application/pdf',
      },
      rawBody: '',
    });
    window.gopass.readBinarySecret = vi.fn().mockResolvedValue(btoa('%PDF-1.4\n'));

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getAllByText('banking')[0]);
    });

    await act(async () => {
      fireEvent.click(screen.getAllByText('chase')[0]);
    });

    expect(await screen.findByText('document.pdf')).toBeInTheDocument();
    expect(screen.getByText('Download File')).toBeInTheDocument();
    expect(await screen.findByTestId('mock-pdf-document')).toBeInTheDocument();
  });

  it('renders flat text file contents correctly for plain text secrets', async () => {
    window.gopass.showSecret = vi.fn().mockResolvedValue({
      password: '[Void Secure File]',
      metadata: {
        'Content-Disposition': 'attachment; filename="system.log"',
        'mimeType': 'text/plain',
      },
      rawBody: '',
    });
    window.gopass.readBinarySecret = vi.fn().mockResolvedValue('U3lzdGVtIHN0YXJ0ZWQgc3VjY2Vzc2Z1bGx5');

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getAllByText('banking')[0]);
    });

    await act(async () => {
      fireEvent.click(screen.getAllByText('chase')[0]);
    });

    expect(await screen.findByText('system.log')).toBeInTheDocument();
    expect(screen.getByText('Download File')).toBeInTheDocument();
    expect(await screen.findByText('File Contents (Plain Text)')).toBeInTheDocument();
    expect(screen.getByText('System started successfully')).toBeInTheDocument();
  });

  it('renders pulsing update button in title bar when update is available', async () => {
    window.gopass.checkForUpdates = vi.fn().mockResolvedValue({
      updateAvailable: true,
      version: '1.0.3',
      url: 'https://github.com/duhruh/void/releases/download/v1.0.3/Void-1.0.3.exe',
    });

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    expect(await screen.findByText('Update Available')).toBeInTheDocument();
  });

  it('renders Restart to Update button when update is staged and ready', async () => {
    window.gopass.checkForUpdates = vi.fn().mockResolvedValue({
      updateAvailable: true,
      version: '1.0.3',
      status: {
        phase: 'ready',
        currentVersion: '1.0.2',
        targetVersion: '1.0.3',
        progress: 100,
        message: 'Void v1.0.3 is ready to install',
      },
    });

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    expect(await screen.findByText('Restart to Update')).toBeInTheDocument();
  });

  it('keeps spinner visible and shows patching status copy in Update Dialog during download', async () => {
    let statusListener: ((status: any) => void) | null = null;
    window.gopass.checkForUpdates = vi.fn().mockResolvedValue({
      updateAvailable: true,
      version: '1.4.1',
      status: {
        phase: 'available',
        currentVersion: '1.4.0',
        targetVersion: '1.4.1',
        message: 'Update v1.4.1 available',
      },
    });
    window.gopass.onUpdateStatus = vi.fn((cb: any) => {
      statusListener = cb;
      return vi.fn();
    });

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    const updateButton = await screen.findByText('Update Available');
    await act(async () => {
      fireEvent.click(updateButton);
    });

    expect(statusListener).toBeTruthy();

    await act(async () => {
      statusListener?.({
        phase: 'downloading',
        currentVersion: '1.4.0',
        targetVersion: '1.4.1',
        progress: 70,
        message: 'Downloading Void v1.4.1...',
      });
    });

    expect(screen.getByText('Downloading Update')).toBeInTheDocument();
    expect(screen.getByText('Downloading Void v1.4.1... 70%')).toBeInTheDocument();
    expect(
      screen.getByText('You can keep working — the download will finish in the background.')
    ).toBeInTheDocument();
    const downloadDialog = screen.getByRole('dialog');
    expect(within(downloadDialog).getByTestId('void-singularity')).toHaveAttribute('data-variant', 'horizon-progress');
    expect(within(downloadDialog).getByTestId('void-singularity')).toHaveAttribute('data-progress', '0.7');

    await act(async () => {
      statusListener?.({
        phase: 'downloading',
        currentVersion: '1.4.0',
        targetVersion: '1.4.1',
        progress: 76,
        message: 'Applying patch & verifying Void v1.4.1...',
      });
    });

    expect(screen.getByText('Preparing Update')).toBeInTheDocument();
    expect(screen.getByText('Applying patch & verifying Void v1.4.1... 76%')).toBeInTheDocument();
    expect(
      screen.getByText('Applying delta patch and verifying integrity — almost ready.')
    ).toBeInTheDocument();
    const patchDialog = screen.getByRole('dialog');
    expect(within(patchDialog).getByTestId('void-singularity')).toHaveAttribute('data-variant', 'horizon-progress');
    expect(within(patchDialog).getByTestId('void-singularity')).toHaveAttribute('data-progress', '0.76');
  });

  it('handles dashboard:action create handoff with pre-filled draft', async () => {
    let actionCallback: ((action: any) => void) | null = null;
    window.windowControl = {
      ...(window.windowControl || {}),
      onDashboardAction: vi.fn((cb: any) => {
        actionCallback = cb;
        return vi.fn();
      }),
      openQuickCreate: vi.fn().mockResolvedValue(undefined),
    } as any;

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    expect(actionCallback).toBeDefined();

    await act(async () => {
      actionCallback!({
        action: 'create',
        draft: {
          type: 'website',
          domain: 'stripe.com',
          username: 'dev@acme.com',
          path: 'websites/stripe.com/dev@acme.com',
          password: 'DraftPassword1234567890',
          metadata: { username: 'dev@acme.com', url: 'https://stripe.com' },
        },
      });
    });

    expect(screen.getByText('Create New Secret')).toBeInTheDocument();
    expect(screen.getByLabelText(/Secret Path/i)).toHaveValue('websites/stripe.com/dev@acme.com');
    expect(screen.getByDisplayValue('DraftPassword1234567890')).toBeInTheDocument();
    expect(screen.getByDisplayValue('dev@acme.com')).toBeInTheDocument();
    expect(screen.getByDisplayValue('https://stripe.com')).toBeInTheDocument();
  });

  it('handles dashboard:action edit to select secret even after mount', async () => {
    let actionCallback: ((action: any) => void) | null = null;
    window.windowControl = {
      ...(window.windowControl || {}),
      onDashboardAction: vi.fn((cb: any) => {
        actionCallback = cb;
        return vi.fn();
      }),
      openQuickCreate: vi.fn().mockResolvedValue(undefined),
    } as any;

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      actionCallback!({ action: 'edit', path: 'personal/banking/chase' });
    });

    expect(window.gopass.showSecret).toHaveBeenCalledWith('personal/banking/chase');
  });

  it('opens Quick Create on local Ctrl+N', async () => {
    window.windowControl = {
      ...(window.windowControl || {}),
      onDashboardAction: vi.fn(() => vi.fn()),
      openQuickCreate: vi.fn().mockResolvedValue(undefined),
    } as any;

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.keyDown(window, { key: 'n', code: 'KeyN', ctrlKey: true });
    });

    expect(window.windowControl.openQuickCreate).toHaveBeenCalled();
  });

  it('shows holiday preview indicator pill when dev override is active and opens tester on click', async () => {
    const devAutoConfig = {
      ...mockConfig,
      developer: {
        enabled: true,
        preview_holiday: 'auto',
      },
    };
    const devPreviewConfig = {
      ...mockConfig,
      developer: {
        enabled: true,
        preview_holiday: 'new-years',
      },
    };

    let rerenderFn!: (ui: React.ReactElement) => void;
    await act(async () => {
      const rendered = render(<Dashboard config={devAutoConfig} setConfig={mockSetConfig} />);
      rerenderFn = rendered.rerender;
    });

    expect(screen.queryByTestId('holiday-preview-indicator')).not.toBeInTheDocument();

    await act(async () => {
      rerenderFn(<Dashboard config={devPreviewConfig} setConfig={mockSetConfig} />);
    });

    const indicator = screen.getByTestId('holiday-preview-indicator');
    expect(indicator).toBeInTheDocument();
    expect(indicator).toHaveTextContent("Preview: New Year's");

    await act(async () => {
      fireEvent.click(indicator);
    });

    expect(await screen.findByRole('heading', { name: 'Holiday Easter Eggs' })).toBeInTheDocument();
    expect(screen.getByLabelText('Toggle Christmas')).toBeInTheDocument();
  });

  it('moves Settings button to left nav rail and opens dedicated auto-saving Settings view', async () => {
    function StatefulDashboard({ initialConfig }: { initialConfig: any }) {
      const [cfg, setCfg] = React.useState(initialConfig);
      return <Dashboard config={cfg} setConfig={setCfg} />;
    }

    await act(async () => {
      render(<StatefulDashboard initialConfig={mockConfig} />);
    });

    // Legacy "gopass" heading should be removed above Store / Mount selector
    expect(screen.queryByText('gopass')).not.toBeInTheDocument();

    // Settings button should be in the left nav rail
    const settingsButtons = screen.getAllByRole('button', { name: 'Settings' });
    expect(settingsButtons).toHaveLength(1);

    // Open Settings via left nav rail
    await act(async () => {
      fireEvent.click(settingsButtons[0]);
    });

    // Should NOT render as a MUI Dialog, and should NOT have Save/Cancel buttons
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();
    expect(screen.getByText('Theme Mode')).toBeInTheDocument();
    expect(screen.getByText('General & Startup')).toBeInTheDocument();

    // Auto-save: discrete radio click saves immediately
    await act(async () => {
      fireEvent.click(screen.getByLabelText('Dark Mode'));
    });

    expect(window.config.saveConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        theme: expect.objectContaining({ mode: 'dark' }),
      })
    );

    // Switch to General & Startup category and test toggle + blur auto-save
    await act(async () => {
      fireEvent.click(screen.getByText('General & Startup'));
    });

    await act(async () => {
      fireEvent.click(screen.getByLabelText(/Auto Git Sync on changes/i));
    });

    expect(window.config.saveConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        gopass_core: expect.objectContaining({ auto_sync_on_write: false }),
      })
    );

    const delayInput = screen.getByLabelText(/Purge Clipboard delay/i);
    await act(async () => {
      fireEvent.focus(delayInput);
      fireEvent.change(delayInput, { target: { value: '90' } });
      fireEvent.blur(delayInput);
    });

    expect(window.config.saveConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        application: expect.objectContaining({ clipboard_purge_delay_seconds: 90 }),
      })
    );

    // Switch to Security category and confirm SecurityPostureCard + Void Drop Security render and auto-save
    await act(async () => {
      fireEvent.click(screen.getByText('Security'));
    });
    expect(screen.getByTestId('security-posture-card')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByLabelText(/Strict RAM-only Void Drops/i));
    });
    expect(window.config.saveConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        void_drop_security: expect.objectContaining({ strict_ram_only: true }),
      })
    );
  });

  it('opens dedicated Settings view from File -> Settings menu', async () => {
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('File'));
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('menuitem', { name: 'Settings' }));
    });

    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByText('Theme Mode')).toBeInTheDocument();
  });

  it('keeps Developer out of the top bar and reveals it in the left nav rail with embedded Holiday Tester', async () => {
    const devConfig = {
      ...mockConfig,
      developer: {
        enabled: true,
        simulate_updates: false,
        enable_screenshots: false,
        preview_holiday: 'auto',
      },
    };

    function StatefulDashboard({ initialConfig }: { initialConfig: any }) {
      const [cfg, setCfg] = React.useState(initialConfig);
      return <Dashboard config={cfg} setConfig={setCfg} />;
    }

    await act(async () => {
      render(<StatefulDashboard initialConfig={devConfig} />);
    });

    // No Developer button in the top titlebar
    const titlebar = document.querySelector('.window-titlebar');
    expect(titlebar?.textContent).not.toContain('Developer');

    // Developer button IS in the left nav rail
    const devNavBtn = screen.getByRole('button', { name: 'Developer' });
    expect(devNavBtn).toBeInTheDocument();

    // Open Developer view
    await act(async () => {
      fireEvent.click(devNavBtn);
    });

    expect(screen.getByRole('heading', { name: 'Updates & Security' })).toBeInTheDocument();
    expect(screen.getByText('Void Drop Signaling')).toBeInTheDocument();
    expect(screen.getByText('Holiday Easter Eggs')).toBeInTheDocument();

    // Switch to embedded Holiday Easter Eggs tester
    await act(async () => {
      fireEvent.click(screen.getByText('Holiday Easter Eggs'));
    });

    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Toggle Christmas')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Idle (100%)' })).toBeInTheDocument();

    // Disable Developer Mode hides nav button and returns to Vault
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Disable Developer Mode' }));
    });

    expect(screen.queryByRole('button', { name: 'Developer' })).not.toBeInTheDocument();
    expect(window.config.saveConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        developer: expect.objectContaining({ enabled: false }),
      })
    );
  });

  it('reveals Developer nav button after 10 clicks on the Void logo', async () => {
    function StatefulDashboard({ initialConfig }: { initialConfig: any }) {
      const [cfg, setCfg] = React.useState(initialConfig);
      return <Dashboard config={cfg} setConfig={setCfg} />;
    }

    const dateNowSpy = vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000);
    try {
      await act(async () => {
        render(<StatefulDashboard initialConfig={mockConfig} />);
      });

      expect(screen.queryByRole('button', { name: 'Developer' })).not.toBeInTheDocument();

      const logo = screen.getByRole('img', { name: 'Void' });
      for (let i = 0; i < 10; i++) {
        await act(async () => {
          fireEvent.click(logo);
        });
      }

      expect(screen.getByRole('button', { name: 'Developer' })).toBeInTheDocument();
      expect(window.config.saveConfig).toHaveBeenCalledWith(
        expect.objectContaining({
          developer: expect.objectContaining({ enabled: true }),
        })
      );
    } finally {
      dateNowSpy.mockRestore();
    }
  });

  it('disables Ctrl+N Quick Create shortcut while on Settings or Developer view', async () => {
    const devConfig = {
      ...mockConfig,
      developer: { enabled: true },
    };

    window.windowControl = {
      ...(window.windowControl || {}),
      onDashboardAction: vi.fn(() => vi.fn()),
      openQuickCreate: vi.fn().mockResolvedValue(undefined),
    } as any;

    await act(async () => {
      render(<Dashboard config={devConfig} setConfig={mockSetConfig} />);
    });

    // Settings view suppresses Ctrl+N
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
    });
    await act(async () => {
      fireEvent.keyDown(window, { key: 'n', code: 'KeyN', ctrlKey: true });
    });
    expect(window.windowControl.openQuickCreate).not.toHaveBeenCalled();

    // Developer view suppresses Ctrl+N
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Developer' }));
    });
    await act(async () => {
      fireEvent.keyDown(window, { key: 'n', code: 'KeyN', ctrlKey: true });
    });
    expect(window.windowControl.openQuickCreate).not.toHaveBeenCalled();
  });

  it('resolves dropped file paths via windowControl.getPathForFile under sandbox mode', async () => {
    const getPathForFile = vi.fn().mockReturnValue('C:\\Users\\test\\secret.pdf');
    let actionCallback: ((action: any) => void) | null = null;
    window.windowControl = {
      ...(window.windowControl || {}),
      onDashboardAction: vi.fn((cb: any) => {
        actionCallback = cb;
        return vi.fn();
      }),
      openQuickCreate: vi.fn().mockResolvedValue(undefined),
      getPathForFile,
    } as any;

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      actionCallback!({
        action: 'create',
        draft: {
          type: 'website',
          domain: 'example.com',
          username: 'alice',
          path: '',
          password: 'pw',
          metadata: {},
        },
      });
    });

    const pathInput = screen.getByLabelText(/Secret Path/i);
    const dropContainer = pathInput.closest('div')?.parentElement?.parentElement as HTMLElement;
    expect(dropContainer).toBeTruthy();

    const droppedFile = new File(['binary-data'], 'secret.pdf', { type: 'application/pdf' });
    await act(async () => {
      fireEvent.drop(dropContainer, {
        dataTransfer: {
          files: [droppedFile],
        },
      });
    });

    expect(getPathForFile).toHaveBeenCalledWith(droppedFile);
    expect(pathInput).toHaveValue('secret.pdf');
    expect(screen.getAllByText('secret.pdf').length).toBeGreaterThan(0);
  });

  it('uses window.clipboard with secret flag in Edit -> Copy Password menu when window.vault is absent', async () => {
    window.clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    };

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });
    await act(async () => {
      fireEvent.click(screen.getAllByText('Edit')[0]);
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Copy Password'));
    });

    expect(window.clipboard.writeText).toHaveBeenCalledWith('mypassword123', true);
  });

  it('copies already-decrypted password via window.clipboard without triggering a second vault.copyField decrypt', async () => {
    window.clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    };
    window.vault = {
      copyField: vi.fn().mockResolvedValue({ ok: true, copied: true }),
    };

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });
    await act(async () => {
      fireEvent.click(screen.getAllByText('Edit')[0]);
    });
    await act(async () => {
      fireEvent.click(screen.getByText('Copy Password'));
    });

    expect(window.clipboard.writeText).toHaveBeenCalledWith('mypassword123', true);
    expect(window.vault.copyField).not.toHaveBeenCalled();
  });

  it('clears active secret, password visibility, binary preview, and search on security purge event when read-only', async () => {
    let purgeCallback: (() => void) | null = null;
    window.windowControl = {
      ...(window.windowControl || {}),
      onDashboardAction: vi.fn(() => vi.fn()),
      onPurgeVolatileState: vi.fn((cb: () => void) => {
        purgeCallback = cb;
        return vi.fn();
      }),
    } as any;

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });

    expect(screen.getByDisplayValue('testuser')).toBeInTheDocument();
    expect(purgeCallback).toBeDefined();

    await act(async () => {
      purgeCallback!();
    });

    expect(screen.queryByDisplayValue('testuser')).not.toBeInTheDocument();
    expect(screen.getByText('Select a secret to view')).toBeInTheDocument();
  });

  it('preserves unsaved edit draft while masking password on security purge event', async () => {
    let purgeCallback: (() => void) | null = null;
    window.windowControl = {
      ...(window.windowControl || {}),
      onDashboardAction: vi.fn(() => vi.fn()),
      onPurgeVolatileState: vi.fn((cb: () => void) => {
        purgeCallback = cb;
        return vi.fn();
      }),
    } as any;

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });

    // Enter edit mode (the second "Edit" text is the pane Edit button)
    await act(async () => {
      fireEvent.click(screen.getAllByText('Edit')[1]);
    });

    // Modify username to verify unsaved edits are preserved
    const usernameInput = screen.getByDisplayValue('testuser') as HTMLInputElement;
    await act(async () => {
      fireEvent.change(usernameInput, { target: { value: 'unsaved-user' } });
    });

    // Ensure password field is temporarily unmasked before purge
    const passwordInput = screen.getByDisplayValue('mypassword123') as HTMLInputElement;
    const toggleVisBtn = passwordInput.parentElement!.querySelector('button')!;
    await act(async () => {
      fireEvent.click(toggleVisBtn);
    });
    expect(passwordInput.type).toBe('text');

    expect(purgeCallback).toBeDefined();
    await act(async () => {
      purgeCallback!();
    });

    // Unsaved draft preserved, password masked again
    expect(screen.getByDisplayValue('unsaved-user')).toBeInTheDocument();
    expect((screen.getByDisplayValue('mypassword123') as HTMLInputElement).type).toBe('password');
  });

  it('switches to Activity Log view and suppresses Ctrl+N shortcut while on audit tab', async () => {
    const openQuickCreate = vi.fn();
    window.windowControl = {
      ...(window.windowControl || {}),
      openQuickCreate,
      onDashboardAction: vi.fn(() => vi.fn()),
    } as any;
    window.audit = {
      query: vi.fn().mockResolvedValue([]),
      verify: vi.fn().mockResolvedValue({ valid: true, totalEntries: 0, lastHash: '0'.repeat(64) }),
      export: vi.fn().mockResolvedValue({ ok: true }),
      rotate: vi.fn().mockResolvedValue({
        archivePath: '/tmp/a.jsonl',
        archiveFileName: 'a.jsonl',
        archivedEntries: 0,
        checkpointHash: '0'.repeat(64),
        rotatedAt: new Date().toISOString(),
      }),
      getStats: vi.fn().mockResolvedValue({
        totalEntries: 0,
        fileSizeBytes: 0,
        lastEventTimestamp: null,
        chainValid: true,
        lastHash: '0'.repeat(64),
        filePath: '/tmp/audit-log.jsonl',
      }),
    };

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Activity Log' }));
    });

    expect(screen.getByTestId('audit-log-view')).toBeInTheDocument();
    expect(screen.getByText('Audit Log')).toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'n', ctrlKey: true });
    expect(openQuickCreate).not.toHaveBeenCalled();
  });

  it('renames and moves a secret into a new directory via MoveSecretDialog', async () => {
    window.gopass.listSecrets = vi
      .fn()
      .mockResolvedValueOnce([
        'personal/banking/chase',
        'personal/entertainment/netflix',
        'work/infra/aws-root',
      ])
      .mockResolvedValueOnce([
        'finance/cards/chase-checking',
        'personal/entertainment/netflix',
        'work/infra/aws-root',
      ]);

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Rename or move secret (F2)' }));
    });

    expect(screen.getByText('Rename / Move Secret')).toBeInTheDocument();

    const dirInput = screen.getByLabelText('Directory');
    const nameInput = screen.getByLabelText('Secret Name');
    await act(async () => {
      fireEvent.change(dirInput, { target: { value: 'finance/cards' } });
      fireEvent.change(nameInput, { target: { value: 'chase-checking' } });
    });

    expect(screen.getByText('New directory')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Move$/i }));
    });

    expect(window.gopass.moveSecret).toHaveBeenCalledWith(
      'personal/banking/chase',
      'finance/cards/chase-checking',
      false
    );
  });

  it('blocks overwrite in MoveSecretDialog until overwrite checkbox is checked', async () => {
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Rename or move secret (F2)' }));
    });

    const dirInput = screen.getByLabelText('Directory');
    const nameInput = screen.getByLabelText('Secret Name');
    await act(async () => {
      fireEvent.change(dirInput, { target: { value: 'work/infra' } });
      fireEvent.change(nameInput, { target: { value: 'aws-root' } });
    });

    expect(screen.getByText('A secret already exists at this path.')).toBeInTheDocument();
    const overwriteBtn = screen.getByRole('button', { name: /Overwrite & Move/i });
    expect(overwriteBtn).toBeDisabled();

    await act(async () => {
      fireEvent.click(screen.getByRole('checkbox', { name: /Overwrite existing secret/i }));
    });
    expect(overwriteBtn).toBeEnabled();

    await act(async () => {
      fireEvent.click(overwriteBtn);
    });

    expect(window.gopass.moveSecret).toHaveBeenCalledWith(
      'personal/banking/chase',
      'work/infra/aws-root',
      true
    );
  });

  it('renames and moves a directory via folder action button', async () => {
    window.gopass.listSecrets = vi
      .fn()
      .mockResolvedValueOnce([
        'personal/banking/chase',
        'personal/banking/amex',
        'work/infra/aws-root',
      ])
      .mockResolvedValueOnce([
        'finance/cards/chase',
        'finance/cards/amex',
        'work/infra/aws-root',
      ]);
    window.gopass.moveSecrets = vi.fn().mockResolvedValue({
      moved: [
        { from: 'personal/banking/chase', to: 'finance/cards/chase' },
        { from: 'personal/banking/amex', to: 'finance/cards/amex' },
      ],
      failed: [],
    });

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    const folderActions = screen.getAllByRole('button', { name: /Rename or move folder/i });
    await act(async () => {
      fireEvent.click(folderActions[1]);
    });

    expect(screen.getByText('Rename / Move Directory')).toBeInTheDocument();

    await act(async () => {
      fireEvent.change(screen.getByLabelText('Parent Directory'), { target: { value: 'finance' } });
      fireEvent.change(screen.getByLabelText('Directory Name'), { target: { value: 'cards' } });
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Move$/i }));
    });

    expect(window.gopass.moveSecrets).toHaveBeenCalledWith(
      [
        { from: 'personal/banking/chase', to: 'finance/cards/chase' },
        { from: 'personal/banking/amex', to: 'finance/cards/amex' },
      ],
      false
    );
  });

  it('supports ctrl-click multi-select bulk move and drag-and-drop onto a folder', async () => {
    window.gopass.moveSecrets = vi.fn().mockResolvedValue({
      moved: [
        { from: 'personal/banking/chase', to: 'archive/chase' },
        { from: 'personal/entertainment/netflix', to: 'archive/netflix' },
      ],
      failed: [],
    });

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('netflix'), { ctrlKey: true });
    });
    expect(screen.getByText('2 selected')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Move\.\.\./i }));
    });
    await act(async () => {
      fireEvent.change(screen.getByLabelText('Destination Directory'), { target: { value: 'archive' } });
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Move$/i }));
    });

    expect(window.gopass.moveSecrets).toHaveBeenCalledWith(
      [
        { from: 'personal/banking/chase', to: 'archive/chase' },
        { from: 'personal/entertainment/netflix', to: 'archive/netflix' },
      ],
      false
    );

    const dataStore: Record<string, string> = {};
    const dataTransfer = {
      types: ['application/x-void-secret-path'],
      effectAllowed: 'move',
      dropEffect: 'move',
      setData: (type: string, val: string) => {
        dataStore[type] = val;
      },
      getData: (type: string) => dataStore[type] || '',
    };

    const secretEl = screen.getByText('chase').closest('li')!;
    const targetFolderEl = screen.getByText('infra').closest('li')!;
    await act(async () => {
      fireEvent.dragStart(secretEl, { dataTransfer });
      fireEvent.dragOver(targetFolderEl, { dataTransfer });
      fireEvent.drop(targetFolderEl, { dataTransfer });
    });

    expect(window.gopass.moveSecret).toHaveBeenCalledWith(
      'personal/banking/chase',
      'work/infra/chase',
      false
    );
  });

  it('renames/moves secret via Edit Mode Secret Path and dispatches to window.vault for non-gopass vaults', async () => {
    const moveEntry = vi.fn().mockResolvedValue(undefined);
    window.vault = {
      copyField: vi.fn(),
      listVaults: vi.fn().mockResolvedValue([
        {
          id: 'native-1',
          alias: 'native-1',
          kind: 'void-native',
          supportsEncryptedIndex: true,
          supportsNativePQ: true,
          readOnly: false,
          isDefault: true,
        },
      ]),
      listEntries: vi.fn().mockResolvedValue([
        {
          id: '11111111-1111-4111-8111-111111111111',
          path: 'personal/banking/chase',
          type: 'login',
          tags: [],
          updatedAt: 1,
          brokerable: false,
          vaultId: 'native-1',
        },
      ]),
      getEntry: vi.fn().mockResolvedValue({
        id: '11111111-1111-4111-8111-111111111111',
        path: 'personal/banking/chase',
        type: 'login',
        tags: [],
        updatedAt: 1,
        brokerable: false,
        vaultId: 'native-1',
        secret: 'mypassword123',
        metadata: { username: 'alice' },
        body: 'note',
      }),
      moveEntry,
    } as any;

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });

    const editButtons = screen.getAllByRole('button', { name: /^Edit$/i });
    await act(async () => {
      fireEvent.click(editButtons[editButtons.length - 1]);
    });

    const pathInput = screen.getByLabelText(/Secret Path/i);
    expect(pathInput).toHaveValue('personal/banking/chase');

    await act(async () => {
      fireEvent.change(pathInput, { target: { value: 'finance/chase-renamed' } });
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /^Save$/i }));
    });

    expect(moveEntry).toHaveBeenCalledWith(
      'native-1',
      '11111111-1111-4111-8111-111111111111',
      'finance/chase-renamed',
      false
    );
  });

  it('collapses and expands folders via chevron without changing selected folder', async () => {
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    expect(screen.getByText('banking')).toBeInTheDocument();
    expect(screen.getByText('entertainment')).toBeInTheDocument();

    // Select work/infra so we can confirm collapsing personal does not change selection
    await act(async () => {
      fireEvent.click(screen.getByText('infra'));
    });

    const collapsePersonal = screen.getByRole('button', { name: 'Collapse personal' });
    expect(collapsePersonal).toHaveAttribute('aria-expanded', 'true');

    await act(async () => {
      fireEvent.click(collapsePersonal);
    });

    expect(screen.queryByText('banking')).not.toBeInTheDocument();
    expect(screen.queryByText('entertainment')).not.toBeInTheDocument();
    expect(screen.getAllByText('infra')[0].closest('.nav-tree-item')).toHaveClass('selected');
    expect(screen.queryByText('aws-root')).toBeInTheDocument();

    const expandPersonal = screen.getByRole('button', { name: 'Expand personal' });
    expect(expandPersonal).toHaveAttribute('aria-expanded', 'false');

    await act(async () => {
      fireEvent.click(expandPersonal);
    });

    expect(screen.getByText('banking')).toBeInTheDocument();
    expect(screen.getByText('entertainment')).toBeInTheDocument();
  });

  it('toggles all parent folders via Collapse all / Expand all button and reveals matches on search', async () => {
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    expect(screen.getByText('banking')).toBeInTheDocument();
    expect(screen.getByText('infra')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Collapse all folders' }));
    });

    expect(screen.queryByText('banking')).not.toBeInTheDocument();
    expect(screen.queryByText('entertainment')).not.toBeInTheDocument();
    expect(screen.queryByText('infra')).not.toBeInTheDocument();
    expect(screen.getByText('personal')).toBeInTheDocument();
    expect(screen.getByText('work')).toBeInTheDocument();

    // Searching reveals nested matches even when parents are collapsed
    const filterInput = screen.getByPlaceholderText('Filter folders...');
    await act(async () => {
      fireEvent.change(filterInput, { target: { value: 'bank' } });
    });
    expect(screen.getByText('banking')).toBeInTheDocument();

    await act(async () => {
      fireEvent.change(filterInput, { target: { value: '' } });
    });
    expect(screen.queryByText('banking')).not.toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Expand all folders' }));
    });
    expect(screen.getByText('banking')).toBeInTheDocument();
    expect(screen.getByText('infra')).toBeInTheDocument();
  });

  it('persists collapsed folder state in localStorage across remounts', async () => {
    let unmountFn!: () => void;
    await act(async () => {
      const rendered = render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
      unmountFn = rendered.unmount;
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Collapse personal' }));
    });

    const saved = JSON.parse(localStorage.getItem('void-collapsed-folders') || '{}');
    expect(saved.all).toContain('personal');

    unmountFn();

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    expect(screen.queryByText('banking')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Expand personal' })).toBeInTheDocument();
    expect(screen.getByText('infra')).toBeInTheDocument();
  });

  it('defaults to Security Briefing when default_home_view is omitted and persists toggle', async () => {
    const defaultHomeConfig = {
      ...mockConfig,
      application: {
        ...mockConfig.application,
        default_home_view: undefined,
      },
    };
    window.ai = {
      getSecurityBriefing: vi.fn().mockResolvedValue({
        generatedAt: '2026-12-24T18:00:00.000Z',
        windowHours: 24,
        aiEnabled: false,
        cloudActive: false,
        auditChainValid: true,
        digest: {
          headline: 'All quiet in your vault',
          summary: 'No vault, broker, or firewall events were recorded in the last 24 hours.',
          highlights: ['Hash-chained audit log verified.'],
          source: 'deterministic',
          generatedAt: '2026-12-24T18:00:00.000Z',
          windowHours: 24,
          aiEnhanced: false,
          stats: {
            totalEvents: 0,
            brokerRequests: 0,
            brokerLeases: 0,
            blockedHostRedirects: 0,
            firewallIntercepts: 0,
            firewallSaves: 0,
            unusualParentProcesses: 0,
            policyDenials: 0,
            vaultReads: 0,
            vaultWrites: 0,
            voidDropEvents: 0,
          },
        },
        activeLeases: [],
        actionQueue: [],
      }),
    } as any;

    function StatefulDashboard({ initialConfig }: { initialConfig: any }) {
      const [cfg, setCfg] = React.useState(initialConfig);
      return <Dashboard config={cfg} setConfig={setCfg} />;
    }

    await act(async () => {
      render(<StatefulDashboard initialConfig={defaultHomeConfig} />);
    });

    expect(screen.getByTestId('security-briefing-home')).toBeInTheDocument();
    expect(screen.getByText('All quiet in your vault')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Open Vault Inspector' }));
    });

    expect(screen.queryByTestId('security-briefing-home')).not.toBeInTheDocument();
    expect(screen.getByText('personal')).toBeInTheDocument();
    expect(window.config.saveConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        application: expect.objectContaining({ default_home_view: 'vault' }),
      })
    );

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Security Briefing' }));
    });

    expect(screen.getByTestId('security-briefing-home')).toBeInTheDocument();
    expect(window.config.saveConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        application: expect.objectContaining({ default_home_view: 'briefing' }),
      })
    );
  });

  it('removes legacy Import/Paste buttons and renders persistent Singularity Footer Bar focusable via Ctrl+K', async () => {
    localStorage.clear();
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={vi.fn()} />);
    });

    expect(screen.queryByTestId('topbar-import-paste-btn')).not.toBeInTheDocument();
    expect(screen.queryByTestId('vault-import-paste-btn')).not.toBeInTheDocument();
    expect(screen.getByTestId('topbar-quick-access-btn')).toBeInTheDocument();
    expect(screen.getByTestId('singularity-footer-dock')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByTestId('singularity-footer-minimize-btn'));
    });
    expect(screen.getByTestId('singularity-orb-minimized')).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    });
    expect(screen.getByTestId('singularity-footer-dock')).toBeInTheDocument();
  });

  it('opens Merge Secret dialog from selected secret and attaches OTP entry', async () => {
    const totpUri = 'otpauth://totp/Chase:testuser?secret=JBSWY3DPEHPK3PXP&issuer=Chase';
    window.gopass.showSecret = vi.fn().mockImplementation(async (p: string) => {
      if (p === 'personal/entertainment/netflix') {
        return {
          password: '',
          metadata: { username: 'testuser' },
          rawBody: '',
          totpUri,
        };
      }
      return {
        password: 'mypassword123',
        metadata: { username: 'testuser', url: 'https://test.com' },
        rawBody: 'secure notes content',
      };
    });

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });

    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Merge another secret into this entry' }));
    });

    expect(await screen.findByRole('heading', { name: /Merge Secrets/i })).toBeInTheDocument();

    const sourceInput = screen.getByLabelText(/Merge from \(Source\)/i);
    fireEvent.mouseDown(sourceInput);
    const option = await screen.findByRole('option', { name: 'personal/entertainment/netflix' });
    fireEvent.click(option);

    await screen.findByText(/Attached 2FA \/ TOTP token from source/i);

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Merge Secrets/i }));
    });

    expect(window.gopass.mergeSecrets).toHaveBeenCalledWith({
      destinationPath: 'personal/banking/chase',
      sourcePath: 'personal/entertainment/netflix',
      password: 'mypassword123',
      metadata: {
        username: 'testuser',
        url: 'https://test.com',
      },
      rawBody: 'secure notes content',
      totpUri,
      deleteSource: true,
    });
  });

  it('renders pending migration touch restore banner without crashing and restores on click', async () => {
    const restoreFn = vi.fn().mockResolvedValue({ ok: true, policy: 'on' });
    (window as any).vault = {
      ...(window as any).vault,
      restoreMigrationYubiKeyTouch: restoreFn,
    };

    const configWithPending = {
      ...mockConfig,
      pending_migration_touch_restore: {
        slot: 'dec' as const,
        previousPolicy: 'on' as const,
        downgradedAt: Date.now(),
        method: 'ykman' as const,
      },
    };

    await act(async () => {
      render(<Dashboard config={configWithPending} setConfig={mockSetConfig} />);
    });

    const banner = screen.getByTestId('pending-touch-restore-banner');
    expect(banner).toBeInTheDocument();

    const pinInput = screen.getByLabelText('YubiKey OpenPGP Admin PIN');
    fireEvent.change(pinInput, { target: { value: '87654321' } });

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Restore YubiKey Touch (on)' }));
    });

    expect(restoreFn).toHaveBeenCalledWith({ adminPin: '87654321' });
  });

  it('clears stale secret immediately, shows inline touch prompt, cancels pending get, and handles decrypt errors', async () => {
    vi.useFakeTimers();
    try {
      let resolveB!: (v: any) => void;
      let rejectRetry!: (e: Error) => void;
      const cancelPendingGet = vi.fn().mockResolvedValue(true);

      window.gopass.listSecrets = vi.fn().mockResolvedValue([
        'personal/banking/chase',
        'personal/banking/amex',
      ]);
      window.gopass.showSecret = vi.fn().mockImplementation((p: string) => {
        if (p === 'personal/banking/chase') {
          return Promise.resolve({ password: 'chase-password', metadata: {}, rawBody: '' });
        }
        return new Promise((resolve, reject) => {
          resolveB = resolve;
          rejectRetry = reject;
        });
      });
      (window as any).vault = {
        ...(window as any).vault,
        cancelPendingGet,
      };

      await act(async () => {
        render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
      });
      await act(async () => {
        await Promise.resolve();
      });

      // Navigate into personal/banking and load Secret A
      await act(async () => {
        fireEvent.click(screen.getByText('personal'));
      });
      await act(async () => {
        fireEvent.click(screen.getByText('banking'));
      });
      await act(async () => {
        fireEvent.click(screen.getByText('chase'));
      });
      await act(async () => {
        await Promise.resolve();
      });
      expect(screen.getByDisplayValue('chase-password')).toBeInTheDocument();

      // Click Secret B (stays pending) — stale password MUST vanish immediately
      await act(async () => {
        fireEvent.click(screen.getByText('amex'));
      });
      expect(screen.queryByDisplayValue('chase-password')).not.toBeInTheDocument();
      expect(screen.getByTestId('secret-decrypting-state')).toBeInTheDocument();
      expect(screen.getByText('Decrypting secret…')).toBeInTheDocument();
      expect(screen.queryByTestId('secret-header-actions')).not.toBeInTheDocument();

      // After 450ms stall, inline YubiKey touch prompt appears with singularity-pulse
      await act(async () => {
        vi.advanceTimersByTime(500);
      });
      expect(screen.getByText('Touch your YubiKey to unlock')).toBeInTheDocument();
      const decryptCard = screen.getByTestId('secret-decrypting-state');
      const touchPulse = decryptCard.querySelector('[data-testid="void-singularity"]');
      expect(touchPulse).toHaveAttribute('data-variant', 'singularity-pulse');

      // Clicking Cancel invokes cancelPendingGet and clears selection
      await act(async () => {
        fireEvent.click(screen.getByTestId('cancel-secret-decrypt-btn'));
      });
      expect(cancelPendingGet).toHaveBeenCalledTimes(1);
      expect(screen.queryByTestId('secret-decrypting-state')).not.toBeInTheDocument();
      expect(screen.getByText('Select a secret to view')).toBeInTheDocument();

      // Re-click Secret B and reject it -> error card with Retry Unlock & no stale password
      await act(async () => {
        fireEvent.click(screen.getByText('amex'));
      });
      await act(async () => {
        rejectRetry(new Error('Hardware touch timed out'));
        await Promise.resolve();
      });
      expect(screen.getByTestId('secret-decrypt-error-state')).toBeInTheDocument();
      expect(screen.getByText('Hardware touch timed out')).toBeInTheDocument();
      expect(screen.queryByDisplayValue('chase-password')).not.toBeInTheDocument();

      // Retry Unlock re-requests Secret B and resolves cleanly
      await act(async () => {
        fireEvent.click(screen.getByTestId('retry-secret-decrypt-btn'));
      });
      expect(screen.getByTestId('secret-decrypting-state')).toBeInTheDocument();
      await act(async () => {
        resolveB({ password: 'amex-password', metadata: {}, rawBody: '' });
        await Promise.resolve();
      });
      expect(screen.getByDisplayValue('amex-password')).toBeInTheDocument();
      expect(screen.getByTestId('secret-header-actions')).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });

  it('discards out-of-order stale secret responses when switching secrets quickly', async () => {
    let resolveSlow!: (v: any) => void;
    let resolveFast!: (v: any) => void;

    window.gopass.listSecrets = vi.fn().mockResolvedValue([
      'personal/banking/slow',
      'personal/banking/fast',
    ]);
    window.gopass.showSecret = vi.fn().mockImplementation((p: string) => {
      if (p === 'personal/banking/slow') {
        return new Promise((resolve) => {
          resolveSlow = resolve;
        });
      }
      return new Promise((resolve) => {
        resolveFast = resolve;
      });
    });

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });
    await act(async () => {
      fireEvent.click(screen.getByText('personal'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });

    await act(async () => {
      fireEvent.click(screen.getByText('slow'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('fast'));
    });
    await act(async () => {
      resolveFast({ password: 'fast-password', metadata: {}, rawBody: '' });
      await Promise.resolve();
    });
    expect(screen.getByDisplayValue('fast-password')).toBeInTheDocument();

    // Late arrival from slow request must NOT overwrite fast-password
    await act(async () => {
      resolveSlow({ password: 'stale-slow-password', metadata: {}, rawBody: '' });
      await Promise.resolve();
    });
    expect(screen.getByDisplayValue('fast-password')).toBeInTheDocument();
    expect(screen.queryByDisplayValue('stale-slow-password')).not.toBeInTheDocument();
  });

  it('renders wrapping secret header actions row and dedicated titlebar drag region', async () => {
    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    // Titlebar drag region exists between left and right titlebar controls
    const titlebar = document.querySelector('.window-titlebar');
    const dragRegion = screen.getByTestId('window-titlebar-drag-region');
    expect(titlebar).toContainElement(dragRegion);
    const left = titlebar?.querySelector('.window-titlebar-left');
    const right = titlebar?.querySelector('.window-titlebar-right');
    expect(left?.nextElementSibling).toBe(dragRegion);
    expect(dragRegion.nextElementSibling).toBe(right);

    // Load a secret and confirm action toolbar wraps below path
    await act(async () => {
      fireEvent.click(screen.getByText('personal'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('banking'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('chase'));
    });
    await act(async () => {
      await Promise.resolve();
    });

    const actions = screen.getByTestId('secret-header-actions');
    expect(actions).toBeInTheDocument();
    expect(window.getComputedStyle(actions).flexWrap).toBe('wrap');
  });

  it('auto-selects locked default void-native vault without prompting on boot and unlocks on click', async () => {
    const listEntries = vi.fn().mockResolvedValue([
      {
        id: 'u1',
        path: 'personal/email',
        type: 'login',
        tags: [],
        updatedAt: 1,
        brokerable: false,
        vaultId: 'personal',
      },
    ]);
    window.vault = {
      copyField: vi.fn(),
      listVaults: vi.fn().mockResolvedValue([
        {
          id: 'personal',
          alias: 'personal',
          kind: 'void-native',
          supportsEncryptedIndex: true,
          supportsNativePQ: true,
          isDefault: true,
          indexLocked: true,
        },
      ]),
      listEntries,
      getEntry: vi.fn(),
    } as any;

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    // Must NOT call listEntries automatically on mount while index is locked
    expect(listEntries).not.toHaveBeenCalled();
    expect(screen.getByTestId('vault-locked-panel')).toBeInTheDocument();
    expect(screen.getByTestId('vault-locked-sidebar-card')).toBeInTheDocument();
    expect(screen.getByLabelText('Store / Mount')).toHaveValue('personal');

    // Explicit unlock calls listEntries once and populates folders
    await act(async () => {
      fireEvent.click(screen.getByTestId('unlock-vault-index-btn'));
    });

    expect(listEntries).toHaveBeenCalledTimes(1);
    expect(listEntries).toHaveBeenCalledWith('personal');
    expect(screen.queryByTestId('vault-locked-panel')).not.toBeInTheDocument();
    expect(screen.getByText('personal')).toBeInTheDocument();
  });

  it('decrypts void-native binary image once via readBinary and renders preview without calling getEntry', async () => {
    const pngBase64 =
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
    const readBinary = vi.fn().mockResolvedValue(pngBase64);
    const getEntry = vi.fn();

    window.vault = {
      copyField: vi.fn(),
      listVaults: vi.fn().mockResolvedValue([
        {
          id: 'personal',
          alias: 'personal',
          kind: 'void-native',
          supportsEncryptedIndex: true,
          supportsNativePQ: true,
          isDefault: true,
          indexLocked: false,
        },
      ]),
      listEntries: vi.fn().mockResolvedValue([
        {
          id: 'bin-uuid-1',
          path: 'docs/photo.png',
          type: 'binary',
          tags: [],
          updatedAt: 1,
          brokerable: false,
          vaultId: 'personal',
        },
      ]),
      getEntry,
      readBinary,
    } as any;

    await act(async () => {
      render(<Dashboard config={mockConfig} setConfig={mockSetConfig} />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('docs'));
    });
    await act(async () => {
      fireEvent.click(screen.getByText('photo.png'));
    });
    await act(async () => {
      await Promise.resolve();
    });

    expect(readBinary).toHaveBeenCalledTimes(1);
    expect(readBinary).toHaveBeenCalledWith('personal', 'bin-uuid-1');
    expect(getEntry).not.toHaveBeenCalled();

    const img = screen.getByAltText('preview') as HTMLImageElement;
    expect(img).toBeInTheDocument();
    expect(img.src).toContain(`data:image/png;base64,${pngBase64}`);
  });
});
