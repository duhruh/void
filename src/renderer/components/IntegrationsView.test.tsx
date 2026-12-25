import '@testing-library/jest-dom';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import IntegrationsView from './IntegrationsView';

describe('IntegrationsView', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (window as any).integrations = {
      getStatus: vi.fn().mockResolvedValue({
        paths: {
          cliScriptPath: '/app/cli/void.cjs',
          cliLauncherPath: '/app/cli/void',
          mcpScriptPath: '/app/cli/void-mcp.cjs',
          mcpLauncherPath: '/app/cli/void-mcp',
          runLauncherPath: '/app/cli/void-run',
          originHostLauncherPath: '/app/cli/void-origin-host',
          extensionDirPath: '/app/extensions/void-origin-bridge',
          electronExecPath: '/app/Void',
          isPackaged: true,
        },
        cli: {
          installed: false,
          binDir: '/home/user/.local/bin',
          shimPath: '/home/user/.local/bin/void',
          onPath: true,
        },
        mcpSnippets: [
          {
            id: 'antigravity',
            label: 'Antigravity',
            configPathHint: '~/.gemini/antigravity/mcp_config.json',
            json: '{"mcpServers":{"void":{"command":"/app/Void"}}}',
          },
          {
            id: 'claude',
            label: 'Claude Desktop',
            configPathHint: '~/Claude/claude_desktop_config.json',
            json: '{"mcpServers":{"void":{"command":"/app/Void"}}}',
          },
        ],
        voidRunExample: '"/app/cli/void-run" -- npm run dev',
        brokerableCount: 3,
        activeLeaseCount: 0,
        extensionConnected: false,
        originBridgeHost: { registered: false, browsers: [] },
      }),
      registerOriginHost: vi.fn().mockResolvedValue({
        ok: true,
        status: {
          registered: true,
          browsers: ['Chrome', 'Edge'],
          extensionId: 'abcdefghijklmnopabcdefghijklmnop',
        },
      }),
      openExtensionFolder: vi.fn().mockResolvedValue({
        ok: true,
        path: '/app/extensions/void-origin-bridge',
      }),
      testGatekeeper: vi.fn().mockResolvedValue({
        ok: true,
        decision: 'approved_ttl',
        leaseGranted: true,
      }),
      installCli: vi.fn().mockResolvedValue({
        ok: true,
        status: {
          installed: true,
          binDir: '/home/user/.local/bin',
          shimPath: '/home/user/.local/bin/void',
          onPath: true,
        },
        message: 'Installed "void" CLI symlink at /home/user/.local/bin/void.',
      }),
    };
    (window as any).broker = {
      listLeases: vi.fn().mockResolvedValue([]),
      revokeLease: vi.fn().mockResolvedValue(true),
    };
  });

  it('renders 3-pill Broker/Gatekeeper/Lease mental model, MCP snippet, and extension card', async () => {
    render(<IntegrationsView isDarkMode onOpenVault={vi.fn()} />);

    expect(await screen.findByText('3 secrets authorized')).toBeInTheDocument();
    expect(screen.getByText('1. Broker')).toBeInTheDocument();
    expect(screen.getByText('2. Gatekeeper')).toBeInTheDocument();
    expect(screen.getByText('3. Lease')).toBeInTheDocument();
    expect(screen.getByTestId('mcp-config-json')).toHaveTextContent('/app/Void');
    expect(screen.getByTestId('extension-status-chip')).toHaveTextContent('Not Installed');
  });

  it('runs interactive Gatekeeper walkthrough dry-run and surfaces feedback', async () => {
    render(<IntegrationsView isDarkMode onOpenVault={vi.fn()} />);
    await screen.findByTestId('test-gatekeeper-btn');

    fireEvent.click(screen.getByTestId('test-gatekeeper-btn'));

    await waitFor(() => {
      expect(window.integrations!.testGatekeeper).toHaveBeenCalled();
    });
    expect(await screen.findByTestId('gatekeeper-test-feedback')).toHaveTextContent(
      /60-second demo lease/i
    );
  });

  it('opens extension folder and registers native messaging bridge with Extension ID', async () => {
    render(<IntegrationsView isDarkMode onOpenVault={vi.fn()} />);
    await screen.findByTestId('open-extension-folder-btn');

    fireEvent.click(screen.getByTestId('open-extension-folder-btn'));
    expect(window.integrations!.openExtensionFolder).toHaveBeenCalled();

    fireEvent.change(screen.getByTestId('extension-id-input'), {
      target: { value: 'abcdefghijklmnopabcdefghijklmnop' },
    });
    fireEvent.click(screen.getByTestId('connect-native-bridge-btn'));

    await waitFor(() => {
      expect(window.integrations!.registerOriginHost).toHaveBeenCalledWith(
        'abcdefghijklmnopabcdefghijklmnop'
      );
    });
    expect(await screen.findByTestId('extension-bridge-feedback')).toHaveTextContent(
      /Native bridge registered for Chrome, Edge/i
    );
  });

  it('installs unified void CLI to PATH from the Integrations card', async () => {
    render(<IntegrationsView isDarkMode onOpenVault={vi.fn()} />);
    await screen.findByTestId('install-void-cli-btn');

    expect(screen.getByTestId('void-cli-status-chip')).toHaveTextContent('Not in PATH');
    fireEvent.click(screen.getByTestId('install-void-cli-btn'));

    await waitFor(() => {
      expect(window.integrations!.installCli).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByTestId('void-cli-feedback')).toHaveTextContent(
      /Installed "void" CLI/i
    );
  });
});
