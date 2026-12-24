import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import EmbeddedMicroSettingsCard from './EmbeddedMicroSettingsCard';
import type { AppConfig } from '../../main/config';
import type { MicroModelProgressEvent, MicroModelStatus } from '../../main/core/ai/modelDownloader';

const SAMPLE_SHA256 = '4d9f8c2b7e1a6053d4b8e2f91c7a3d60b5e8f1a2c4d7e9b0f3a6c8d1e4b7a902';

function makeConfig(overrides?: Partial<AppConfig['ai']>): AppConfig {
  return {
    version: '2.0.0',
    application: {
      start_at_login: true,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 30,
      global_hotkey: 'CommandOrControl+Shift+P',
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
    ai: {
      enabled: false,
      tier1Provider: 'disabled',
      tier2Provider: 'disabled',
      embeddedMicro: { enabled: false },
      localRuntime: { kind: 'auto' },
      cloudMetadata: { enabled: false, confirmedCapabilities: [] },
      ...overrides,
    },
  };
}

describe('EmbeddedMicroSettingsCard', () => {
  let progressListener: ((event: MicroModelProgressEvent) => void) | null = null;
  let mockGetStatus: ReturnType<typeof vi.fn>;
  let mockDownload: ReturnType<typeof vi.fn>;
  let mockCancel: ReturnType<typeof vi.fn>;
  let mockImportLocal: ReturnType<typeof vi.fn>;
  let mockRemove: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    progressListener = null;
    mockGetStatus = vi.fn();
    mockDownload = vi.fn();
    mockCancel = vi.fn(async () => true);
    mockImportLocal = vi.fn();
    mockRemove = vi.fn();

    (window as unknown as { ai: Record<string, unknown> }).ai = {
      getMicroStatus: mockGetStatus,
      downloadMicroModel: mockDownload,
      cancelMicroDownload: mockCancel,
      importLocalMicroModel: mockImportLocal,
      removeMicroModel: mockRemove,
      onMicroProgress: (cb: (event: MicroModelProgressEvent) => void) => {
        progressListener = cb;
        return () => {
          progressListener = null;
        };
      },
    };
  });

  it('renders not_installed state with Download and Import Local Bundle actions', async () => {
    const status: MicroModelStatus = {
      state: 'not_installed',
      modelId: 'void-micro-onnx-v1',
      name: 'Void Micro ONNX (INT8)',
      version: '1.0.0',
      expectedSizeBytes: 38 * 1024 * 1024,
    };
    mockGetStatus.mockResolvedValue(status);
    mockDownload.mockResolvedValue({
      ...status,
      state: 'installed',
      sizeBytes: 38 * 1024 * 1024,
      verifiedSha256: SAMPLE_SHA256,
    });
    const onUpdateConfig = vi.fn(async () => {});

    render(<EmbeddedMicroSettingsCard config={makeConfig()} onUpdateConfig={onUpdateConfig} />);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Download/i })).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Import Local Bundle/i })).toBeInTheDocument();
    expect(screen.getByText(/On-Device · Zero Network/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Download/i }));
    await waitFor(() => {
      expect(mockDownload).toHaveBeenCalledTimes(1);
      expect(screen.getByTestId('micro-sha256-badge')).toBeInTheDocument();
    });
    expect(onUpdateConfig).toHaveBeenCalledTimes(1);
  });

  it('renders live download and SHA-256 verification progress and supports cancel', async () => {
    mockGetStatus.mockResolvedValue({
      state: 'not_installed',
      modelId: 'void-micro-onnx-v1',
      name: 'Void Micro ONNX (INT8)',
      version: '1.0.0',
      expectedSizeBytes: 40 * 1024 * 1024,
    });

    render(<EmbeddedMicroSettingsCard config={makeConfig()} onUpdateConfig={vi.fn(async () => {})} />);
    await waitFor(() => expect(progressListener).not.toBeNull());

    act(() => {
      progressListener?.({
        modelId: 'void-micro-onnx-v1',
        state: 'downloading',
        downloadedBytes: 20 * 1024 * 1024,
        totalBytes: 40 * 1024 * 1024,
        progress: 0.5,
      });
    });

    expect(screen.getByTestId('micro-progress-area')).toBeInTheDocument();
    expect(screen.getByText(/50%/)).toBeInTheDocument();
    expect(screen.getByRole('img', { name: /Downloading embedded micro-AI model/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Cancel/i }));
    await waitFor(() => expect(mockCancel).toHaveBeenCalledTimes(1));

    act(() => {
      progressListener?.({
        modelId: 'void-micro-onnx-v1',
        state: 'verifying',
        downloadedBytes: 40 * 1024 * 1024,
        totalBytes: 40 * 1024 * 1024,
        progress: 1,
      });
    });
    expect(screen.getByText(/Verifying SHA-256 integrity/i)).toBeInTheDocument();
    expect(screen.getByRole('img', { name: /Verifying SHA-256 integrity/i })).toBeInTheDocument();
  });

  it('renders verified installed state, toggles enable, and removes bundle cleanly', async () => {
    mockGetStatus.mockResolvedValue({
      state: 'installed',
      modelId: 'void-micro-onnx-v1',
      name: 'Void Micro ONNX (INT8)',
      version: '1.0.0',
      sizeBytes: 38 * 1024 * 1024,
      verifiedSha256: SAMPLE_SHA256,
    });
    mockRemove.mockResolvedValue({
      removed: true,
      status: {
        state: 'not_installed',
        modelId: 'void-micro-onnx-v1',
        name: 'Void Micro ONNX (INT8)',
        version: '1.0.0',
        expectedSizeBytes: 38 * 1024 * 1024,
      },
    });

    let currentConfig = makeConfig({
      embeddedMicro: {
        enabled: false,
        modelId: 'void-micro-onnx-v1',
        verifiedSha256: SAMPLE_SHA256,
      },
    });
    const onUpdateConfig = vi.fn(async (updater: (prev: AppConfig) => AppConfig) => {
      currentConfig = updater(currentConfig);
    });

    render(<EmbeddedMicroSettingsCard config={currentConfig} onUpdateConfig={onUpdateConfig} />);

    await waitFor(() => {
      expect(screen.getByTestId('micro-sha256-badge')).toHaveTextContent(/SHA-256 Verified/i);
    });

    const toggle = screen.getByRole('checkbox', { name: /Enable Embedded Micro-AI/i });
    fireEvent.click(toggle);
    await waitFor(() => {
      expect(currentConfig.ai?.enabled).toBe(true);
      expect(currentConfig.ai?.tier1Provider).toBe('embedded-micro');
      expect(currentConfig.ai?.embeddedMicro?.enabled).toBe(true);
    });

    fireEvent.click(screen.getByRole('button', { name: /Remove/i }));
    await waitFor(() => {
      expect(mockRemove).toHaveBeenCalledWith('void-micro-onnx-v1');
      expect(currentConfig.ai?.tier1Provider).toBe('disabled');
      expect(currentConfig.ai?.embeddedMicro?.enabled).toBe(false);
    });
    expect(screen.getByRole('button', { name: /Download/i })).toBeInTheDocument();
  });

  it('renders corrupt state warning with re-download, import, and remove controls', async () => {
    mockGetStatus.mockResolvedValue({
      state: 'corrupt',
      modelId: 'void-micro-onnx-v1',
      name: 'Void Micro ONNX (INT8)',
      version: '1.0.0',
      expectedSizeBytes: 38 * 1024 * 1024,
      error: 'SHA-256 integrity verification failed — file may be tampered.',
    });

    render(<EmbeddedMicroSettingsCard config={makeConfig()} onUpdateConfig={vi.fn(async () => {})} />);

    await waitFor(() => {
      expect(screen.getByTestId('micro-corrupt-alert')).toHaveTextContent(/may be tampered/i);
    });
    expect(screen.getByRole('button', { name: /Re-download/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Import Local Bundle/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Remove/i })).toBeInTheDocument();
  });
});
