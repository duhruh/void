import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import QuickAccess from './QuickAccess';

describe('QuickAccess Component', () => {
  const mockConfig = {
    version: '1.0.0',
    application: {
      start_at_login: false,
      hide_on_blur: true,
      clipboard_purge_delay_seconds: 45,
      global_hotkey: 'Ctrl+Shift+P',
      show_dashboard_on_startup: true,
    },
    gopass_core: {
      executable_path: 'gopass',
      auto_sync_on_write: true,
      default_store: 'root',
    },
    theme: { mode: 'system' }
  } as any;

  beforeEach(() => {
    vi.clearAllMocks();

    window.gopass = {
      listSecrets: vi.fn().mockResolvedValue([
        'personal/banking/chase',
        'personal/entertainment/netflix',
        'work/infra/aws-root',
      ]),
      showSecret: vi.fn().mockResolvedValue({
        password: 'mypassword123',
        metadata: { username: 'myusername' },
        rawBody: '',
      }),
      insertSecret: vi.fn(),
      quickCreateSecret: vi.fn().mockResolvedValue(undefined),
      pwgen: vi.fn().mockResolvedValue('InstantPass1234567890abc'),
      deleteSecret: vi.fn(),
      syncSecrets: vi.fn(),
      onSecretsChanged: vi.fn(() => vi.fn()),
    } as any;

    window.windowControl = {
      hideQuickAccess: vi.fn().mockResolvedValue(undefined),
      openQuickCreate: vi.fn().mockResolvedValue(undefined),
      openDashboard: vi.fn().mockResolvedValue(undefined),
      onShowQuickAccess: vi.fn(() => vi.fn()),
    } as any;

    window.clipboard = undefined as any;

    // Mock clipboard writeText
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: vi.fn().mockResolvedValue(undefined),
      },
      writable: true,
    });
  });

  it('renders search input and loads secrets flat list', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    expect(screen.getByPlaceholderText('Search secrets, paths, or commands...')).toBeInTheDocument();
    expect(window.gopass.listSecrets).toHaveBeenCalled();

    // Verify render list of secrets
    expect(screen.getByText('chase')).toBeInTheDocument();
    expect(screen.getByText('netflix')).toBeInTheDocument();
  });

  it('filters list based on fuzzy search input', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');
    
    await act(async () => {
      fireEvent.change(input, { target: { value: 'chase' } });
    });

    expect(screen.getByText('chase')).toBeInTheDocument();
    expect(screen.queryByText('netflix')).not.toBeInTheDocument();
  });

  it('calls showSecret and copies password on Enter press', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.gopass.showSecret).toHaveBeenCalledWith('personal/banking/chase');
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('mypassword123');
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('closes quick access window on Escape key press', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Escape', code: 'Escape' });
    });

    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('opens Quick Create on Ctrl+N even when search has 0 results and carries over domain', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.change(input, { target: { value: 'github.com' } });
    });

    await act(async () => {
      fireEvent.keyDown(input, { key: 'n', code: 'KeyN', ctrlKey: true });
    });

    expect(window.windowControl.openQuickCreate).toHaveBeenCalledWith({
      type: 'website',
      domain: 'github.com',
    });
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('opens Quick Create on Ctrl+Shift+N', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'N', code: 'KeyN', ctrlKey: true, shiftKey: true });
    });

    expect(window.windowControl.openQuickCreate).toHaveBeenCalledWith({ type: 'website' });
  });

  it('shows command row for /new and opens Quick Create on Enter', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.change(input, { target: { value: '/new' } });
    });

    expect(screen.getByText('Quick Create Secret')).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.windowControl.openQuickCreate).toHaveBeenCalledWith({
      type: 'website',
      domain: '',
      username: '',
    });
  });

  it('performs Instant Create on /new domain user and copies password', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.change(input, { target: { value: '/new github.com alice@example.com' } });
    });

    expect(screen.getByText('Instant Create github.com / alice@example.com')).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.gopass.pwgen).toHaveBeenCalledWith('-1 24 1');
    expect(window.gopass.quickCreateSecret).toHaveBeenCalledWith(
      'websites/github.com/alice@example.com',
      'InstantPass1234567890abc',
      { username: 'alice@example.com', url: 'https://github.com' },
      ''
    );
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('InstantPass1234567890abc');
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });

  it('guards against overwriting existing secret during /new instant create', async () => {
    vi.mocked(window.gopass.listSecrets).mockResolvedValueOnce([
      'websites/github.com/alice@example.com',
    ]);

    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.change(input, { target: { value: '/new github.com alice@example.com' } });
    });

    expect(screen.getByText(/Already exists/i)).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter', code: 'Enter' });
    });

    expect(window.gopass.quickCreateSecret).not.toHaveBeenCalled();
    expect(window.windowControl.openQuickCreate).toHaveBeenCalledWith({
      type: 'website',
      domain: 'github.com',
      username: 'alice@example.com',
    });
  });

  it('passes explicit edit action when pressing Alt+E', async () => {
    await act(async () => {
      render(<QuickAccess config={mockConfig} />);
    });

    const input = screen.getByPlaceholderText('Search secrets, paths, or commands...');

    await act(async () => {
      fireEvent.keyDown(input, { key: 'e', code: 'KeyE', altKey: true });
    });

    expect(window.windowControl.openDashboard).toHaveBeenCalledWith({
      action: 'edit',
      path: 'personal/banking/chase',
    });
    expect(window.windowControl.hideQuickAccess).toHaveBeenCalled();
  });
});
