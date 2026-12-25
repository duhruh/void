import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import DashboardSingularityFooter, {
  SINGULARITY_FOOTER_MINIMIZED_STORAGE_KEY,
  VAULT_ENTRY_DRAG_MIME,
  type DashboardSingularityFooterProps,
} from './DashboardSingularityFooter';

function makeDataTransfer(options: {
  types?: string[];
  data?: Record<string, string>;
  files?: File[];
}) {
  const data = options.data ?? {};
  const files = options.files ?? [];
  const types = options.types ?? [...Object.keys(data), ...(files.length > 0 ? ['Files'] : [])];
  return {
    types,
    files,
    dropEffect: 'none',
    getData: (type: string) => data[type] ?? '',
    setData: vi.fn(),
  };
}

function makeProps(
  overrides: Partial<DashboardSingularityFooterProps> = {}
): DashboardSingularityFooterProps {
  return {
    activeTab: 'vault',
    secrets: ['docs/us-passport.pdf', 'work/openai-api-key', 'acme/stripe-secret'],
    secretIdByPath: {
      'docs/us-passport.pdf': 'id-passport',
      'work/openai-api-key': 'id-openai',
      'acme/stripe-secret': 'id-stripe',
    },
    selectedSecretPath: 'docs/us-passport.pdf',
    defaultVaultId: 'personal',
    activeVaultKind: 'void-native',
    isDarkMode: true,
    docQaAvailableEntries: [
      { id: 'id-passport', path: 'docs/us-passport.pdf', kind: 'pdf' },
      { id: 'id-note', path: 'notes/onboarding.md', kind: 'markdown' },
    ],
    onSelectSecret: vi.fn(),
    onSecretSaved: vi.fn(),
    onStartVoidDrop: vi.fn(),
    onImportBinaryToVault: vi.fn(),
    onOpenDocQaDrawer: vi.fn(),
    onOpenRepoOnboarding: vi.fn(),
    onOpenAuditLog: vi.fn(),
    onOpenVaultCleanup: vi.fn(),
    onOpenSecurityWorkflows: vi.fn(),
    onOpenBrokerLease: vi.fn(),
    ...overrides,
  };
}

describe('DashboardSingularityFooter', () => {
  let purgeCallback: (() => void) | null = null;
  let streamCallback: ((event: any) => void) | null = null;

  beforeEach(() => {
    const store: Record<string, string> = {};
    const mockLocalStorage = {
      getItem: vi.fn((key: string) => store[key] ?? null),
      setItem: vi.fn((key: string, value: string) => {
        store[key] = String(value);
      }),
      removeItem: vi.fn((key: string) => {
        delete store[key];
      }),
      clear: vi.fn(() => {
        for (const k of Object.keys(store)) delete store[k];
      }),
      length: 0,
      key: vi.fn((idx: number) => Object.keys(store)[idx] ?? null),
    };
    Object.defineProperty(window, 'localStorage', {
      value: mockLocalStorage,
      writable: true,
      configurable: true,
    });
    purgeCallback = null;
    streamCallback = null;

    (window as any).windowControl = {
      onPurgeVolatileState: vi.fn((cb: () => void) => {
        purgeCallback = cb;
        return () => {
          purgeCallback = null;
        };
      }),
      getPathForFile: vi.fn((file: File) => (file as any).path || `/mock/${file.name}`),
      openExternal: vi.fn(),
    };

    (window as any).ai = {
      ingestParse: vi.fn().mockResolvedValue({
        sessionId: 'ingest-1',
        source: 'heuristic',
        draft: {
          path: 'api/stripe-secret',
          type: 'api_credential',
          tags: ['stripe'],
          metadata: { key: 'STRIPE_SECRET_KEY' },
          body: 'STRIPE_SECRET_KEY=sk_live_123',
          warnings: [],
          confidence: 0.92,
        },
      }),
      ingestApprove: vi.fn().mockResolvedValue({
        path: 'api/stripe-secret',
      }),
      ingestCancel: vi.fn().mockResolvedValue(true),
      docQaOpenSession: vi.fn().mockResolvedValue({
        sessionId: 'qa-1',
        documents: [{ id: 'id-passport', path: 'docs/us-passport.pdf', kind: 'pdf' }],
      }),
      docQaAskStream: vi.fn().mockResolvedValue({ streamId: 'stream-1' }),
      docQaCancelStream: vi.fn().mockResolvedValue(true),
      docQaCloseSession: vi.fn().mockResolvedValue(true),
      onStreamEvent: vi.fn((cb: (event: any) => void) => {
        streamCallback = cb;
        return () => {
          streamCallback = null;
        };
      }),
      semanticSearch: vi.fn().mockResolvedValue([]),
    };
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  it('renders docked expanded bar by default with aurora-tide orb', () => {
    render(<DashboardSingularityFooter {...makeProps()} />);

    const dock = screen.getByTestId('singularity-footer-dock');
    expect(dock).toBeInTheDocument();
    expect(dock).toHaveAttribute('data-orb-variant', 'aurora-tide');
    expect(dock).toHaveAttribute('data-orb-speed', 'calm');
    expect(screen.getByTestId('singularity-footer-input')).toBeInTheDocument();
  });

  it('minimizes to floating black hole orb, persists preference, and expands on click', () => {
    render(<DashboardSingularityFooter {...makeProps()} />);

    fireEvent.click(screen.getByTestId('singularity-footer-minimize-btn'));
    expect(localStorage.getItem(SINGULARITY_FOOTER_MINIMIZED_STORAGE_KEY)).toBe('true');

    const orb = screen.getByTestId('singularity-orb-minimized');
    expect(orb).toBeInTheDocument();
    expect(screen.queryByTestId('singularity-footer-dock')).not.toBeInTheDocument();

    fireEvent.click(orb);
    expect(localStorage.getItem(SINGULARITY_FOOTER_MINIMIZED_STORAGE_KEY)).toBe('false');
    expect(screen.getByTestId('singularity-footer-dock')).toBeInTheDocument();
  });

  it('scales up and enters hyper gravitational-pull when dragging a local file over minimized orb, then stages intent chips on drop', async () => {
    vi.useFakeTimers();
    localStorage.setItem(SINGULARITY_FOOTER_MINIMIZED_STORAGE_KEY, 'true');
    const props = makeProps();
    render(<DashboardSingularityFooter {...props} />);

    const orb = screen.getByTestId('singularity-orb-minimized');
    const pdfFile = new File(['%PDF-1.4'], 'receipt.pdf', { type: 'application/pdf' });
    const dt = makeDataTransfer({ files: [pdfFile] });

    act(() => {
      fireEvent.dragOver(orb, { dataTransfer: dt });
    });
    expect(orb).toHaveAttribute('data-drop-hovered', 'true');
    expect(orb).toHaveAttribute('data-orb-variant', 'gravitational-pull');
    expect(orb).toHaveAttribute('data-orb-speed', 'hyper');

    act(() => {
      fireEvent.drop(orb, { dataTransfer: dt });
      vi.advanceTimersByTime(220);
    });

    expect(screen.getByTestId('singularity-footer-dock')).toBeInTheDocument();
    expect(screen.getByTestId('singularity-staged-chip')).toHaveTextContent('receipt.pdf');
    expect(screen.getByTestId('staged-item-sheet')).toBeInTheDocument();
    expect(screen.getByTestId('staged-action-encrypt-vault')).toBeInTheDocument();
    expect(screen.getByTestId('staged-action-void-drop')).toBeInTheDocument();
    expect(screen.getByTestId('staged-action-redact-drop')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('staged-action-void-drop'));
    await Promise.resolve();
    expect(props.onStartVoidDrop).toHaveBeenCalledWith(
      expect.objectContaining({
        file: pdfFile,
        name: 'receipt.pdf',
        redactIntent: false,
      })
    );
  });

  it('stages a dragged Vault entry without plaintext secrets and routes to Void Drop or Ask', async () => {
    vi.useFakeTimers();
    localStorage.setItem(SINGULARITY_FOOTER_MINIMIZED_STORAGE_KEY, 'true');
    const props = makeProps();
    render(<DashboardSingularityFooter {...props} />);

    const orb = screen.getByTestId('singularity-orb-minimized');
    const dt = makeDataTransfer({
      types: [VAULT_ENTRY_DRAG_MIME],
      data: {
        [VAULT_ENTRY_DRAG_MIME]: JSON.stringify(['docs/us-passport.pdf']),
      },
    });

    fireEvent.drop(orb, { dataTransfer: dt });
    act(() => {
      vi.advanceTimersByTime(220);
    });

    expect(screen.getByTestId('singularity-staged-chip')).toHaveTextContent('us-passport.pdf');
    expect(screen.getByTestId('staged-action-ask')).toBeInTheDocument();
    expect(screen.getByTestId('staged-action-void-drop')).toBeInTheDocument();
    expect(screen.getByTestId('staged-action-redact-drop')).toBeInTheDocument();
    expect(screen.getByTestId('staged-action-open-vault')).toBeInTheDocument();

    fireEvent.click(screen.getByTestId('staged-action-redact-drop'));
    await Promise.resolve();
    expect(props.onStartVoidDrop).toHaveBeenCalledWith({
      vaultPath: 'docs/us-passport.pdf',
      redactIntent: true,
    });
  });

  it('preserves multiline .env paste and renders inline Draft-then-Approve card without auto-saving', async () => {
    const props = makeProps();
    render(<DashboardSingularityFooter {...props} />);

    const input = screen.getByTestId('singularity-footer-input');
    const envPayload = 'STRIPE_SECRET_KEY=sk_live_12345678901234567890\nDATABASE_URL=postgres://user:pass@localhost/db';

    await act(async () => {
      fireEvent.paste(input, {
        clipboardData: {
          getData: (type: string) => (type === 'text/plain' ? envPayload : ''),
        },
      });
    });

    await waitFor(() => {
      expect(window.ai!.ingestParse).toHaveBeenCalledWith(
        envPayload,
        props.secrets,
        'personal'
      );
    });
    expect(window.ai!.ingestApprove).not.toHaveBeenCalled();
    expect(screen.getByTestId('singularity-upward-sheet')).toHaveAttribute(
      'data-sheet-mode',
      'ingest'
    );
  });

  it('routes slash commands without auto-mutating state', async () => {
    const props = makeProps();
    render(<DashboardSingularityFooter {...props} />);

    const input = screen.getByTestId('singularity-footer-input');

    fireEvent.change(input, { target: { value: '/scan "C:\\code\\acme-web"' } });
    expect(screen.getByTestId('singularity-parsed-intent-row')).toBeInTheDocument();

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter' });
    });
    expect(props.onOpenRepoOnboarding).toHaveBeenCalledWith('C:\\code\\acme-web');

    fireEvent.change(input, { target: { value: '/cleanup' } });
    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter' });
    });
    expect(props.onOpenVaultCleanup).toHaveBeenCalledTimes(1);

    fireEvent.change(input, { target: { value: '/panic' } });
    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter' });
    });
    expect(props.onOpenSecurityWorkflows).toHaveBeenCalledTimes(1);

    fireEvent.change(input, { target: { value: '/drop acme/stripe-secret for 1h signed' } });
    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter' });
    });
    expect(props.onStartVoidDrop).toHaveBeenCalledWith({
      vaultPath: 'acme/stripe-secret',
      name: 'acme/stripe-secret',
      quickPreset: true,
    });
  });

  it('streams inline RAM Doc Q&A safely and purges state on security purge event', async () => {
    render(<DashboardSingularityFooter {...makeProps()} />);

    const input = screen.getByTestId('singularity-footer-input');
    fireEvent.change(input, { target: { value: 'When does my passport expire?' } });

    await act(async () => {
      fireEvent.keyDown(input, { key: 'Enter' });
    });

    await waitFor(() => {
      expect(window.ai!.docQaOpenSession).toHaveBeenCalledWith('personal', ['id-passport']);
      expect(window.ai!.docQaAskStream).toHaveBeenCalledWith('qa-1', 'When does my passport expire?');
    });

    act(() => {
      streamCallback?.({
        streamId: 'stream-1',
        type: 'chunk',
        chunk: 'Expires **Oct 14, 2029**.<script>alert(1)</script>',
      });
    });

    const answerEl = screen.getByTestId('singularity-doc-qa-answer');
    expect(answerEl).toHaveTextContent('Expires Oct 14, 2029.');
    expect(answerEl.innerHTML).not.toContain('<script>');

    act(() => {
      purgeCallback?.();
    });

    expect(window.ai!.docQaCancelStream).toHaveBeenCalledWith('stream-1');
    expect(window.ai!.docQaCloseSession).toHaveBeenCalledWith('qa-1');
    expect(screen.queryByTestId('singularity-upward-sheet')).not.toBeInTheDocument();
    expect(input).toHaveValue('');
  });
});
