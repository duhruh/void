import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Alert,
  Autocomplete,
  Box,
  Button,
  Checkbox,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  List,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  MenuItem,
  Tab,
  Tabs,
  TextField,
  Typography,
} from '@mui/material';
import CameraAltIcon from '@mui/icons-material/CameraAltOutlined';
import UploadFileIcon from '@mui/icons-material/UploadFileOutlined';
import ChevronLeftIcon from '@mui/icons-material/ChevronLeftOutlined';
import ChevronRightIcon from '@mui/icons-material/ChevronRightOutlined';
import QrCodeIcon from '@mui/icons-material/QrCode2Outlined';
import type { TotpConfig } from '../../main/totp';
import { decodeQrFromImageBlob, decodeQrFromVideoFrame } from '../utils/qrDecode';

interface TotpMigrationDialogProps {
  open: boolean;
  onClose: () => void;
  secrets: string[];
  selectedSecretPath?: string | null;
  activeVault?: { id: string; kind: string } | null;
  secretIdByPath?: Record<string, string>;
  onImported: () => Promise<void> | void;
}

type ImportAction = 'attach' | 'create' | 'skip';

interface ImportCandidate {
  id: string;
  uri: string;
  config: TotpConfig;
  action: ImportAction;
  attachPath: string | null;
  createPath: string;
}

interface LiveCodeEntry {
  formattedCode: string;
  remainingSeconds: number;
}

function slugify(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'account';
}

function getCandidateTargetPath(c: ImportCandidate): string {
  return c.action === 'attach' ? (c.attachPath || '').trim() : c.createPath.trim();
}

/**
 * Suggests the best matching existing vault secret path for an imported TOTP entry.
 * When an issuer is present, an issuer/domain match is REQUIRED so an unrelated domain
 * sharing the user's email (e.g. `aaa.com/user@example.com`) never outscores the real
 * service secret (e.g. `amazon.com/default`).
 */
export function suggestMatchingSecret(secrets: string[], config: TotpConfig): string | null {
  const rawIssuer = config.issuer?.toLowerCase().trim() || '';
  const account = config.account?.toLowerCase().trim() || '';
  if (!rawIssuer && !account) return null;

  const normalizedIssuer = rawIssuer.replace(/^https?:\/\//, '').replace(/^www\./, '');
  const issuerStem = normalizedIssuer.split('.')[0].replace(/[^a-z0-9]+/g, '');
  const issuerTokens = normalizedIssuer
    .split(/[^a-z0-9]+/)
    .filter((t) => t.length >= 3);

  let best: string | null = null;
  let bestScore = 0;

  for (const s of secrets) {
    const lower = s.toLowerCase();
    const segments = lower.split('/').filter(Boolean);
    let score = 0;

    if (rawIssuer.length >= 2) {
      let issuerMatched = false;

      // Strongest signal: exact segment or domain host match (e.g. "amazon" or "amazon.com")
      const hasExactSegment = segments.some((seg) => {
        if (seg === normalizedIssuer || seg === issuerStem) return true;
        if (issuerStem.length >= 3 && (seg.startsWith(`${issuerStem}.`) || seg.startsWith(`${issuerStem}-`))) {
          return true;
        }
        return false;
      });

      if (hasExactSegment) {
        score += 10;
        issuerMatched = true;
      } else if (lower.includes(normalizedIssuer)) {
        score += 6;
        issuerMatched = true;
      } else if (issuerStem.length >= 3 && lower.includes(issuerStem)) {
        score += 6;
        issuerMatched = true;
      } else if (issuerTokens.length > 0 && issuerTokens.every((tok) => lower.includes(tok))) {
        score += 5;
        issuerMatched = true;
      }

      // Never match an unrelated service solely because the email/account matches
      if (!issuerMatched) {
        continue;
      }

      // Use account/email strictly as a tie-breaker among issuer matches
      if (account) {
        if (lower.includes(account)) {
          score += 3;
        } else {
          const localPart = account.split('@')[0];
          if (localPart && localPart.length >= 3 && lower.includes(localPart)) {
            score += 1;
          }
        }
      }
    } else if (account && lower.includes(account)) {
      score += 4;
    }

    if (score > bestScore) {
      bestScore = score;
      best = s;
    }
  }

  return bestScore > 0 ? best : null;
}

export default function TotpMigrationDialog({
  open,
  onClose,
  secrets,
  selectedSecretPath,
  activeVault,
  secretIdByPath,
  onImported,
}: TotpMigrationDialogProps) {
  const [tab, setTab] = useState<'import' | 'export'>('import');

  // --- Import State ---
  const [importUriInput, setImportUriInput] = useState('');
  const [importError, setImportError] = useState('');
  const [candidates, setCandidates] = useState<ImportCandidate[]>([]);
  const [liveCodes, setLiveCodes] = useState<Record<string, LiveCodeEntry>>({});
  const candidatesRef = useRef<ImportCandidate[]>([]);
  candidatesRef.current = candidates;
  const ingestUriRef = useRef<(raw: string) => Promise<void>>(async () => {});
  const [skippedHotp, setSkippedHotp] = useState<Array<{ name: string; issuer: string }>>([]);
  const [scannedBatches, setScannedBatches] = useState<Map<string, Set<number>>>(new Map());
  const [batchProgressText, setBatchProgressText] = useState('');
  const [importing, setImporting] = useState(false);
  const [importSuccess, setImportSuccess] = useState('');
  const [decodingQr, setDecodingQr] = useState(false);
  const [dragOverQr, setDragOverQr] = useState(false);

  // Webcam state for Import tab
  const [scanning, setScanning] = useState(false);
  const [cameraError, setCameraError] = useState('');
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // --- Export State ---
  const [exportSearch, setExportSearch] = useState('');
  const [selectedForExport, setSelectedForExport] = useState<Set<string>>(new Set());
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState('');
  const [migrationQrUrls, setMigrationQrUrls] = useState<string[]>([]);
  const [currentQrIndex, setCurrentQrIndex] = useState(0);
  const [exportSkipped, setExportSkipped] = useState<Array<{ label: string; reason: string; fallbackUri?: string }>>([]);
  const [fallbackQrUrl, setFallbackQrUrl] = useState<string | null>(null);
  const [fallbackQrTitle, setFallbackQrTitle] = useState('');

  const stopCamera = useCallback(() => {
    if (scanTimerRef.current !== null) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
  }, []);

  useEffect(() => {
    if (!open || tab !== 'import' || !scanning) {
      stopCamera();
      return;
    }

    let cancelled = false;
    setCameraError('');

    const start = async () => {
      if (!navigator.mediaDevices?.getUserMedia) {
        setCameraError('Camera access is not available in this environment.');
        return;
      }
      try {
        const stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' },
        });
        if (cancelled) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        streamRef.current = stream;
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          await videoRef.current.play();
        }
        scanTimerRef.current = window.setInterval(() => {
          if (!videoRef.current || !canvasRef.current) return;
          const decoded = decodeQrFromVideoFrame(videoRef.current, canvasRef.current);
          if (decoded) {
            void ingestUriRef.current(decoded);
          }
        }, 300);
      } catch (err: any) {
        if (!cancelled) {
          setCameraError(err?.message || 'Unable to access webcam.');
        }
      }
    };

    void start();
    return () => {
      cancelled = true;
      stopCamera();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, tab, scanning, stopCamera]);

  const candidateIdsKey = useMemo(() => candidates.map((c) => c.id).join(','), [candidates]);

  // Refresh live codes in a separate state map so the 1s tick never overwrites user edits in `candidates`.
  useEffect(() => {
    if (!open || !candidateIdsKey || !window.totp?.generate) return;

    let cancelled = false;
    const tick = async () => {
      const snapshot = candidatesRef.current;
      const entries = await Promise.all(
        snapshot.map(async (c) => {
          try {
            const res = await window.totp.generate(c.uri);
            return [c.id, { formattedCode: res.formattedCode, remainingSeconds: res.remainingSeconds }] as const;
          } catch {
            return null;
          }
        })
      );
      if (!cancelled) {
        setLiveCodes((prev) => {
          const next = { ...prev };
          for (const item of entries) {
            if (item) {
              next[item[0]] = item[1];
            }
          }
          return next;
        });
      }
    };

    const interval = window.setInterval(() => {
      void tick();
    }, 1000);

    return () => {
      cancelled = true;
      window.clearInterval(interval);
    };
  }, [open, candidateIdsKey]);

  const ingestUri = useCallback(
    async (raw: string) => {
      const trimmed = raw.trim();
      if (!trimmed || !window.totp) return;
      setImportError('');
      setImportSuccess('');

      try {
        if (trimmed.toLowerCase().startsWith('otpauth-migration://')) {
          const batch = await window.totp.decodeMigration(trimmed);
          const batchKey = `${batch.batchId}:${batch.batchSize}`;

          // Avoid double-adding identical QR scans
          let alreadyScanned = false;
          setScannedBatches((prev) => {
            const copy = new Map(prev);
            const set = new Set(copy.get(batchKey) || []);
            if (set.has(batch.batchIndex)) {
              alreadyScanned = true;
              return prev;
            }
            set.add(batch.batchIndex);
            copy.set(batchKey, set);
            if (batch.batchSize > 1) {
              setBatchProgressText(
                set.size >= batch.batchSize
                  ? `Scanned all ${batch.batchSize} of ${batch.batchSize} QR codes.`
                  : `Scanned ${set.size} of ${batch.batchSize} QR codes — show the next QR code.`
              );
            } else {
              setBatchProgressText('');
            }
            return copy;
          });

          if (alreadyScanned) return;

          if (batch.batchSize <= 1) {
            setScanning(false);
          }

          if (batch.skippedHotp.length > 0) {
            setSkippedHotp((prev) => [...prev, ...batch.skippedHotp]);
          }

          const initialLiveUpdates: Record<string, LiveCodeEntry> = {};
          const newCandidates: ImportCandidate[] = await Promise.all(
            batch.entries.map(async (entry, idx) => {
              const id = `${entry.config.secret}-${Date.now()}-${idx}`;
              const matched = suggestMatchingSecret(secrets, entry.config);
              const defaultPath = `totp/${slugify(entry.config.issuer || 'service')}/${slugify(
                entry.config.account || `account-${idx + 1}`
              )}`;
              let formattedCode = '------';
              let remainingSeconds = 30;
              try {
                const res = await window.totp.generate(entry.uri);
                formattedCode = res.formattedCode;
                remainingSeconds = res.remainingSeconds;
              } catch {
                // ignore
              }
              initialLiveUpdates[id] = { formattedCode, remainingSeconds };
              return {
                id,
                uri: entry.uri,
                config: entry.config,
                action: matched ? 'attach' : 'create',
                attachPath: matched,
                createPath: defaultPath,
              };
            })
          );

          setLiveCodes((prev) => ({ ...prev, ...initialLiveUpdates }));
          setCandidates((prev) => {
            const existingSecrets = new Set(prev.map((c) => c.config.secret));
            const unique = newCandidates.filter((c) => !existingSecrets.has(c.config.secret));
            return [...prev, ...unique];
          });
          setImportUriInput('');
        } else {
          // Single otpauth://totp/... or steam://... URI
          const cfg = await window.totp.parse(trimmed);
          const canonical = await window.totp.buildUri(cfg);
          const matched = suggestMatchingSecret(secrets, cfg);
          const defaultPath = `totp/${slugify(cfg.issuer || 'service')}/${slugify(cfg.account || 'account')}`;
          const res = await window.totp.generate(canonical);
          const id = `${cfg.secret}-${Date.now()}`;
          setScanning(false);
          setLiveCodes((prev) => ({
            ...prev,
            [id]: { formattedCode: res.formattedCode, remainingSeconds: res.remainingSeconds },
          }));
          setCandidates((prev) => {
            if (prev.some((c) => c.config.secret === cfg.secret)) return prev;
            return [
              ...prev,
              {
                id,
                uri: canonical,
                config: cfg,
                action: matched ? 'attach' : 'create',
                attachPath: matched,
                createPath: defaultPath,
              },
            ];
          });
          setImportUriInput('');
        }
      } catch (err: any) {
        setImportError(err?.message || 'Failed to parse TOTP QR code or URI.');
      }
    },
    [secrets]
  );

  ingestUriRef.current = ingestUri;

  const handleImageBlob = async (blob: Blob) => {
    setDecodingQr(true);
    setImportError('');
    try {
      const decoded = await decodeQrFromImageBlob(blob);
      if (!decoded) {
        setImportError(
          'No QR code detected in the image. Try cropping closer to the QR code or ensuring it is in focus.'
        );
        return;
      }
      await ingestUri(decoded);
    } catch (err: any) {
      setImportError(err?.message || 'Failed to decode QR image.');
    } finally {
      setDecodingQr(false);
    }
  };

  const handleDropQr = async (e: React.DragEvent) => {
    if (tab !== 'import') return;
    e.preventDefault();
    setDragOverQr(false);
    const file = Array.from(e.dataTransfer?.files || []).find((f) => f.type.startsWith('image/'));
    if (file) {
      await handleImageBlob(file);
    }
  };

  const handlePaste = async (e: React.ClipboardEvent) => {
    if (tab !== 'import') return;
    const items = e.clipboardData?.items;
    if (!items) return;
    for (let i = 0; i < items.length; i++) {
      if (items[i].type.startsWith('image/')) {
        e.preventDefault();
        const file = items[i].getAsFile();
        if (file) await handleImageBlob(file);
        return;
      }
    }
  };

  const handleCommitImport = async () => {
    const useVaultApi = Boolean(activeVault && activeVault.kind !== 'gopass' && window.vault?.putEntry);
    if (!useVaultApi && !window.gopass) return;
    const active = candidates.filter((c) => c.action !== 'skip' && getCandidateTargetPath(c));
    if (active.length === 0) return;

    setImporting(true);
    setImportError('');
    try {
      for (const item of active) {
        const path = getCandidateTargetPath(item);
        if (useVaultApi && activeVault && window.vault?.putEntry && window.vault?.getEntry) {
          if (item.action === 'attach') {
            const entryId = secretIdByPath?.[path] || path;
            const existing = await window.vault.getEntry(activeVault.id, entryId);
            await window.vault.putEntry(activeVault.id, {
              ...existing,
              totpUri: item.uri,
              updatedAt: Date.now(),
            });
          } else {
            const metadata: Record<string, string> = {};
            if (item.config.account) {
              metadata.username = item.config.account;
            }
            await window.vault.putEntry(activeVault.id, {
              id: path,
              path,
              type: 'login',
              tags: [],
              updatedAt: Date.now(),
              brokerable: false,
              secret: '',
              metadata,
              body: '',
              totpUri: item.uri,
            });
          }
        } else if (window.gopass) {
          if (item.action === 'attach') {
            const existing = await window.gopass.showSecret(path);
            await window.gopass.insertSecret(
              path,
              existing.password,
              existing.metadata,
              existing.rawBody,
              item.uri
            );
          } else {
            const metadata: Record<string, string> = {};
            if (item.config.account) {
              metadata.username = item.config.account;
            }
            await window.gopass.insertSecret(path, '', metadata, '', item.uri);
          }
        }
      }

      await onImported();
      setImportSuccess(`Imported ${active.length} TOTP ${active.length === 1 ? 'account' : 'accounts'}.`);
      setCandidates([]);
      setLiveCodes({});
      setScannedBatches(new Map());
      setBatchProgressText('');
    } catch (err: any) {
      setImportError(err?.message || 'Failed to save imported TOTP accounts.');
    } finally {
      setImporting(false);
    }
  };

  const filteredSecretsForExport = useMemo(() => {
    const q = exportSearch.trim().toLowerCase();
    if (!q) return secrets;
    return secrets.filter((s) => s.toLowerCase().includes(q));
  }, [secrets, exportSearch]);

  const toggleExportSelection = (path: string) => {
    setSelectedForExport((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const handleGenerateExportQr = async () => {
    const useVaultApi = Boolean(activeVault && activeVault.kind !== 'gopass' && window.vault?.getEntry);
    if ((!useVaultApi && !window.gopass) || !window.totp || selectedForExport.size === 0) return;
    setExporting(true);
    setExportError('');
    setMigrationQrUrls([]);
    setExportSkipped([]);
    setCurrentQrIndex(0);

    try {
      const paths = Array.from(selectedForExport);
      const uris: string[] = [];
      const uriToPath = new Map<string, string>();
      const localSkipped: Array<{ label: string; reason: string; fallbackUri?: string }> = [];

      for (const secretPath of paths) {
        try {
          let totpUri: string | undefined;
          if (useVaultApi && activeVault && window.vault?.getEntry) {
            const entryId = secretIdByPath?.[secretPath] || secretPath;
            const entry = await window.vault.getEntry(activeVault.id, entryId);
            totpUri = entry.totpUri;
          } else if (window.gopass) {
            const data = await window.gopass.showSecret(secretPath);
            totpUri = data.totpUri;
          }
          if (!totpUri) {
            localSkipped.push({ label: secretPath, reason: 'No TOTP configured on this secret.' });
            continue;
          }
          uris.push(totpUri);
          uriToPath.set(totpUri, secretPath);
        } catch (err: any) {
          localSkipped.push({
            label: secretPath,
            reason: err?.message || 'Failed to read secret.',
          });
        }
      }

      if (uris.length > 0) {
        const encoded = await window.totp.encodeMigration(uris);
        for (const skip of encoded.skippedIncompatible) {
          localSkipped.push({
            label: uriToPath.get(skip.uri) || skip.uri,
            reason: skip.reason,
            fallbackUri: skip.reason.includes('Steam Guard') ? undefined : skip.uri,
          });
        }

        const dataUrls = await Promise.all(
          encoded.migrationUris.map((migUri) => window.totp.generateQr(migUri))
        );
        setMigrationQrUrls(dataUrls);
      }

      setExportSkipped(localSkipped);
    } catch (err: any) {
      setExportError(err?.message || 'Failed to generate transfer QR code.');
    } finally {
      setExporting(false);
    }
  };

  const handleShowFallbackQr = async (title: string, uri: string) => {
    if (!window.totp?.generateQr) return;
    try {
      const url = await window.totp.generateQr(uri);
      setFallbackQrTitle(title);
      setFallbackQrUrl(url);
    } catch (err: any) {
      setExportError(err?.message || 'Failed to generate fallback QR code.');
    }
  };

  const handleClose = () => {
    stopCamera();
    setScanning(false);
    onClose();
  };

  const isScannedBatchCount = scannedBatches.size;

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="md" fullWidth onPaste={handlePaste}>
      <DialogTitle sx={{ fontWeight: 600, display: 'flex', alignItems: 'center', gap: 1 }}>
        <QrCodeIcon color="primary" />
        Google Authenticator Transfer
      </DialogTitle>
      <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: 0 }}>
        <Tabs value={tab} onChange={(_, v) => setTab(v)} sx={{ borderBottom: '1px solid var(--color-surface-variant)' }}>
          <Tab value="import" label="Import from Google Authenticator" sx={{ textTransform: 'none' }} />
          <Tab value="export" label="Export to Google Authenticator" sx={{ textTransform: 'none' }} />
        </Tabs>

        {tab === 'import' && (
          <Box
            onDragOver={(e) => {
              if (Array.from(e.dataTransfer?.types || []).includes('Files')) {
                e.preventDefault();
                setDragOverQr(true);
              }
            }}
            onDragLeave={() => setDragOverQr(false)}
            onDrop={(e) => void handleDropQr(e)}
            sx={{
              display: 'flex',
              flexDirection: 'column',
              gap: 2,
              borderRadius: '10px',
              outline: dragOverQr ? '2px dashed var(--color-primary)' : 'none',
              outlineOffset: '4px',
              backgroundColor: dragOverQr ? 'rgba(103, 80, 164, 0.06)' : 'transparent',
            }}
          >
            <Typography variant="body2" color="text.secondary">
              In Google Authenticator, open <strong>Transfer accounts → Export accounts</strong>, then scan the QR code(s) with your webcam, upload/drop/paste a screenshot, or paste the <code>otpauth-migration://</code> URI.
            </Typography>

            <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
              <Button
                variant={scanning ? 'contained' : 'outlined'}
                size="small"
                startIcon={<CameraAltIcon />}
                onClick={() => setScanning((s) => !s)}
                sx={{ textTransform: 'none' }}
              >
                {scanning ? 'Stop Webcam' : 'Scan with Webcam'}
              </Button>
              <Button
                variant="outlined"
                size="small"
                disabled={decodingQr}
                startIcon={decodingQr ? <CircularProgress size={16} /> : <UploadFileIcon />}
                onClick={() => fileInputRef.current?.click()}
                sx={{ textTransform: 'none' }}
              >
                {decodingQr ? 'Scanning Image…' : 'Upload QR Image'}
              </Button>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*"
                style={{ display: 'none' }}
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (file) void handleImageBlob(file);
                }}
              />
              {isScannedBatchCount > 0 && (
                <Button
                  size="small"
                  onClick={() => {
                    setScannedBatches(new Map());
                    setBatchProgressText('');
                    setCandidates([]);
                    setLiveCodes({});
                    setSkippedHotp([]);
                  }}
                  sx={{ textTransform: 'none' }}
                >
                  Clear Batch
                </Button>
              )}
            </Box>

            {scanning && (
              <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1 }}>
                {cameraError ? (
                  <Alert severity="error" sx={{ width: '100%' }}>
                    {cameraError}
                  </Alert>
                ) : (
                  <>
                    <video
                      ref={videoRef}
                      playsInline
                      muted
                      style={{ width: '100%', maxWidth: 360, borderRadius: '12px', backgroundColor: '#000' }}
                    />
                    <canvas ref={canvasRef} style={{ display: 'none' }} />
                  </>
                )}
              </Box>
            )}

            <Box sx={{ display: 'flex', gap: 1 }}>
              <TextField
                fullWidth
                size="small"
                label="Paste otpauth-migration:// or otpauth:// URI"
                value={importUriInput}
                onChange={(e) => setImportUriInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && importUriInput.trim()) {
                    void ingestUri(importUriInput);
                  }
                }}
              />
              <Button
                variant="contained"
                size="small"
                disabled={!importUriInput.trim()}
                onClick={() => void ingestUri(importUriInput)}
                sx={{ textTransform: 'none', flexShrink: 0 }}
              >
                Decode
              </Button>
            </Box>

            {batchProgressText && <Alert severity="info">{batchProgressText}</Alert>}
            {importError && <Alert severity="error">{importError}</Alert>}
            {importSuccess && <Alert severity="success">{importSuccess}</Alert>}

            {skippedHotp.length > 0 && (
              <Alert severity="warning">
                Skipped {skippedHotp.length} legacy counter-based HOTP{' '}
                {skippedHotp.length === 1 ? 'account' : 'accounts'} (not supported):{' '}
                {skippedHotp.map((h) => [h.issuer, h.name].filter(Boolean).join(': ')).join(', ')}
              </Alert>
            )}

            {candidates.length > 0 && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5, maxHeight: 320, overflowY: 'auto', pr: 0.5 }}>
                {candidates.map((cand) => (
                  <Box
                    key={cand.id}
                    sx={{
                      border: '1px solid var(--color-surface-variant)',
                      borderRadius: '10px',
                      p: 1.5,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 1,
                    }}
                  >
                    <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 1 }}>
                      <Box sx={{ minWidth: 0 }}>
                        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                          {cand.config.issuer || 'Unknown Service'}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          {cand.config.account || 'Account'} · {cand.config.algorithm} · {cand.config.digits} digits
                        </Typography>
                      </Box>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexShrink: 0 }}>
                        <Chip
                          label={`${liveCodes[cand.id]?.formattedCode || '------'} (${
                            liveCodes[cand.id]?.remainingSeconds ?? 30
                          }s)`}
                          size="small"
                          sx={{ fontFamily: 'monospace', fontWeight: 700 }}
                        />
                      </Box>
                    </Box>

                    <Box sx={{ display: 'flex', gap: 1, alignItems: 'center', flexWrap: 'wrap' }}>
                      <TextField
                        select
                        size="small"
                        value={cand.action}
                        onChange={(e) => {
                          const nextAction = e.target.value as ImportAction;
                          setCandidates((prev) =>
                            prev.map((c) => (c.id === cand.id ? { ...c, action: nextAction } : c))
                          );
                        }}
                        sx={{ width: 205 }}
                      >
                        <MenuItem value="attach">Attach to existing</MenuItem>
                        <MenuItem value="create">Create new secret</MenuItem>
                        <MenuItem value="skip">Skip</MenuItem>
                      </TextField>

                      {cand.action === 'attach' && (
                        <Autocomplete
                          size="small"
                          options={secrets}
                          value={cand.attachPath}
                          onChange={(_, val) => {
                            setCandidates((prev) =>
                              prev.map((c) => (c.id === cand.id ? { ...c, attachPath: val || null } : c))
                            );
                          }}
                          renderInput={(params) => <TextField {...params} label="Existing secret path" />}
                          sx={{ flex: 1, minWidth: 220 }}
                        />
                      )}

                      {cand.action === 'create' && (
                        <TextField
                          size="small"
                          label="New secret path"
                          value={cand.createPath}
                          onChange={(e) => {
                            const val = e.target.value;
                            setCandidates((prev) =>
                              prev.map((c) => (c.id === cand.id ? { ...c, createPath: val } : c))
                            );
                          }}
                          sx={{ flex: 1, minWidth: 220 }}
                        />
                      )}
                    </Box>
                  </Box>
                ))}
              </Box>
            )}
          </Box>
        )}

        {tab === 'export' && (
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            <Typography variant="body2" color="text.secondary">
              Select only the secrets you want to transfer. Void will decrypt only your selected entries to build Google Authenticator transfer QR code(s).
            </Typography>

            <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
              <TextField
                fullWidth
                size="small"
                placeholder="Filter secrets..."
                value={exportSearch}
                onChange={(e) => setExportSearch(e.target.value)}
              />
              {selectedSecretPath && (
                <Button
                  size="small"
                  variant="outlined"
                  onClick={() => {
                    setSelectedForExport((prev) => {
                      const next = new Set(prev);
                      next.add(selectedSecretPath);
                      return next;
                    });
                  }}
                  sx={{ textTransform: 'none', flexShrink: 0 }}
                >
                  Select Current
                </Button>
              )}
            </Box>

            <List
              dense
              sx={{
                maxHeight: 200,
                overflowY: 'auto',
                border: '1px solid var(--color-surface-variant)',
                borderRadius: '10px',
                p: 0,
              }}
            >
              {filteredSecretsForExport.map((s) => (
                <ListItem key={s} disablePadding>
                  <ListItemButton dense onClick={() => toggleExportSelection(s)}>
                    <ListItemIcon sx={{ minWidth: 36 }}>
                      <Checkbox edge="start" checked={selectedForExport.has(s)} tabIndex={-1} disableRipple size="small" />
                    </ListItemIcon>
                    <ListItemText primary={s} primaryTypographyProps={{ fontSize: '13px' }} />
                  </ListItemButton>
                </ListItem>
              ))}
              {filteredSecretsForExport.length === 0 && (
                <ListItem>
                  <ListItemText primary="No matching secrets." />
                </ListItem>
              )}
            </List>

            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <Typography variant="caption" color="text.secondary">
                {selectedForExport.size} selected
              </Typography>
              <Button
                variant="contained"
                disabled={selectedForExport.size === 0 || exporting}
                onClick={() => void handleGenerateExportQr()}
                startIcon={exporting ? <CircularProgress size={16} color="inherit" /> : <QrCodeIcon />}
                sx={{ textTransform: 'none' }}
              >
                Generate Transfer QR
              </Button>
            </Box>

            {exportError && <Alert severity="error">{exportError}</Alert>}

            {migrationQrUrls.length > 0 && (
              <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1 }}>
                <Box
                  sx={{
                    p: 2,
                    backgroundColor: '#fff',
                    borderRadius: '12px',
                    border: '1px solid var(--color-surface-variant)',
                  }}
                >
                  <img
                    src={migrationQrUrls[currentQrIndex]}
                    alt={`Transfer QR ${currentQrIndex + 1} of ${migrationQrUrls.length}`}
                    style={{ width: 240, height: 240, display: 'block' }}
                  />
                </Box>
                {migrationQrUrls.length > 1 && (
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <IconButton
                      size="small"
                      disabled={currentQrIndex === 0}
                      onClick={() => setCurrentQrIndex((i) => Math.max(0, i - 1))}
                    >
                      <ChevronLeftIcon />
                    </IconButton>
                    <Typography variant="caption">
                      QR {currentQrIndex + 1} of {migrationQrUrls.length}
                    </Typography>
                    <IconButton
                      size="small"
                      disabled={currentQrIndex >= migrationQrUrls.length - 1}
                      onClick={() => setCurrentQrIndex((i) => Math.min(migrationQrUrls.length - 1, i + 1))}
                    >
                      <ChevronRightIcon />
                    </IconButton>
                  </Box>
                )}
                <Typography variant="caption" color="text.secondary" textAlign="center">
                  In Google Authenticator, open <strong>Transfer accounts → Import accounts</strong> and scan.
                </Typography>
              </Box>
            )}

            {exportSkipped.length > 0 && (
              <Alert severity="warning">
                <Typography variant="caption" sx={{ fontWeight: 600, display: 'block', mb: 0.5 }}>
                  Skipped entries:
                </Typography>
                {exportSkipped.map((item, idx) => (
                  <Box key={idx} sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                    <Typography variant="caption">
                      <strong>{item.label}</strong>: {item.reason}
                    </Typography>
                    {item.fallbackUri && (
                      <Button
                        size="small"
                        onClick={() => void handleShowFallbackQr(item.label, item.fallbackUri!)}
                        sx={{ textTransform: 'none', fontSize: '11px', py: 0 }}
                      >
                        Show single QR
                      </Button>
                    )}
                  </Box>
                ))}
              </Alert>
            )}
          </Box>
        )}
      </DialogContent>

      <DialogActions>
        <Button onClick={handleClose}>Close</Button>
        {tab === 'import' && candidates.some((c) => c.action !== 'skip' && getCandidateTargetPath(c)) && (
          <Button
            variant="contained"
            disabled={importing}
            onClick={() => void handleCommitImport()}
            startIcon={importing ? <CircularProgress size={16} color="inherit" /> : undefined}
            sx={{ textTransform: 'none' }}
          >
            Import Selected ({candidates.filter((c) => c.action !== 'skip' && getCandidateTargetPath(c)).length})
          </Button>
        )}
      </DialogActions>

      {/* Fallback single QR modal for non-30s entries */}
      <Dialog open={Boolean(fallbackQrUrl)} onClose={() => setFallbackQrUrl(null)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 600 }}>{fallbackQrTitle}</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1 }}>
          {fallbackQrUrl && (
            <Box sx={{ p: 2, backgroundColor: '#fff', borderRadius: '12px' }}>
              <img src={fallbackQrUrl} alt="Fallback TOTP QR" style={{ width: 220, height: 220, display: 'block' }} />
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setFallbackQrUrl(null)}>Close</Button>
        </DialogActions>
      </Dialog>
    </Dialog>
  );
}
