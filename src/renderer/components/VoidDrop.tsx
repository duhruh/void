import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { useTheme } from '@mui/material/styles';
import {
  Box,
  Typography,
  TextField,
  Button,
  IconButton,
  FormControlLabel,
  Switch,
  Paper,
  Tooltip,
  Select,
  MenuItem,
  FormControl,
  InputLabel,
  Divider,
  CircularProgress,
  List,
  ListItem,
  Alert,
  Chip,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Tabs,
  Tab,
} from '@mui/material';
import AttachFileIcon from '@mui/icons-material/AttachFileOutlined';
import ContentCopyIcon from '@mui/icons-material/ContentCopyOutlined';
import DeleteIcon from '@mui/icons-material/DeleteOutlineOutlined';
import DeleteSweepIcon from '@mui/icons-material/DeleteSweepOutlined';
import FilePresentIcon from '@mui/icons-material/FilePresentOutlined';
import CheckCircleIcon from '@mui/icons-material/CheckCircleOutlineOutlined';
import ErrorOutlineIcon from '@mui/icons-material/ErrorOutlineOutlined';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import BuildIcon from '@mui/icons-material/BuildOutlined';
import SendIcon from '@mui/icons-material/SwapHorizOutlined';
import QrCodeIcon from '@mui/icons-material/QrCode2Outlined';
import RocketLaunchIcon from '@mui/icons-material/RocketLaunchOutlined';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import { AppConfig, VoidDropRecord } from '../../main/config';
import type { FileTokenInfo } from '../../main/fileTokenStore';
import type {
  VoidDropRecipientEncryptionMode,
  VoidDropSenderSignatureLayer,
} from '../../main/voidDropEnvelope';
import type { DropPreflightResult } from '../../main/firewall/dropPreflightScanner';
import {
  base64ToBytes,
  bytesToBase64,
  generateAesKeyHex,
  generateSecureId,
  inspectAgeRecipientInput,
  prepareRecipientEncryption,
  utf8ToBase64,
} from '../utils/voidDropCrypto';
import {
  DEFAULT_SIGNALING_URL,
  RECOMMENDED_FIREBASE_RULES_AUTH,
  RECOMMENDED_FIREBASE_RULES_OPEN,
  SignalingClient,
  SignalingHealthResult,
  buildVoidDropUrl,
  resolveActiveSignalingConfig,
} from '../utils/voidDropSignaling';
import {
  SignalingStatusInfo,
  VoidDropManager,
} from '../utils/voidDropManager';
import { encodeQrMatrix, getQrSvgPathData } from '../utils/qrCode';
import { VoidSingularity } from './motion';
import { resolveAmbientState } from '../utils/ambientState';
import { detectFileMimeType } from '../utils/mimeType';

export const QUICK_DROP_TTL_MS = 300_000; // 5 minutes

export interface VoidDropPrefillRequest {
  id: number;
  text: string;
  name?: string;
  quickPreset?: boolean;
  sandboxPreset?: boolean;
  file?: File;
  fileToken?: FileTokenInfo;
  redactIntent?: boolean;
}

interface VoidDropProps {
  config: AppConfig;
  setConfig?: React.Dispatch<React.SetStateAction<AppConfig | null>>;
  prefillRequest?: VoidDropPrefillRequest | null;
  onPrefillConsumed?: () => void;
}

interface ActiveDrop extends VoidDropRecord {
  progress?: number;
}

function dedupeDropsBySessionId(drops: ActiveDrop[]): ActiveDrop[] {
  const seen = new Set<string>();
  const result: ActiveDrop[] = [];
  for (const drop of drops) {
    if (seen.has(drop.sessionId)) continue;
    seen.add(drop.sessionId);
    result.push(drop);
  }
  return result;
}

function upsertDropInList(drops: ActiveDrop[], drop: ActiveDrop): ActiveDrop[] {
  return dedupeDropsBySessionId([
    drop,
    ...drops.filter((d) => d.sessionId !== drop.sessionId),
  ]);
}

/**
 * Strip all secret payload fields before writing metadata history to config.json.
 */
function stripDropSecretsForConfig(d: VoidDropRecord): VoidDropRecord {
  const meta: VoidDropRecord = {
    sessionId: d.sessionId,
    name: d.name,
    isFile: d.isFile,
    size: d.size,
    created: d.created,
    expiresAt: d.expiresAt,
    status: d.status,
  };
  if (d.mimeType !== undefined) meta.mimeType = d.mimeType;
  if (d.gpgSign !== undefined) meta.gpgSign = d.gpgSign;
  if (d.gpgEncrypt !== undefined) meta.gpgEncrypt = d.gpgEncrypt;
  if (d.recipientKeyId !== undefined) meta.recipientKeyId = d.recipientKeyId;
  if (d.envelopeVersion !== undefined) meta.envelopeVersion = d.envelopeVersion;
  if (d.recipientEncryptionMode !== undefined) {
    meta.recipientEncryptionMode = d.recipientEncryptionMode;
  }
  if (d.signatureAlgorithm !== undefined) meta.signatureAlgorithm = d.signatureAlgorithm;
  if (d.maxAccess !== undefined) meta.maxAccess = d.maxAccess;
  if (d.accessCount !== undefined) meta.accessCount = d.accessCount;
  if (d.consumedAt !== undefined) meta.consumedAt = d.consumedAt;
  if (d.lastError !== undefined) meta.lastError = d.lastError;
  if (d.remoteCleaned !== undefined) meta.remoteCleaned = d.remoteCleaned;
  return meta;
}

function clearDropSecretsInMemory(d: ActiveDrop): ActiveDrop {
  return {
    ...d,
    text: undefined,
    aesKeyHex: undefined,
    url: undefined,
    preparedGpgPayload: undefined,
    preparedEncryptedPayload: undefined,
    signature: undefined,
    senderSignature: undefined,
    filePath: undefined,
    fileToken: undefined,
  };
}

interface SelfTestState {
  running: boolean;
  signaling?: SignalingHealthResult;
  ice?: { ok: boolean; hasPublicCandidate: boolean; candidateTypes: string[]; error?: string };
  gpg?: { available: boolean; version?: string; secretKeyCount: number; publicKeyCount: number; error?: string };
}

type PreflightStatus = 'idle' | 'scanning' | 'review';

interface PendingPreflight {
  scanId: string;
  result: DropPreflightResult;
  isFile: boolean;
  payloadName: string;
  payloadSize: number;
  mimeType?: string;
  text?: string;
  fileBytes?: Uint8Array;
  fileToken?: FileTokenInfo | null;
}

function formatPreflightTypeLabel(type: string): string {
  switch (type) {
    case 'vault_secret':
      return 'Vault Secret';
    case 'pem_private_key':
      return 'Private Key';
    case 'age_secret_key':
      return 'age Secret Key';
    case 'totp_seed_uri':
      return 'TOTP Seed';
    case 'openai_api_key':
      return 'OpenAI Key';
    case 'anthropic_api_key':
      return 'Anthropic Key';
    case 'github_token':
    case 'github_pat':
      return 'GitHub Token';
    case 'gitlab_token':
      return 'GitLab Token';
    case 'aws_access_key':
      return 'AWS Key';
    case 'stripe_secret_key':
      return 'Stripe Key';
    case 'slack_token':
      return 'Slack Token';
    case 'google_api_key':
      return 'Google API Key';
    case 'jwt_token':
      return 'JWT';
    case 'us_ssn':
      return 'US SSN';
    case 'credit_card':
      return 'Payment Card';
    default:
      return type.replace(/_/g, ' ');
  }
}

const getSignalingErrorHint = (
  error: { code?: string; actionableHint?: string } | undefined,
  isDevMode: boolean
): string | undefined => {
  if (!error?.actionableHint) return undefined;
  if (isDevMode) return error.actionableHint;
  if (error.code === 'auth_error' || error.code === 'not_found') {
    return 'Unable to reach the signaling service. Try again shortly.';
  }
  return error.actionableHint;
};

function buildCliHandoffSnippet(drop: ActiveDrop): string {
  const expiresIso = new Date(drop.expiresAt).toISOString();
  const safeUrl = drop.url || '';
  return [
    `# Void Drop ephemeral handoff (session: ${drop.sessionId}, expires: ${expiresIso}, max-access: ${drop.maxAccess || 1})`,
    `# The #key fragment stays strictly client-side and is never sent to the signaling server.`,
    `echo "${safeUrl}"`,
  ].join('\n');
}

export default function VoidDrop({
  config,
  setConfig,
  prefillRequest,
  onPrefillConsumed,
}: VoidDropProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';
  const [mode, setMode] = useState<'text' | 'file'>('text');
  const [text, setText] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [selectedFileToken, setSelectedFileToken] = useState<FileTokenInfo | null>(null);
  const [gpgSign, setGpgSign] = useState(false);
  const [recipientEncryptionMode, setRecipientEncryptionMode] = useState<'none' | 'age' | 'openpgp'>('none');
  const [ageRecipient, setAgeRecipient] = useState('');
  const [gpgKeys, setGpgKeys] = useState<Array<{ keyId: string; uid: string }>>([]);
  const [recipientKeyId, setRecipientKeyId] = useState('');
  const [activeDrops, setActiveDrops] = useState<ActiveDrop[]>([]);
  const [isGenerating, setIsGenerating] = useState(false);
  const [preflightStatus, setPreflightStatus] = useState<PreflightStatus>('idle');
  const [pendingPreflight, setPendingPreflight] = useState<PendingPreflight | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [lifetime, setLifetime] = useState(3600000);
  const [maxAccess, setMaxAccess] = useState(1);
  const [quickPresetActive, setQuickPresetActive] = useState(false);
  const [handoffDropId, setHandoffDropId] = useState<string | null>(null);
  const [snippetCopiedId, setSnippetCopiedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const pendingNameRef = useRef<string | null>(null);
  const lastPrefillIdRef = useRef<number | null>(null);

  const [signalingStatus, setSignalingStatus] = useState<SignalingStatusInfo>({
    state: 'checking',
  });

  // Diagnostics & Recovery dialog state
  const [diagnosticsOpen, setDiagnosticsOpen] = useState(false);
  const [diagDbUrl, setDiagDbUrl] = useState(
    config.developer?.signaling_database_url || DEFAULT_SIGNALING_URL
  );
  const [diagApiKey, setDiagApiKey] = useState(
    config.developer?.signaling_api_key || ''
  );
  const [diagSaving, setDiagSaving] = useState(false);
  const [rulesTab, setRulesTab] = useState<'auth' | 'open'>(
    config.developer?.signaling_api_key ? 'auth' : 'open'
  );
  const [rulesCopied, setRulesCopied] = useState(false);
  const [selfTest, setSelfTest] = useState<SelfTestState>({ running: false });

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const configRef = useRef<AppConfig>(config);
  configRef.current = config;

  const activeDropsRef = useRef<ActiveDrop[]>(activeDrops);
  activeDropsRef.current = activeDrops;

  const persistQueueRef = useRef<Promise<void>>(Promise.resolve());
  const isGeneratingRef = useRef(false);
  const seenExternalIdsRef = useRef<Set<string>>(new Set());
  const ramDropIdsRef = useRef<Set<string>>(new Set());
  const cleanupInFlightRef = useRef<Set<string>>(new Set());
  const managerRef = useRef<VoidDropManager | null>(null);
  const pendingPreflightRef = useRef<PendingPreflight | null>(null);
  pendingPreflightRef.current = pendingPreflight;

  const clearPendingPreflight = useCallback(() => {
    const active = pendingPreflightRef.current;
    if (active) {
      pendingPreflightRef.current = null;
      window.voidDrop?.preflightClear?.(active.scanId).catch(() => {});
    }
    setPendingPreflight(null);
    setPreflightStatus('idle');
  }, []);

  const activeSignaling = useMemo(() => resolveActiveSignalingConfig(config), [config]);
  const devModeEnabled = Boolean(config.developer?.enabled);
  const signalingMode = activeSignaling.mode;
  const signalingDbUrl = activeSignaling.databaseUrl;
  const signalingApiKey = activeSignaling.apiKey;
  const iceServersKey = JSON.stringify(activeSignaling.iceServers);

  // Apply prefill request (e.g. from Dashboard "Void Drop" button or Singularity Footer Bar)
  useEffect(() => {
    if (!prefillRequest || prefillRequest.id === lastPrefillIdRef.current) return;
    lastPrefillIdRef.current = prefillRequest.id;
    clearPendingPreflight();

    if (prefillRequest.fileToken) {
      setMode('file');
      setFile(null);
      setSelectedFileToken(prefillRequest.fileToken);
      setText('');
      pendingNameRef.current = prefillRequest.name || prefillRequest.fileToken.name || null;
    } else if (prefillRequest.file) {
      setMode('file');
      setSelectedFileToken((prev) => {
        if (prev) {
          window.fileTokens?.release(prev.token).catch(() => {});
        }
        return null;
      });
      setFile(prefillRequest.file);
      setText('');
      pendingNameRef.current = prefillRequest.name || prefillRequest.file.name || null;
    } else {
      setMode('text');
      setText(prefillRequest.text);
      pendingNameRef.current = prefillRequest.name || null;
    }

    const useQuickPreset = prefillRequest.quickPreset ?? prefillRequest.sandboxPreset;
    if (useQuickPreset !== false) {
      setLifetime(QUICK_DROP_TTL_MS);
      setMaxAccess(1);
      setQuickPresetActive(true);
    }
    setFormError(null);
    onPrefillConsumed?.();
  }, [prefillRequest, onPrefillConsumed, clearPendingPreflight]);

  const applyQuickPreset = () => {
    setLifetime(QUICK_DROP_TTL_MS);
    setMaxAccess(1);
    setQuickPresetActive(true);
    setFormError(null);
  };

  // Close diagnostics dialog immediately if Developer Mode is disabled
  useEffect(() => {
    if (!devModeEnabled && diagnosticsOpen) {
      setDiagnosticsOpen(false);
    }
  }, [devModeEnabled, diagnosticsOpen]);

  // Keep diagnostics fields synced with config when dialog opens
  useEffect(() => {
    if (diagnosticsOpen) {
      const resolved = resolveActiveSignalingConfig(configRef.current);
      setDiagDbUrl(resolved.databaseUrl);
      setDiagApiKey(resolved.apiKey);
      setRulesTab(resolved.apiKey ? 'auth' : 'open');
    }
  }, [diagnosticsOpen]);

  // Serialized config persistence storing ONLY non-sensitive metadata (never secrets)
  const persistDrops = useCallback(
    (drops: ActiveDrop[]) => {
      const sanitized: VoidDropRecord[] = dedupeDropsBySessionId(drops).map(
        stripDropSecretsForConfig
      );

      const nextConfig: AppConfig = {
        ...configRef.current,
        void_drops: sanitized,
      };
      configRef.current = nextConfig;

      persistQueueRef.current = persistQueueRef.current
        .then(async () => {
          if (window.config?.saveConfig) {
            await window.config.saveConfig(nextConfig);
          }
          if (setConfig) {
            setConfig(nextConfig);
          }
        })
        .catch((err) => {
          console.error('Failed to save drops to config:', err);
        });

      return persistQueueRef.current;
    },
    [setConfig]
  );

  const updateDropState = useCallback(
    (sessionId: string, patch: Partial<ActiveDrop>, shouldPersist = true) => {
      const next = activeDropsRef.current.map((d) =>
        d.sessionId === sessionId ? { ...d, ...patch } : d
      );
      activeDropsRef.current = next;
      setActiveDrops(next);
      if (shouldPersist) {
        if (window.voidDrop?.update && ramDropIdsRef.current.has(sessionId)) {
          window.voidDrop.update(sessionId, patch).catch((err) => {
            console.error('Failed to update Void Drop in RAM store:', err);
          });
        }
        persistDrops(next);
      }
    },
    [persistDrops]
  );

  const releaseUnusedToken = useCallback((token: string | undefined, remaining: ActiveDrop[]) => {
    if (!token) return;
    const stillUsed = remaining.some((d) => d.fileToken === token && d.status !== 'consumed');
    if (!stillUsed) {
      window.fileTokens?.release(token).catch(() => {});
    }
  }, []);

  const handleDropDelivered = useCallback(
    (sessionId: string) => {
      const current = activeDropsRef.current.find((d) => d.sessionId === sessionId);
      const max = current?.maxAccess || 1;
      const nextCount = (current?.accessCount || 0) + 1;
      const consumed = nextCount >= max;

      const next = activeDropsRef.current.map((d) => {
        if (d.sessionId !== sessionId) return d;
        const updated: ActiveDrop = {
          ...d,
          accessCount: nextCount,
          status: consumed ? ('consumed' as const) : ('pending' as const),
          progress: consumed ? 100 : undefined,
          consumedAt: consumed ? Date.now() : d.consumedAt,
          lastError: undefined,
        };
        return consumed ? clearDropSecretsInMemory(updated) : updated;
      });
      activeDropsRef.current = next;
      setActiveDrops(next);

      if (window.voidDrop?.consume && ramDropIdsRef.current.has(sessionId)) {
        window.voidDrop.consume(sessionId).catch((err) => {
          console.error('Failed to consume Void Drop in RAM store:', err);
        });
      }
      persistDrops(next);

      if (consumed && current?.fileToken) {
        releaseUnusedToken(current.fileToken, next);
      }

      return { accessCount: nextCount, maxAccess: max, consumed };
    },
    [persistDrops, releaseUnusedToken]
  );

  const getOrCreateManager = useCallback(() => {
    if (!managerRef.current) {
      const resolved = resolveActiveSignalingConfig(configRef.current);
      const client = new SignalingClient({
        databaseUrl: signalingDbUrl,
        apiKey: signalingApiKey,
        mode: signalingMode,
      });
      managerRef.current = new VoidDropManager({
        signaling: client,
        iceServers: resolved.iceServers,
        callbacks: {
          onDropUpdate: (sessionId, patch) => {
            // Avoid writing to disk on every progress tick
            const isProgressOnly =
              Object.keys(patch).length === 1 && 'progress' in patch;
            updateDropState(sessionId, patch, !isProgressOnly);
          },
          onDropDelivered: handleDropDelivered,
          onSignalingStatus: (status) => {
            setSignalingStatus(status);
          },
          readFileByToken: (fileToken) => window.fileTokens.readBase64(fileToken),
        },
      });
    }
    return managerRef.current;
  }, [signalingDbUrl, signalingApiKey, signalingMode, updateDropState, handleDropDelivered]);

  const runHealthCheck = useCallback(
    async (clientOverride?: SignalingClient) => {
      if (typeof fetch !== 'function') return null;
      const client = clientOverride || getOrCreateManager().getSignalingClient();
      setSignalingStatus({
        state: 'checking',
        host: client.host,
        authMode: client.authMode,
      });
      const result = await client.checkHealth();
      if (result.ok) {
        setSignalingStatus({
          state: 'connected',
          host: result.host,
          authMode: result.authMode,
          latencyMs: result.latencyMs,
        });
      } else {
        setSignalingStatus({
          state: result.error?.code === 'auth_error' ? 'auth_error' : 'error',
          host: result.host,
          authMode: result.authMode,
          latencyMs: result.latencyMs,
          error: result.error,
        });
      }
      return result;
    },
    [getOrCreateManager]
  );

  // Reconfigure SignalingClient & ICE servers whenever config signaling settings change
  useEffect(() => {
    const manager = getOrCreateManager();
    let client: SignalingClient;
    try {
      client = new SignalingClient({
        databaseUrl: signalingDbUrl,
        apiKey: signalingApiKey,
        mode: signalingMode,
      });
    } catch (err: any) {
      setSignalingStatus({
        state: 'error',
        error: err,
      });
      return;
    }
    manager.updateConfig(client, activeSignaling.iceServers);

    let cancelled = false;
    if (typeof fetch === 'function') {
      client.checkHealth().then((result) => {
        if (cancelled) return;
        if (result.ok) {
          setSignalingStatus({
            state: 'connected',
            host: result.host,
            authMode: result.authMode,
            latencyMs: result.latencyMs,
          });
        } else {
          setSignalingStatus({
            state: result.error?.code === 'auth_error' ? 'auth_error' : 'error',
            host: result.host,
            authMode: result.authMode,
            latencyMs: result.latencyMs,
            error: result.error,
          });
        }
      }).catch(() => {});
    }

    return () => {
      cancelled = true;
    };
  }, [signalingDbUrl, signalingApiKey, signalingMode, iceServersKey, activeSignaling.iceServers, getOrCreateManager]);

  // Fetch legacy OpenPGP recipient keys only when OpenPGP mode is explicitly chosen
  useEffect(() => {
    if (recipientEncryptionMode !== 'openpgp') return;
    if (window.gpg?.listKeys) {
      window.gpg
        .listKeys()
        .then((keys) => {
          setGpgKeys(keys);
          if (keys.length > 0) {
            setRecipientKeyId((prev) => prev || keys[0].keyId);
          }
        })
        .catch((err) => console.error('Failed to list GPG keys:', err));
    }
  }, [recipientEncryptionMode]);

  const cleanupRemoteDrops = useCallback(
    (drops: ActiveDrop[]) => {
      if (typeof fetch !== 'function') return;
      const manager = getOrCreateManager();
      const now = Date.now();
      for (const d of drops) {
        if (d.remoteCleaned) continue;
        if (d.status !== 'consumed' && now <= d.expiresAt) continue;
        if (cleanupInFlightRef.current.has(d.sessionId)) continue;

        cleanupInFlightRef.current.add(d.sessionId);
        manager
          .cleanupRemoteSession(d.sessionId)
          .then((cleaned) => {
            if (cleaned) {
              updateDropState(d.sessionId, { remoteCleaned: true }, true);
            }
          })
          .finally(() => {
            cleanupInFlightRef.current.delete(d.sessionId);
          });
      }
    },
    [getOrCreateManager, updateDropState]
  );

  // Sync active RAM-only drops from Main Process (e.g., Vault shares, lock-screen purge)
  const syncFromRamStore = useCallback(
    (ramDrops: VoidDropRecord[]) => {
      const manager = getOrCreateManager();
      const incomingIds = new Set(ramDrops.map((d) => d.sessionId));
      const toHost: ActiveDrop[] = [];
      const toCleanup: ActiveDrop[] = [];

      // Stop and wipe local caches for any RAM drops purged in Main Process
      const removedRamIds = new Set<string>();
      for (const prevId of Array.from(ramDropIdsRef.current)) {
        if (!incomingIds.has(prevId)) {
          removedRamIds.add(prevId);
          ramDropIdsRef.current.delete(prevId);
          manager.stopDrop(prevId, true).catch(() => {});
        }
      }

      const dedupedExisting = dedupeDropsBySessionId(activeDropsRef.current);
      const existingMap = new Map(dedupedExisting.map((d) => [d.sessionId, d]));
      let changed =
        removedRamIds.size > 0 || dedupedExisting.length !== activeDropsRef.current.length;
      let nextList = dedupedExisting
        .filter((d) => !removedRamIds.has(d.sessionId))
        .map((d) => d);

      for (const d of ramDrops) {
        ramDropIdsRef.current.add(d.sessionId);
        const isExpired = Date.now() > d.expiresAt;
        const status: ActiveDrop['status'] =
          isExpired && d.status !== 'consumed' ? 'failed' : d.status;
        const lastError =
          isExpired && d.status !== 'consumed'
            ? d.lastError || 'Drop link expired.'
            : d.lastError;
        const existing = existingMap.get(d.sessionId);
        const merged: ActiveDrop = {
          ...d,
          status,
          lastError,
          progress: existing?.progress,
        };

        if (!seenExternalIdsRef.current.has(d.sessionId)) {
          seenExternalIdsRef.current.add(d.sessionId);
          if ((isExpired || d.status === 'consumed') && !d.remoteCleaned) {
            toCleanup.push(merged);
          } else if (!isExpired && d.status !== 'consumed' && d.status !== 'failed' && d.aesKeyHex) {
            toHost.push(merged);
          }
        }

        const idx = nextList.findIndex((item) => item.sessionId === d.sessionId);
        if (idx === -1) {
          nextList = [merged, ...nextList];
          changed = true;
        } else if (
          nextList[idx].status !== merged.status ||
          nextList[idx].accessCount !== merged.accessCount ||
          nextList[idx].remoteCleaned !== merged.remoteCleaned ||
          nextList[idx].lastError !== merged.lastError ||
          nextList[idx].url !== merged.url ||
          nextList[idx].text !== merged.text
        ) {
          nextList[idx] = merged;
          changed = true;
        }
      }

      if (changed) {
        activeDropsRef.current = nextList;
        setActiveDrops(nextList);
      }
      if (toCleanup.length > 0) {
        cleanupRemoteDrops(toCleanup);
      }
      for (const drop of toHost) {
        if (typeof fetch !== 'function') continue;
        if (
          drop.isFile &&
          !drop.text &&
          !manager.getCachedFileBytes(drop.sessionId) &&
          window.voidDrop?.getFileBytesBase64
        ) {
          window.voidDrop
            .getFileBytesBase64(drop.sessionId)
            .then((b64) => {
              const fileBytes = b64 ? base64ToBytes(b64) : undefined;
              return manager.hostDrop(drop, fileBytes);
            })
            .catch((err) => {
              console.error('[VoidDrop] Failed hosting restarted file drop:', err);
            });
        } else {
          manager.hostDrop(drop).catch((err) => {
            console.error('[VoidDrop] Failed hosting RAM drop:', err);
          });
        }
      }
    },
    [getOrCreateManager, cleanupRemoteDrops]
  );

  useEffect(() => {
    if (!window.voidDrop?.list) return;
    let active = true;

    window.voidDrop
      .list()
      .then((drops) => {
        if (active && Array.isArray(drops)) {
          syncFromRamStore(drops);
        }
      })
      .catch((err) => {
        console.error('[VoidDrop] Failed to hydrate drops from RAM store:', err);
      });

    const unsub = window.voidDrop.onChanged?.((drops) => {
      if (active && Array.isArray(drops)) {
        syncFromRamStore(drops);
      }
    });

    return () => {
      active = false;
      if (typeof unsub === 'function') {
        unsub();
      }
    };
  }, [syncFromRamStore]);

  // Hydrate stripped metadata history from config.void_drops (legacy entries without secrets)
  useEffect(() => {
    const persisted = config.void_drops || [];
    const manager = getOrCreateManager();
    const toAdd: ActiveDrop[] = [];
    const toHost: ActiveDrop[] = [];
    const toCleanup: ActiveDrop[] = [];

    for (const d of persisted) {
      if (seenExternalIdsRef.current.has(d.sessionId)) continue;
      seenExternalIdsRef.current.add(d.sessionId);

      const isExpired = Date.now() > d.expiresAt;
      const status: ActiveDrop['status'] =
        isExpired && d.status !== 'consumed' ? 'failed' : d.status;
      const lastError =
        isExpired && d.status !== 'consumed'
          ? d.lastError || 'Drop link expired.'
          : d.lastError;

      const item: ActiveDrop = { ...d, status, lastError };
      toAdd.push(item);

      if ((isExpired || d.status === 'consumed') && !d.remoteCleaned) {
        toCleanup.push(item);
      } else if (!isExpired && d.status !== 'consumed' && d.status !== 'failed' && d.aesKeyHex) {
        toHost.push(item);
      }
    }

    if (toAdd.length > 0) {
      const existingIds = new Set(activeDropsRef.current.map((d) => d.sessionId));
      const uniqueNew = toAdd.filter((d) => !existingIds.has(d.sessionId));
      if (uniqueNew.length > 0) {
        const next = [...uniqueNew, ...activeDropsRef.current];
        activeDropsRef.current = next;
        setActiveDrops(next);
      }
      if (toCleanup.length > 0) {
        cleanupRemoteDrops(toCleanup);
      }
      for (const drop of toHost) {
        if (typeof fetch === 'function') {
          manager.hostDrop(drop).catch((err) => {
            console.error('[VoidDrop] Failed hosting persisted drop:', err);
          });
        }
      }
    }
  }, [config.void_drops, getOrCreateManager, cleanupRemoteDrops]);

  // Countdown tick & automatic expiry cleanup
  const [, setTick] = useState(0);
  useEffect(() => {
    const timer = setInterval(() => {
      const hasActiveDrops = activeDropsRef.current.some(
        (d) => d.status !== 'consumed' && d.status !== 'failed'
      );
      if (!hasActiveDrops) {
        return;
      }

      setTick((t) => t + 1);
      const now = Date.now();
      let changed = false;
      const manager = managerRef.current;

      const expiredTokens: string[] = [];
      const next = activeDropsRef.current.map((d) => {
        if (d.status !== 'consumed' && d.status !== 'failed' && now > d.expiresAt) {
          changed = true;
          manager?.stopDrop(d.sessionId, true).then((cleaned) => {
            if (cleaned) {
              updateDropState(d.sessionId, { remoteCleaned: true }, true);
            }
          });
          if (window.voidDrop?.remove && ramDropIdsRef.current.has(d.sessionId)) {
            ramDropIdsRef.current.delete(d.sessionId);
            window.voidDrop.remove(d.sessionId).catch(() => {});
          }
          if (d.fileToken) {
            expiredTokens.push(d.fileToken);
          }
          return clearDropSecretsInMemory({
            ...d,
            status: 'failed' as const,
            lastError: 'Drop link expired.',
          });
        }
        return d;
      });

      if (changed) {
        activeDropsRef.current = next;
        setActiveDrops(next);
        for (const tok of expiredTokens) {
          releaseUnusedToken(tok, next);
        }
        persistDrops(next);
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [persistDrops, updateDropState]);

  // Auto-reconnect on network online & OS sleep/wake resume
  useEffect(() => {
    const triggerRecovery = () => {
      const manager = managerRef.current;
      if (!manager) return;
      runHealthCheck().then((res) => {
        if (res?.ok) {
          cleanupRemoteDrops(activeDropsRef.current);
          manager.reconnectAll(activeDropsRef.current).catch(() => {});
        }
      });
    };

    window.addEventListener('online', triggerRecovery);
    const unsubResume = window.windowControl?.onSystemResume?.(triggerRecovery);

    return () => {
      window.removeEventListener('online', triggerRecovery);
      if (typeof unsubResume === 'function') {
        unsubResume();
      }
    };
  }, [runHealthCheck, cleanupRemoteDrops]);

  // Cleanup all active peer connections, watchers & volatile pre-flight buffers on unmount
  useEffect(() => {
    return () => {
      if (pendingPreflightRef.current) {
        window.voidDrop?.preflightClear?.(pendingPreflightRef.current.scanId).catch(() => {});
        pendingPreflightRef.current = null;
      }
      managerRef.current?.destroy();
    };
  }, []);

  const handleDrag = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      clearPendingPreflight();
      if (selectedFileToken) {
        window.fileTokens?.release(selectedFileToken.token).catch(() => {});
        setSelectedFileToken(null);
      }
      setFile(e.dataTransfer.files[0]);
    }
  };

  const handleBrowseFile = async () => {
    if (window.fileTokens?.selectFile) {
      setFormError(null);
      try {
        const picked = await window.fileTokens.selectFile();
        if (picked) {
          clearPendingPreflight();
          if (selectedFileToken && selectedFileToken.token !== picked.token) {
            window.fileTokens.release(selectedFileToken.token).catch(() => {});
          }
          setFile(null);
          setSelectedFileToken(picked);
        }
      } catch (err: any) {
        setFormError(err?.message || 'Failed to select file.');
      }
      return;
    }
    fileInputRef.current?.click();
  };

  const handleRemoveSelectedFile = (e: React.MouseEvent) => {
    e.stopPropagation();
    clearPendingPreflight();
    if (selectedFileToken) {
      window.fileTokens?.release(selectedFileToken.token).catch(() => {});
      setSelectedFileToken(null);
    }
    setFile(null);
  };

  const forceExpire = async (sessionId: string) => {
    const removed = activeDropsRef.current.find((d) => d.sessionId === sessionId);
    managerRef.current?.stopDrop(sessionId, true);
    if (window.voidDrop?.remove && ramDropIdsRef.current.has(sessionId)) {
      ramDropIdsRef.current.delete(sessionId);
      window.voidDrop.remove(sessionId).catch(() => {});
    }
    const next = activeDropsRef.current.filter((d) => d.sessionId !== sessionId);
    activeDropsRef.current = next;
    setActiveDrops(next);
    setHandoffDropId((prev) => (prev === sessionId ? null : prev));
    if (removed?.fileToken) {
      releaseUnusedToken(removed.fileToken, next);
    }
    await persistDrops(next);
  };

  const handleReconnectDrop = async (drop: ActiveDrop) => {
    setFormError(null);
    const manager = getOrCreateManager();
    try {
      await manager.reconnectDrop(drop);
    } catch (err: any) {
      setFormError(err?.message || 'Failed to reconnect drop.');
    }
  };

  const handleReconnectAll = async () => {
    setFormError(null);
    const res = await runHealthCheck();
    if (!res?.ok) {
      const hint = getSignalingErrorHint(res?.error, devModeEnabled);
      setFormError(
        hint
          ? `${res?.error?.message || 'Signaling server is unreachable.'} ${hint}`
          : res?.error?.message || 'Signaling server is unreachable.'
      );
      return;
    }
    const manager = getOrCreateManager();
    cleanupRemoteDrops(activeDropsRef.current);
    const eligible = activeDropsRef.current.filter(
      (d) => d.status !== 'consumed' && Date.now() < d.expiresAt
    );
    await manager.reconnectAll(eligible);
  };

  const handleClearFinished = async () => {
    const now = Date.now();
    const toRemove = activeDropsRef.current.filter(
      (d) => d.status === 'consumed' || d.status === 'failed' || now >= d.expiresAt
    );
    for (const d of toRemove) {
      if (!d.remoteCleaned) {
        managerRef.current?.cleanupRemoteSession(d.sessionId).catch(() => {});
      }
      if (window.voidDrop?.remove && ramDropIdsRef.current.has(d.sessionId)) {
        ramDropIdsRef.current.delete(d.sessionId);
        window.voidDrop.remove(d.sessionId).catch(() => {});
      }
    }
    const keep = activeDropsRef.current.filter(
      (d) => d.status !== 'consumed' && d.status !== 'failed' && now < d.expiresAt
    );
    activeDropsRef.current = keep;
    setActiveDrops(keep);
    for (const d of toRemove) {
      if (d.fileToken) {
        releaseUnusedToken(d.fileToken, keep);
      }
    }
    await persistDrops(keep);
  };

  const handleRegenerateDrop = async (oldDrop: ActiveDrop) => {
    setFormError(null);
    const manager = getOrCreateManager();
    const resolved = resolveActiveSignalingConfig(configRef.current);
    const dbUrl = resolved.databaseUrl;
    const apiKey = resolved.apiKey;
    const newSessionId = generateSecureId(16);
    const newAesKeyHex = generateAesKeyHex();
    const now = Date.now();
    const cachedFileBytes = manager.getCachedFileBytes(oldDrop.sessionId);

    const cloned: ActiveDrop = {
      ...oldDrop,
      sessionId: newSessionId,
      created: now,
      expiresAt: now + lifetime,
      url: buildVoidDropUrl(dbUrl, newSessionId, newAesKeyHex, apiKey),
      status: 'pending',
      aesKeyHex: newAesKeyHex,
      accessCount: 0,
      consumedAt: undefined,
      lastError: undefined,
      progress: undefined,
    };

    seenExternalIdsRef.current.add(newSessionId);
    ramDropIdsRef.current.add(newSessionId);
    if (window.voidDrop?.upsert) {
      await window.voidDrop.upsert(
        cloned,
        cachedFileBytes ? bytesToBase64(cachedFileBytes) : undefined
      );
    }
    const next = upsertDropInList(activeDropsRef.current, cloned);
    activeDropsRef.current = next;
    setActiveDrops(next);
    await persistDrops(next);

    try {
      await manager.hostDrop(cloned, cachedFileBytes);
      if (cloned.url) {
        await window.clipboard?.writeText(cloned.url);
      }
      setCopiedId(cloned.sessionId);
      setTimeout(() => setCopiedId((prev) => (prev === cloned.sessionId ? null : prev)), 1500);
    } catch (err: any) {
      const hint = getSignalingErrorHint(err, devModeEnabled);
      setFormError(
        hint
          ? `${err?.message || 'Failed to regenerate drop.'} ${hint}`
          : err?.message || 'Failed to regenerate drop.'
      );
    }
  };

  const proceedWithDrop = async (payload: {
    isFile: boolean;
    payloadName: string;
    payloadSize: number;
    mimeType?: string;
    text?: string;
    fileBytes?: Uint8Array;
    fileToken?: FileTokenInfo | null;
  }) => {
    const resolved = resolveActiveSignalingConfig(configRef.current);
    const dbUrl = resolved.databaseUrl;
    const apiKey = resolved.apiKey;
    const sessionId = generateSecureId(16);
    const { isFile, payloadName, payloadSize, mimeType, fileBytes } = payload;
    const activeFileToken = isFile ? (payload.fileToken ?? null) : null;
    const dropText = isFile ? undefined : (payload.text ?? '');

    const aesKeyHex = generateAesKeyHex();

    // Pre-compute recipient encryption via main-process IPC (zero direct window.gpg calls)
    const recipientResult = await prepareRecipientEncryption({
      isFile,
      text: dropText,
      fileBytes,
      mode: recipientEncryptionMode,
      recipient: recipientEncryptionMode === 'age'
        ? ageRecipient
        : recipientEncryptionMode === 'openpgp'
          ? recipientKeyId
          : undefined,
      encryptForRecipientApi: window.voidDrop?.encryptForRecipient,
    });

    const resolvedRecipientMode: VoidDropRecipientEncryptionMode =
      recipientResult.recipientEncryptionMode;
    const isOpenPgpEncrypted = resolvedRecipientMode === 'openpgp';

    // Optional legacy OpenPGP detached signature strictly via main-process OpenPgpSigningProvider IPC
    let signature: string | undefined;
    let senderSignature: VoidDropSenderSignatureLayer = { algorithm: 'none' };
    if (gpgSign) {
      if (!window.voidDrop?.signOpenPgp) {
        throw new Error('OpenPGP signing bridge is not available.');
      }
      const signPayloadBase64 = recipientResult.preparedEncryptedPayload
        ? isOpenPgpEncrypted && recipientResult.preparedGpgPayload
          ? utf8ToBase64(recipientResult.preparedGpgPayload)
          : recipientResult.preparedEncryptedPayload
        : isFile
          ? bytesToBase64(fileBytes || new Uint8Array(0))
          : utf8ToBase64(dropText || '');

      const detached = await window.voidDrop.signOpenPgp({
        payloadBase64: signPayloadBase64,
      });
      signature = detached.signature;
      senderSignature = {
        algorithm: 'openpgp',
        signature: detached.signature,
        ...(detached.keyId ? { keyFingerprint: detached.keyId } : {}),
        signedAt: detached.createdAt,
      };
    }

    const created = Date.now();
    const expiresAt = created + lifetime;

    const newDrop: ActiveDrop = {
      sessionId,
      name: payloadName,
      isFile,
      size: payloadSize,
      mimeType,
      created,
      expiresAt,
      url: buildVoidDropUrl(dbUrl, sessionId, aesKeyHex, apiKey),
      status: 'pending',
      fileToken: activeFileToken?.token,
      text: dropText,
      envelopeVersion: 3,
      recipientEncryptionMode: resolvedRecipientMode,
      recipientAddress: recipientResult.recipientAddress,
      preparedEncryptedPayload: recipientResult.preparedEncryptedPayload,
      signatureAlgorithm: gpgSign ? 'openpgp' : 'none',
      senderSignature: gpgSign ? senderSignature : undefined,
      gpgSign,
      gpgEncrypt: isOpenPgpEncrypted,
      recipientKeyId: isOpenPgpEncrypted ? recipientKeyId : undefined,
      aesKeyHex,
      signature,
      preparedGpgPayload: recipientResult.preparedGpgPayload,
      maxAccess,
      accessCount: 0,
    };

    // Await signaling publish BEFORE claiming success or copying the link
    const manager = getOrCreateManager();
    seenExternalIdsRef.current.add(sessionId);
    ramDropIdsRef.current.add(sessionId);
    if (window.voidDrop?.upsert) {
      await window.voidDrop.upsert(
        newDrop,
        fileBytes ? bytesToBase64(fileBytes) : undefined
      );
    }
    const next = upsertDropInList(activeDropsRef.current, newDrop);
    activeDropsRef.current = next;
    setActiveDrops(next);
    await persistDrops(next);

    await manager.hostDrop(newDrop, fileBytes);

    if (newDrop.url && window.clipboard?.writeText) {
      await window.clipboard.writeText(newDrop.url);
    }
    setHandoffDropId(newDrop.sessionId);
    pendingNameRef.current = null;
    setCopiedId(newDrop.sessionId);
    setTimeout(() => setCopiedId((prev) => (prev === newDrop.sessionId ? null : prev)), 2000);
    setText('');
    setFile(null);
    setSelectedFileToken(null);
  };

  const generateDrop = async () => {
    if (isGeneratingRef.current) return;
    if (mode === 'text' && !text.trim()) return;
    if (mode === 'file' && !file && !selectedFileToken) return;

    clearPendingPreflight();
    isGeneratingRef.current = true;
    setFormError(null);
    setIsGenerating(true);

    const isFile = mode === 'file';
    const activeFileToken = isFile ? selectedFileToken : null;
    const payloadName = isFile ? (activeFileToken?.name ?? file!.name) : (pendingNameRef.current || 'Note');
    const payloadSize = isFile
      ? (activeFileToken?.size ?? file!.size)
      : new TextEncoder().encode(text).byteLength;

    try {
      let fileBytes: Uint8Array | undefined;
      if (isFile) {
        if (activeFileToken) {
          const b64 = await window.fileTokens.readBase64(activeFileToken.token);
          fileBytes = base64ToBytes(b64);
        } else if (file) {
          fileBytes = new Uint8Array(await file.arrayBuffer());
        }
      }
      const mimeType = isFile
        ? detectFileMimeType({
            bytes: fileBytes,
            filename: payloadName,
            declaredType: file?.type,
          })
        : undefined;

      // Local RAM-only pre-flight redaction scan prior to Envelope v3 / WebRTC transfer
      if (window.voidDrop?.preflightScan) {
        setPreflightStatus('scanning');
        const scanResult = await window.voidDrop.preflightScan(
          isFile
            ? {
                bytesBase64: fileBytes ? bytesToBase64(fileBytes) : '',
                mimeType,
                fileName: payloadName,
              }
            : { text }
        );

        if (scanResult?.hasFindings) {
          setPendingPreflight({
            scanId: scanResult.scanId,
            result: scanResult,
            isFile,
            payloadName,
            payloadSize,
            mimeType,
            text: isFile ? undefined : text,
            fileBytes,
            fileToken: activeFileToken,
          });
          setPreflightStatus('review');
          return;
        }
        setPreflightStatus('idle');
      }

      await proceedWithDrop({
        isFile,
        payloadName,
        payloadSize,
        mimeType,
        text: isFile ? undefined : text,
        fileBytes,
        fileToken: activeFileToken,
      });
    } catch (err: any) {
      setPreflightStatus('idle');
      console.error('Failed to generate drop link:', err);
      const hint = getSignalingErrorHint(err, devModeEnabled);
      setFormError(`${err?.message || 'Failed to initialize drop connection.'}${hint ? ` ${hint}` : ''}`);
    } finally {
      isGeneratingRef.current = false;
      setIsGenerating(false);
    }
  };

  const handlePreflightRedactAndSend = async () => {
    const pending = pendingPreflightRef.current;
    if (!pending || isGeneratingRef.current) return;
    if (!window.voidDrop?.preflightApplyRedaction) return;

    isGeneratingRef.current = true;
    setFormError(null);
    setIsGenerating(true);

    try {
      const redacted = await window.voidDrop.preflightApplyRedaction(pending.scanId);
      pendingPreflightRef.current = null;
      setPendingPreflight(null);
      setPreflightStatus('idle');

      const nextText = pending.isFile ? undefined : (redacted.text ?? pending.text ?? '');
      const nextFileBytes = pending.isFile
        ? (redacted.bytesBase64 ? base64ToBytes(redacted.bytesBase64) : pending.fileBytes)
        : undefined;
      const nextSize = pending.isFile
        ? (nextFileBytes?.byteLength ?? pending.payloadSize)
        : new TextEncoder().encode(nextText || '').byteLength;

      await proceedWithDrop({
        isFile: pending.isFile,
        payloadName: pending.payloadName,
        payloadSize: nextSize,
        mimeType: pending.mimeType,
        text: nextText,
        fileBytes: nextFileBytes,
        fileToken: pending.fileToken,
      });
    } catch (err: any) {
      pendingPreflightRef.current = null;
      setPendingPreflight(null);
      setPreflightStatus('idle');
      console.error('Failed to apply pre-flight redaction:', err);
      setFormError(err?.message || 'Failed to redact payload before sending.');
    } finally {
      isGeneratingRef.current = false;
      setIsGenerating(false);
    }
  };

  const handlePreflightSendAnyway = async () => {
    const pending = pendingPreflightRef.current;
    if (!pending || isGeneratingRef.current) return;

    isGeneratingRef.current = true;
    setFormError(null);
    setIsGenerating(true);

    pendingPreflightRef.current = null;
    setPendingPreflight(null);
    setPreflightStatus('idle');
    window.voidDrop?.preflightClear?.(pending.scanId).catch(() => {});

    try {
      await proceedWithDrop({
        isFile: pending.isFile,
        payloadName: pending.payloadName,
        payloadSize: pending.payloadSize,
        mimeType: pending.mimeType,
        text: pending.text,
        fileBytes: pending.fileBytes,
        fileToken: pending.fileToken,
      });
    } catch (err: any) {
      console.error('Failed to generate drop link:', err);
      const hint = getSignalingErrorHint(err, devModeEnabled);
      setFormError(`${err?.message || 'Failed to initialize drop connection.'}${hint ? ` ${hint}` : ''}`);
    } finally {
      isGeneratingRef.current = false;
      setIsGenerating(false);
    }
  };

  const handlePreflightCancel = () => {
    clearPendingPreflight();
  };

  const handleRunSelfTest = async () => {
    setSelfTest({ running: true });
    const manager = getOrCreateManager();

    const [signalingRes, iceRes, gpgRes] = await Promise.all([
      runHealthCheck(),
      manager.testWebRtcIce(),
      window.gpg?.check
        ? window.gpg.check().catch((err: any) => ({
            available: false,
            secretKeyCount: 0,
            publicKeyCount: 0,
            error: err?.message || 'GPG check failed.',
          }))
        : Promise.resolve({
            available: false,
            secretKeyCount: 0,
            publicKeyCount: 0,
            error: 'GPG check API is not available.',
          }),
    ]);

    setSelfTest({
      running: false,
      signaling: signalingRes || undefined,
      ice: iceRes,
      gpg: gpgRes,
    });
  };

  const handleSaveSignalingConfig = async () => {
    setDiagSaving(true);
    setFormError(null);
    try {
      const currentMode = configRef.current.void_drop_signaling?.mode === 'self-hosted' ? 'self-hosted' : 'default';
      const updatedConfig: AppConfig =
        currentMode === 'self-hosted'
          ? {
              ...configRef.current,
              void_drop_signaling: {
                ...configRef.current.void_drop_signaling,
                mode: 'self-hosted',
                custom_url: diagDbUrl.trim(),
                custom_api_key: diagApiKey.trim(),
              },
            }
          : {
              ...configRef.current,
              developer: {
                ...configRef.current.developer,
                signaling_database_url: diagDbUrl.trim() || DEFAULT_SIGNALING_URL,
                signaling_api_key: diagApiKey.trim(),
              },
            };
      configRef.current = updatedConfig;
      await window.config?.saveConfig(updatedConfig);
      if (setConfig) {
        setConfig(updatedConfig);
      }

      const resolved = resolveActiveSignalingConfig(updatedConfig);
      const client = new SignalingClient({
        databaseUrl: resolved.databaseUrl,
        apiKey: resolved.apiKey,
        mode: resolved.mode,
      });
      getOrCreateManager().updateConfig(client, resolved.iceServers);
      await handleRunSelfTest();
    } catch (err: any) {
      setSelfTest((prev) => ({
        ...prev,
        running: false,
        signaling: {
          ok: false,
          latencyMs: 0,
          authMode: diagApiKey.trim() ? 'anonymous' : 'open',
          host: diagDbUrl.trim(),
          error: err,
        },
      }));
    } finally {
      setDiagSaving(false);
    }
  };

  const getRemainingTimeText = (expiresAt: number) => {
    const diff = expiresAt - Date.now();
    if (diff <= 0) return 'Expired';
    const hours = Math.floor(diff / 3600000);
    const minutes = Math.floor((diff % 3600000) / 60000);
    const seconds = Math.floor((diff % 60000) / 1000);
    if (hours > 0) return `${hours}h ${minutes}m left`;
    if (minutes > 0) return `${minutes}m ${seconds}s left`;
    return `${seconds}s left`;
  };

  const formatTime = (ts: number) => {
    if (!ts) return '';
    const date = new Date(ts);
    return `${date.toLocaleDateString()} ${date.toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })}`;
  };

  const getDropSubtitle = (drop: ActiveDrop) => {
    const sizeStr = formatSize(drop.size);
    const countStr = `Count: ${drop.accessCount || 0}/${drop.maxAccess || 1}`;
    if (drop.status === 'consumed') {
      const spentTime = drop.consumedAt ? `Spent at: ${formatTime(drop.consumedAt)}` : 'Spent';
      return `${sizeStr} • ${spentTime} • ${countStr}`;
    }
    if (Date.now() > drop.expiresAt) {
      return `${sizeStr} • Expired • ${countStr}`;
    }
    return `${sizeStr} • ${getRemainingTimeText(drop.expiresAt)} • ${countStr}`;
  };

  const formatSize = (bytes: number) => {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`;
  };

  const canRegenerate = (drop: ActiveDrop) => {
    if (!drop.isFile) return typeof drop.text === 'string' && drop.text.length > 0;
    return !!(
      drop.fileToken ||
      drop.text ||
      managerRef.current?.getCachedFileBytes(drop.sessionId)
    );
  };

  const ageRecipientInfo = inspectAgeRecipientInput(ageRecipient);
  const hasActiveOrFailedDrops = activeDrops.some((d) => d.status !== 'consumed');
  const nowTs = Date.now();
  const hasFinishedOrExpiredDrops = activeDrops.some(
    (d) => d.status === 'consumed' || d.status === 'failed' || nowTs >= d.expiresAt
  );
  const signalingHint = getSignalingErrorHint(signalingStatus.error, devModeEnabled);
  const handoffDrop = handoffDropId
    ? activeDrops.find(
        (d) =>
          d.sessionId === handoffDropId &&
          d.status !== 'consumed' &&
          d.status !== 'failed' &&
          Date.now() < d.expiresAt &&
          Boolean(d.url)
      ) || null
    : null;
  const handoffQr = useMemo(() => {
    if (!handoffDrop?.url) return { qr: null, error: null as string | null };
    try {
      const matrix = encodeQrMatrix(handoffDrop.url, 'L');
      const margin = 4;
      return {
        qr: {
          viewBoxSize: matrix.size + margin * 2,
          pathData: getQrSvgPathData(matrix.modules, margin),
          version: matrix.version,
        },
        error: null as string | null,
      };
    } catch (err: any) {
      return {
        qr: null,
        error: err?.message || 'This Void Drop URL is too long to encode as a QR code.',
      };
    }
  }, [handoffDrop?.url]);

  const hasInFlightDrop = activeDrops.some(
    (d) => d.status === 'connecting' || d.status === 'sending'
  );
  const voidDropAmbientState = resolveAmbientState({
    firewallAlert: preflightStatus === 'review',
    aiActive: isGenerating || preflightStatus === 'scanning' || hasInFlightDrop,
  });

  return (
    <Box
      data-ambient-state={voidDropAmbientState}
      sx={{ flex: 1, display: 'flex', overflow: 'hidden', height: '100%' }}
    >
      {/* LEFT PANE: Active Drops Monitor */}
      <Box
        sx={{
          width: '340px',
          borderRight: '1px solid var(--color-surface-variant)',
          display: 'flex',
          flexDirection: 'column',
          backgroundColor: 'rgba(103, 80, 164, 0.04)',
          height: '100%',
        }}
      >
        <Box
          sx={{
            padding: '16px',
            borderBottom: '1px solid var(--color-surface-variant)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
          }}
        >
          <Box>
            <Typography variant="h6" sx={{ fontWeight: 600, color: 'var(--color-on-surface)' }}>
              Active Drops
            </Typography>
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              Links currently hosted in volatile memory
            </Typography>
          </Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
            {hasActiveOrFailedDrops && (
              <Tooltip title="Reconnect all active drops">
                <IconButton
                  size="small"
                  aria-label="Reconnect all active drops"
                  onClick={handleReconnectAll}
                >
                  <RefreshIcon fontSize="small" />
                </IconButton>
              </Tooltip>
            )}
            {hasFinishedOrExpiredDrops && (
              <Tooltip title="Clear finished & expired drops">
                <IconButton
                  size="small"
                  aria-label="Clear finished & expired drops"
                  onClick={handleClearFinished}
                >
                  <DeleteSweepIcon fontSize="small" />
                </IconButton>
              </Tooltip>
            )}
          </Box>
        </Box>

        <Box sx={{ flex: 1, overflowY: 'auto' }}>
          {activeDrops.length === 0 ? (
            <Box sx={{ py: 6, px: 2, textAlign: 'center' }}>
              <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
                No active drop tunnels open.
              </Typography>
            </Box>
          ) : (
            <List sx={{ p: 0 }}>
              {[...activeDrops]
                .sort((a, b) => b.created - a.created)
                .map((drop) => {
                  const isExpired = Date.now() > drop.expiresAt;
                  return (
                    <ListItem
                      key={drop.sessionId}
                      sx={{
                        borderBottom: '1px solid rgba(255,255,255,0.05)',
                        display: 'flex',
                        flexDirection: 'column',
                        alignItems: 'stretch',
                        p: 2,
                        gap: 0.75,
                      }}
                    >
                      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                        <Box sx={{ minWidth: 0, flex: 1 }}>
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
                            <Typography variant="body2" sx={{ fontWeight: 600, wordBreak: 'break-all', color: 'var(--color-on-surface)' }}>
                              {drop.name}
                            </Typography>
                            {(drop.gpgSign || (drop.signatureAlgorithm && drop.signatureAlgorithm !== 'none')) && (
                              <Chip label="Signed" size="small" sx={{ height: 18, fontSize: '10px' }} />
                            )}
                            {drop.recipientEncryptionMode === 'age-pq' ? (
                              <Chip label="age PQ" size="small" color="primary" sx={{ height: 18, fontSize: '10px' }} />
                            ) : drop.recipientEncryptionMode === 'age' ? (
                              <Chip label="age" size="small" color="primary" sx={{ height: 18, fontSize: '10px' }} />
                            ) : (drop.gpgEncrypt || drop.recipientEncryptionMode === 'openpgp') ? (
                              <Chip label="GPG" size="small" color="secondary" sx={{ height: 18, fontSize: '10px' }} />
                            ) : null}
                          </Box>
                          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', display: 'block' }}>
                            {getDropSubtitle(drop)}
                          </Typography>
                          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', display: 'block', mt: 0.25, opacity: 0.85 }}>
                            Created: {formatTime(drop.created)}
                          </Typography>
                        </Box>
                        <Tooltip title="Delete drop">
                          <IconButton size="small" onClick={() => forceExpire(drop.sessionId)} sx={{ color: '#ba1a1a', ml: 1 }}>
                            <DeleteIcon fontSize="small" />
                          </IconButton>
                        </Tooltip>
                      </Box>

                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mt: 0.25 }}>
                        {drop.status === 'pending' && (
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                            <VoidSingularity variant="standing-wave" size={16} isDarkMode={isDarkMode} />
                            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                              Waiting for recipient...
                            </Typography>
                          </Box>
                        )}
                        {drop.status === 'connecting' && (
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                            <VoidSingularity variant="standing-wave" size={16} speed="hyper" isDarkMode={isDarkMode} />
                            <Typography variant="caption" sx={{ color: 'var(--color-primary)' }}>
                              Connecting tunnel...
                            </Typography>
                          </Box>
                        )}
                        {drop.status === 'sending' && (
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, width: '100%' }}>
                            <VoidSingularity
                              variant="horizon-progress"
                              size={16}
                              progress={(drop.progress || 0) / 100}
                              isDarkMode={isDarkMode}
                            />
                            <Typography variant="caption" sx={{ color: 'var(--color-primary)', fontWeight: 600 }}>
                              Streaming: {drop.progress || 0}%
                            </Typography>
                          </Box>
                        )}
                        {(drop.status === 'completed' || drop.status === 'consumed') && (
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
                            <CheckCircleIcon sx={{ color: '#4caf50', fontSize: '14px' }} />
                            <Typography variant="caption" sx={{ color: '#4caf50', fontWeight: 600 }}>
                              Spent (Delivered)
                            </Typography>
                          </Box>
                        )}
                        {drop.status === 'failed' && (
                          <Typography variant="caption" sx={{ color: '#ffb4ab', fontWeight: 600 }}>
                            {isExpired ? 'Expired' : 'Connection error'}
                          </Typography>
                        )}
                      </Box>

                      {drop.status === 'failed' && drop.lastError && (
                        <Typography
                          variant="caption"
                          sx={{
                            color: '#ffb4ab',
                            fontSize: '11px',
                            lineHeight: 1.35,
                            wordBreak: 'break-word',
                            opacity: 0.9,
                          }}
                        >
                          {drop.lastError}
                        </Typography>
                      )}

                      <Box sx={{ display: 'flex', gap: 1.5, mt: 0.5, flexWrap: 'wrap', alignItems: 'center' }}>
                        <Button
                          variant="text"
                          size="small"
                          disabled={!drop.url}
                          startIcon={<ContentCopyIcon sx={{ fontSize: '12px !important' }} />}
                          onClick={async () => {
                            if (!drop.url) return;
                            await window.clipboard?.writeText(drop.url);
                            setCopiedId(drop.sessionId);
                            setTimeout(() => setCopiedId((prev) => (prev === drop.sessionId ? null : prev)), 1500);
                          }}
                          sx={{
                            fontSize: '11px',
                            height: '24px',
                            p: 0,
                            minWidth: 'auto',
                            textTransform: 'none',
                            color: 'var(--color-primary)',
                          }}
                        >
                          {copiedId === drop.sessionId ? 'Copied!' : 'Copy Link'}
                        </Button>

                        {drop.status !== 'consumed' && drop.status !== 'failed' && !isExpired && drop.url && (
                          <Button
                            variant="text"
                            size="small"
                            startIcon={<QrCodeIcon sx={{ fontSize: '12px !important' }} />}
                            onClick={() => setHandoffDropId(drop.sessionId)}
                            sx={{
                              fontSize: '11px',
                              height: '24px',
                              p: 0,
                              minWidth: 'auto',
                              textTransform: 'none',
                              color: handoffDrop?.sessionId === drop.sessionId ? 'var(--color-primary)' : 'var(--color-on-surface-variant)',
                            }}
                          >
                            QR
                          </Button>
                        )}

                        {drop.status !== 'consumed' && !isExpired && (
                          <Button
                            variant="text"
                            size="small"
                            startIcon={<RefreshIcon sx={{ fontSize: '12px !important' }} />}
                            onClick={() => handleReconnectDrop(drop)}
                            sx={{
                              fontSize: '11px',
                              height: '24px',
                              p: 0,
                              minWidth: 'auto',
                              textTransform: 'none',
                              color: 'var(--color-on-surface-variant)',
                            }}
                          >
                            Reconnect
                          </Button>
                        )}

                        {drop.status === 'failed' && canRegenerate(drop) && (
                          <Button
                            variant="text"
                            size="small"
                            onClick={() => handleRegenerateDrop(drop)}
                            sx={{
                              fontSize: '11px',
                              height: '24px',
                              p: 0,
                              minWidth: 'auto',
                              textTransform: 'none',
                              color: 'var(--color-primary)',
                            }}
                          >
                            Regenerate
                          </Button>
                        )}
                      </Box>
                    </ListItem>
                  );
                })}
            </List>
          )}
        </Box>
      </Box>

      {/* RIGHT PANE: Drop Creation Canvas */}
      <Box
        sx={{
          flex: 1,
          display: 'flex',
          flexDirection: 'column',
          backgroundColor: 'var(--color-surface)',
          padding: '24px',
          height: '100%',
          overflowY: 'auto',
        }}
      >
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', maxWidth: '700px', gap: 2, mb: 2, flexWrap: 'wrap' }}>
          <Box>
            <Typography variant="h5" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, mb: 0.5 }}>
              Create Void Drop
            </Typography>
            <Typography variant="body2" sx={{ color: 'var(--color-outline)' }}>
              Stream encrypted messages or files directly from your RAM. Nothing is stored on any server.
            </Typography>
          </Box>

          <Box sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
            <Chip
              size="small"
              icon={
                signalingStatus.state === 'connected' ? (
                  <CheckCircleIcon sx={{ fontSize: '15px !important' }} />
                ) : signalingStatus.state === 'checking' ? (
                  <VoidSingularity variant="dual-phase-plasma" size={16} isDarkMode={isDarkMode} />
                ) : (
                  <ErrorOutlineIcon sx={{ fontSize: '15px !important' }} />
                )
              }
              label={
                signalingStatus.state === 'connected'
                  ? `Signaling Connected${signalingStatus.latencyMs ? ` (${signalingStatus.latencyMs}ms)` : ''}`
                  : signalingStatus.state === 'checking'
                    ? 'Checking Signaling...'
                    : signalingStatus.state === 'auth_error'
                      ? 'Signaling Auth Error (401)'
                      : 'Signaling Unreachable'
              }
              color={
                signalingStatus.state === 'connected'
                  ? 'success'
                  : signalingStatus.state === 'checking'
                    ? 'default'
                    : 'error'
              }
              variant="outlined"
            />
            {devModeEnabled && (
              <Button
                size="small"
                variant="outlined"
                startIcon={<BuildIcon sx={{ fontSize: '14px !important' }} />}
                onClick={() => setDiagnosticsOpen(true)}
                sx={{ py: 0.5, px: 1.75, fontSize: '12px' }}
              >
                Diagnostics & Recovery
              </Button>
            )}
          </Box>
        </Box>

        {(signalingStatus.state === 'auth_error' || signalingStatus.state === 'error') && (
          <Alert
            severity="error"
            sx={{ maxWidth: '700px', mb: 2, borderRadius: '16px' }}
            action={
              devModeEnabled ? (
                <Button color="inherit" size="small" onClick={() => setDiagnosticsOpen(true)}>
                  Fix
                </Button>
              ) : (
                <Button
                  color="inherit"
                  size="small"
                  onClick={() => {
                    runHealthCheck();
                  }}
                >
                  Retry
                </Button>
              )
            }
          >
            <Typography variant="body2" sx={{ fontWeight: 600 }}>
              {signalingStatus.error?.message || 'Unable to connect to signaling database.'}
            </Typography>
            {signalingHint && (
              <Typography variant="caption" sx={{ display: 'block', mt: 0.5 }}>
                {signalingHint}
              </Typography>
            )}
          </Alert>
        )}

        {formError && (
          <Alert
            severity="error"
            onClose={() => setFormError(null)}
            sx={{ maxWidth: '700px', mb: 2, borderRadius: '16px' }}
          >
            {formError}
          </Alert>
        )}

        <Paper
          data-ambient-state={voidDropAmbientState}
          className="glass-panel ambient-surface specular-edge"
          elevation={0}
          sx={{
            p: 3,
            border: '1px solid var(--glass-border)',
            borderRadius: '24px',
            backgroundColor: 'rgba(255,255,255,0.01)',
            display: 'flex',
            flexDirection: 'column',
            gap: 3,
            maxWidth: '700px',
            boxSizing: 'border-box',
          }}
        >
          {/* Mode Selector + Quick Preset */}
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 1.5, flexWrap: 'wrap' }}>
            <Box sx={{ display: 'flex', gap: 1.5 }}>
              <Button
                variant={mode === 'text' ? 'contained' : 'outlined'}
                onClick={() => {
                  clearPendingPreflight();
                  setMode('text');
                }}
                sx={{ px: 3, height: '36px' }}
              >
                Text Note
              </Button>
              <Button
                variant={mode === 'file' ? 'contained' : 'outlined'}
                onClick={() => {
                  clearPendingPreflight();
                  setMode('file');
                }}
                sx={{ px: 3, height: '36px' }}
              >
                File Stream
              </Button>
            </Box>
            <Tooltip title="Sets 5-minute expiry and 1-time access — great for quick handoffs to a phone, VM, or container">
              <Button
                size="small"
                variant={quickPresetActive ? 'contained' : 'outlined'}
                color="secondary"
                startIcon={<RocketLaunchIcon sx={{ fontSize: '15px !important' }} />}
                onClick={applyQuickPreset}
                data-testid="quick-preset-btn"
                sx={{ px: 2, height: '36px', textTransform: 'none', borderRadius: '100px' }}
              >
                Quick 5-Min Preset
              </Button>
            </Tooltip>
          </Box>
          {quickPresetActive && (
            <Chip
              size="small"
              color="secondary"
              variant="outlined"
              data-testid="quick-preset-chip"
              label="Quick Preset: 1-time access • 5 min TTL • RAM-only"
              onDelete={() => setQuickPresetActive(false)}
              sx={{ alignSelf: 'flex-start' }}
            />
          )}

          {/* Payload Ingest Input */}
          {mode === 'text' ? (
            <TextField
              multiline
              rows={6}
              fullWidth
              variant="outlined"
              placeholder="Paste raw text or note contents here..."
              value={text}
              onChange={(e) => {
                if (pendingPreflightRef.current) clearPendingPreflight();
                setText(e.target.value);
              }}
              sx={{
                '& .MuiOutlinedInput-root': {
                  borderRadius: '16px',
                  fontFamily: '"JetBrains Mono", "IBM Plex Mono", monospace',
                  fontSize: '13px',
                  backgroundColor: 'var(--color-surface-variant)',
                },
              }}
            />
          ) : (
            <Box
              onDragEnter={handleDrag}
              onDragOver={handleDrag}
              onDragLeave={handleDrag}
              onDrop={handleDrop}
              onClick={handleBrowseFile}
              sx={{
                border: `2px dashed ${dragActive ? 'var(--color-primary)' : 'var(--color-outline)'}`,
                borderRadius: '24px',
                p: 5,
                textAlign: 'center',
                cursor: 'pointer',
                backgroundColor: dragActive ? 'rgba(103, 80, 164, 0.04)' : 'rgba(0, 0, 0, 0.08)',
                transition: 'all 0.2s ease',
                '&:hover': {
                  backgroundColor: 'rgba(103, 80, 164, 0.02)',
                  borderColor: 'var(--color-primary)',
                },
              }}
            >
              <input
                type="file"
                ref={fileInputRef}
                style={{ display: 'none' }}
                onChange={(e) => {
                  const nextFile = e.target.files?.[0];
                  if (nextFile) {
                    clearPendingPreflight();
                    if (selectedFileToken) {
                      window.fileTokens?.release(selectedFileToken.token).catch(() => {});
                      setSelectedFileToken(null);
                    }
                    setFile(nextFile);
                  }
                }}
              />
              {selectedFileToken || file ? (
                <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1 }}>
                  <FilePresentIcon sx={{ fontSize: '48px', color: 'var(--color-primary)' }} />
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    {selectedFileToken ? selectedFileToken.name : file!.name}
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                    {formatSize(selectedFileToken ? selectedFileToken.size : file!.size)}
                  </Typography>
                  <Button
                    variant="text"
                    color="error"
                    size="small"
                    onClick={handleRemoveSelectedFile}
                    sx={{ mt: 1, textTransform: 'none' }}
                  >
                    Remove File
                  </Button>
                </Box>
              ) : (
                <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1 }}>
                  <AttachFileIcon sx={{ fontSize: '48px', color: 'var(--color-outline)' }} />
                  <Typography variant="body2">
                    Drag and drop file here, or <strong>browse files</strong>
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-outline)' }}>
                    Supports files up to 500MB
                  </Typography>
                </Box>
              )}
            </Box>
          )}

          <Divider sx={{ borderColor: 'var(--glass-border)' }} />

          {/* Cryptographic Controls */}
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
              Security Options
            </Typography>

            <FormControl fullWidth size="small" sx={{ mb: 1, mt: 0.5 }}>
              <InputLabel id="drop-lifetime-label">Link Lifetime</InputLabel>
              <Select
                labelId="drop-lifetime-label"
                value={lifetime}
                label="Link Lifetime"
                onChange={(e) => {
                  const nextVal = Number(e.target.value);
                  setLifetime(nextVal);
                  if (nextVal !== QUICK_DROP_TTL_MS) {
                    setQuickPresetActive(false);
                  }
                }}
                sx={{ borderRadius: '12px' }}
              >
                <MenuItem value={300000}>5 Minutes (Quick)</MenuItem>
                <MenuItem value={1800000}>30 Minutes</MenuItem>
                <MenuItem value={3600000}>1 Hour (Default)</MenuItem>
                <MenuItem value={7200000}>2 Hours</MenuItem>
                <MenuItem value={18000000}>5 Hours</MenuItem>
                <MenuItem value={43200000}>12 Hours</MenuItem>
                <MenuItem value={86400000}>24 Hours</MenuItem>
              </Select>
            </FormControl>

            <FormControl fullWidth size="small" sx={{ mb: 1 }}>
              <InputLabel id="drop-access-label">Access Limit</InputLabel>
              <Select
                labelId="drop-access-label"
                value={maxAccess}
                label="Access Limit"
                onChange={(e) => {
                  const nextVal = Number(e.target.value);
                  setMaxAccess(nextVal);
                  if (nextVal !== 1) {
                    setQuickPresetActive(false);
                  }
                }}
                sx={{ borderRadius: '12px' }}
              >
                <MenuItem value={1}>1 download/view (Default)</MenuItem>
                <MenuItem value={2}>2 downloads/views</MenuItem>
                <MenuItem value={3}>3 downloads/views</MenuItem>
                <MenuItem value={5}>5 downloads/views</MenuItem>
                <MenuItem value={10}>10 downloads/views</MenuItem>
              </Select>
            </FormControl>

            <FormControl fullWidth size="small" sx={{ mb: 0.5 }}>
              <InputLabel id="recipient-encryption-mode-label">Recipient Encryption</InputLabel>
              <Select
                labelId="recipient-encryption-mode-label"
                value={recipientEncryptionMode}
                label="Recipient Encryption"
                onChange={(e) => setRecipientEncryptionMode(e.target.value as 'none' | 'age' | 'openpgp')}
                sx={{ borderRadius: '12px' }}
              >
                <MenuItem value="none">Link Key Only (AES-256-GCM)</MenuItem>
                <MenuItem value="age">age / age1pq1... (Recommended)</MenuItem>
                <MenuItem value="openpgp">OpenPGP (Legacy)</MenuItem>
              </Select>
            </FormControl>

            {recipientEncryptionMode === 'age' && (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75, mb: 0.5 }}>
                <TextField
                  size="small"
                  fullWidth
                  label="Recipient age Public Key"
                  placeholder="age1... or age1pq1..."
                  value={ageRecipient}
                  onChange={(e) => setAgeRecipient(e.target.value)}
                  error={ageRecipient.trim().length > 0 && !ageRecipientInfo.valid}
                  helperText={
                    ageRecipient.trim().length > 0 && !ageRecipientInfo.valid
                      ? 'Enter a valid bech32 age1... or post-quantum age1pq1... recipient key.'
                      : 'Encrypts payload with age before P2P AES-256-GCM transport. No GPG required.'
                  }
                  InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '12px', borderRadius: '12px' } }}
                />
                {ageRecipientInfo.valid && (
                  <Box sx={{ display: 'flex', gap: 0.75, alignItems: 'center' }}>
                    {ageRecipientInfo.isPostQuantum ? (
                      <Chip
                        size="small"
                        color="primary"
                        label="Post-Quantum (age1pq1...)"
                        sx={{ height: 22, fontSize: '11px', fontWeight: 600 }}
                      />
                    ) : (
                      <Chip
                        size="small"
                        variant="outlined"
                        label="age (X25519)"
                        sx={{ height: 22, fontSize: '11px' }}
                      />
                    )}
                  </Box>
                )}
              </Box>
            )}

            {recipientEncryptionMode === 'openpgp' && (
              <FormControl fullWidth size="small" sx={{ mb: 0.5 }}>
                <InputLabel id="gpg-recipient-label">Recipient Public Key (Legacy OpenPGP)</InputLabel>
                <Select
                  labelId="gpg-recipient-label"
                  value={recipientKeyId}
                  label="Recipient Public Key (Legacy OpenPGP)"
                  onChange={(e) => setRecipientKeyId(e.target.value)}
                  sx={{ borderRadius: '12px' }}
                >
                  {gpgKeys.length === 0 ? (
                    <MenuItem value="" disabled>No public keys found in GPG</MenuItem>
                  ) : (
                    gpgKeys.map((key) => (
                      <MenuItem key={key.keyId} value={key.keyId}>
                        {key.uid} ({key.keyId.substring(8)})
                      </MenuItem>
                    ))
                  )}
                </Select>
              </FormControl>
            )}

            <FormControlLabel
              control={
                <Switch
                  size="small"
                  checked={gpgSign}
                  onChange={(e) => setGpgSign(e.target.checked)}
                />
              }
              label={
                <Box>
                  <Typography variant="body2" sx={{ fontWeight: 500 }}>Sign payload with OpenPGP key (Legacy)</Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-outline)', display: 'block' }}>
                    Attaches verifiable detached armored OpenPGP signature
                  </Typography>
                </Box>
              }
            />
          </Box>

          <Divider sx={{ borderColor: 'var(--glass-border)' }} />

          {preflightStatus === 'scanning' && (
            <Box
              data-testid="preflight-scanning-indicator"
              sx={{
                display: 'flex',
                alignItems: 'center',
                gap: 1.5,
                px: 2,
                py: 1.5,
                borderRadius: '14px',
                border: '1px solid var(--glass-border)',
                backgroundColor: 'rgba(181, 153, 255, 0.08)',
              }}
            >
              <VoidSingularity variant="standing-wave" size={22} isDarkMode={isDarkMode} />
              <Box>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                  Scanning locally in RAM...
                </Typography>
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  Checking for vault secrets, API keys, private keys, and PII (zero cloud egress).
                </Typography>
              </Box>
            </Box>
          )}

          {preflightStatus === 'review' && pendingPreflight && (
            <Paper
              data-testid="preflight-review-panel"
              data-ambient-state="firewall-alert"
              className="ambient-surface"
              elevation={0}
              sx={{
                p: 2.25,
                borderRadius: '16px',
                border: '1px solid rgba(245, 158, 11, 0.5)',
                background:
                  'linear-gradient(135deg, rgba(245, 158, 11, 0.12) 0%, rgba(251, 113, 133, 0.09) 100%)',
                display: 'flex',
                flexDirection: 'column',
                gap: 1.5,
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 1.25 }}>
                <ErrorOutlineIcon sx={{ color: '#F59E0B', mt: 0.25, fontSize: '20px' }} />
                <Box sx={{ flex: 1 }}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 700, color: 'var(--color-on-surface)' }}>
                    Pre-Flight Redaction Warning ({pendingPreflight.result.findings.length}{' '}
                    {pendingPreflight.result.findings.length === 1 ? 'finding' : 'findings'})
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', display: 'block', mt: 0.25 }}>
                    Local RAM scan detected sensitive material before WebRTC transfer. Redacting creates a transfer-only copy and never modifies original vault entries.
                  </Typography>
                </Box>
              </Box>

              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                {pendingPreflight.result.findings.map((finding) => (
                  <Box
                    key={finding.id}
                    data-testid="preflight-finding-row"
                    sx={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 1,
                      flexWrap: 'wrap',
                      px: 1.25,
                      py: 0.75,
                      borderRadius: '10px',
                      backgroundColor: 'rgba(0, 0, 0, 0.2)',
                      border: '1px solid rgba(251, 113, 133, 0.22)',
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
                      <Chip
                        size="small"
                        label={formatPreflightTypeLabel(finding.type)}
                        sx={{
                          height: 20,
                          fontSize: '10px',
                          fontWeight: 600,
                          backgroundColor: 'rgba(245, 158, 11, 0.2)',
                          color: isDarkMode ? '#FDE68A' : '#92400E',
                        }}
                      />
                      {finding.handle && (
                        <Chip
                          size="small"
                          variant="outlined"
                          label={finding.handle}
                          sx={{
                            height: 20,
                            fontSize: '10px',
                            fontFamily: 'var(--font-mono)',
                            borderColor: 'rgba(251, 113, 133, 0.4)',
                          }}
                        />
                      )}
                    </Box>
                    <Typography
                      variant="caption"
                      sx={{
                        fontFamily: 'var(--font-mono)',
                        fontSize: '11px',
                        color: 'var(--color-on-surface-variant)',
                      }}
                    >
                      {finding.maskedPreview}
                    </Typography>
                  </Box>
                ))}
              </Box>

              {!pendingPreflight.result.canRedactInPlace && (
                <Alert severity="warning" sx={{ py: 0.25, borderRadius: '10px' }}>
                  Sensitive data was found inside a compressed stream that cannot be safely patched in place.
                </Alert>
              )}

              <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1, flexWrap: 'wrap', mt: 0.5 }}>
                <Button
                  size="small"
                  variant="text"
                  onClick={handlePreflightCancel}
                  disabled={isGenerating}
                  sx={{ textTransform: 'none' }}
                >
                  Cancel
                </Button>
                <Button
                  size="small"
                  variant="outlined"
                  color="warning"
                  onClick={handlePreflightSendAnyway}
                  disabled={isGenerating}
                  sx={{ textTransform: 'none' }}
                >
                  Send Anyway
                </Button>
                <Button
                  size="small"
                  variant="contained"
                  color="warning"
                  onClick={handlePreflightRedactAndSend}
                  disabled={isGenerating || !pendingPreflight.result.canRedactInPlace}
                  sx={{ textTransform: 'none' }}
                >
                  Redact Before Sending
                </Button>
              </Box>
            </Paper>
          )}

          {/* Footer Actions */}
          <Box sx={{ display: 'flex', justifyContent: 'flex-end', alignItems: 'center' }}>
            <Button
              variant="contained"
              disabled={
                isGenerating ||
                preflightStatus === 'review' ||
                (mode === 'text' ? !text.trim() : (!file && !selectedFileToken)) ||
                (recipientEncryptionMode === 'age' && !ageRecipientInfo.valid) ||
                (recipientEncryptionMode === 'openpgp' && !recipientKeyId.trim())
              }
              onClick={generateDrop}
              startIcon={
                preflightStatus === 'scanning' ? (
                  <VoidSingularity variant="standing-wave" size={18} isDarkMode={isDarkMode} />
                ) : isGenerating ? (
                  <CircularProgress size={16} color="inherit" />
                ) : (
                  <SendIcon />
                )
              }
              sx={{ px: 4, height: '40px' }}
            >
              {preflightStatus === 'scanning'
                ? 'Scanning...'
                : isGenerating
                  ? 'Initializing...'
                  : 'Generate & Copy Link'}
            </Button>
          </Box>
        </Paper>
      </Box>

      {/* Share Link & QR Handoff Dialog */}
      <Dialog
        open={Boolean(handoffDrop && handoffDrop.url)}
        onClose={() => setHandoffDropId(null)}
        maxWidth="sm"
        fullWidth
        data-testid="drop-handoff-panel"
        PaperProps={{
          sx: {
            borderRadius: '20px',
          },
        }}
      >
        {handoffDrop && handoffDrop.url && (
          <>
            <DialogTitle
              sx={{
                fontFamily: 'var(--font-heading)',
                fontWeight: 600,
                display: 'flex',
                alignItems: 'flex-start',
                justifyContent: 'space-between',
                gap: 1.5,
                pb: 1,
              }}
            >
              <Box sx={{ minWidth: 0 }}>
                <Typography
                  variant="h6"
                  component="div"
                  sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, wordBreak: 'break-word' }}
                >
                  Share Link & Phone QR — {handoffDrop.name}
                </Typography>
                <Typography
                  variant="caption"
                  sx={{ color: 'var(--color-on-surface-variant)', display: 'block', mt: 0.25 }}
                >
                  Scan on your phone or copy the one-time link to send to another device, VM, or container. Plaintext is never written to disk.
                </Typography>
              </Box>
              <IconButton
                aria-label="Close QR dialog"
                size="small"
                onClick={() => setHandoffDropId(null)}
                sx={{ mt: -0.5, mr: -0.5, flexShrink: 0 }}
              >
                <CloseIcon fontSize="small" />
              </IconButton>
            </DialogTitle>

            <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: '8px !important' }}>
              {handoffQr.qr ? (
                <Box
                  sx={{
                    alignSelf: 'center',
                    p: 1.5,
                    borderRadius: '14px',
                    backgroundColor: '#FFFFFF',
                    border: '1px solid var(--color-surface-variant)',
                  }}
                >
                  <svg
                    data-testid="handoff-qr-svg"
                    xmlns="http://www.w3.org/2000/svg"
                    viewBox={`0 0 ${handoffQr.qr.viewBoxSize} ${handoffQr.qr.viewBoxSize}`}
                    width={200}
                    height={200}
                    shapeRendering="crispEdges"
                    role="img"
                    aria-label={`QR code for ${handoffDrop.name}`}
                  >
                    <rect width={handoffQr.qr.viewBoxSize} height={handoffQr.qr.viewBoxSize} fill="#FFFFFF" />
                    <path d={handoffQr.qr.pathData} fill="#000000" />
                  </svg>
                </Box>
              ) : handoffQr.error ? (
                <Alert severity="warning" data-testid="handoff-qr-unavailable">
                  QR code unavailable: {handoffQr.error} Copy the one-time link or CLI snippet below instead.
                </Alert>
              ) : null}

              <TextField
                fullWidth
                size="small"
                label="One-Time Drop URL"
                value={handoffDrop.url}
                InputProps={{
                  readOnly: true,
                  sx: { fontFamily: 'var(--font-mono)', fontSize: '11px' },
                }}
              />

              <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                <Button
                  size="small"
                  variant="outlined"
                  startIcon={<ContentCopyIcon sx={{ fontSize: '14px !important' }} />}
                  onClick={async () => {
                    if (!handoffDrop.url) return;
                    await window.clipboard?.writeText(handoffDrop.url);
                    setCopiedId(handoffDrop.sessionId);
                    setTimeout(() => setCopiedId((prev) => (prev === handoffDrop.sessionId ? null : prev)), 1500);
                  }}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  {copiedId === handoffDrop.sessionId ? 'Copied URL!' : 'Copy URL'}
                </Button>
                <Button
                  size="small"
                  variant="outlined"
                  startIcon={<ContentCopyIcon sx={{ fontSize: '14px !important' }} />}
                  onClick={async () => {
                    await window.clipboard?.writeText(buildCliHandoffSnippet(handoffDrop));
                    setSnippetCopiedId(handoffDrop.sessionId);
                    setTimeout(
                      () => setSnippetCopiedId((prev) => (prev === handoffDrop.sessionId ? null : prev)),
                      1500
                    );
                  }}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  {snippetCopiedId === handoffDrop.sessionId ? 'Copied Snippet!' : 'Copy CLI Snippet'}
                </Button>
              </Box>

              <Box
                component="pre"
                data-testid="handoff-cli-snippet"
                sx={{
                  m: 0,
                  p: 1.25,
                  borderRadius: '10px',
                  fontFamily: 'var(--font-mono)',
                  fontSize: '11px',
                  backgroundColor: 'rgba(0, 0, 0, 0.2)',
                  overflowX: 'auto',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                }}
              >
                {buildCliHandoffSnippet(handoffDrop)}
              </Box>
            </DialogContent>

            <DialogActions sx={{ px: 3, pb: 2 }}>
              <Button variant="contained" onClick={() => setHandoffDropId(null)}>
                Close
              </Button>
            </DialogActions>
          </>
        )}
      </Dialog>

      {/* Diagnostics & Recovery Dialog (Developer Mode only) */}
      {devModeEnabled && (
        <Dialog
          open={diagnosticsOpen}
          onClose={() => setDiagnosticsOpen(false)}
          maxWidth="sm"
          fullWidth
        >
        <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
          Void Drop Diagnostics & Recovery
        </DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2.5 }}>
          {/* Self-Test Section */}
          <Box>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                System Self-Test
              </Typography>
              <Button
                size="small"
                variant="contained"
                onClick={handleRunSelfTest}
                disabled={selfTest.running}
                startIcon={selfTest.running ? <CircularProgress size={14} color="inherit" /> : <RefreshIcon />}
              >
                {selfTest.running ? 'Testing...' : 'Run Full Self-Test'}
              </Button>
            </Box>

            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
              {selfTest.signaling && (
                <Alert severity={selfTest.signaling.ok ? 'success' : 'error'}>
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    Signaling (
                    {selfTest.signaling.authMode === 'anonymous'
                      ? 'Anonymous Auth'
                      : selfTest.signaling.authMode === 'bearer'
                        ? 'API Key Auth'
                        : 'Open Capability Rules'}
                    )
                    {selfTest.signaling.ok ? ` — OK (${selfTest.signaling.latencyMs}ms)` : ' — FAILED'}
                  </Typography>
                  {selfTest.signaling.error && (
                    <Typography variant="caption" sx={{ display: 'block', mt: 0.25 }}>
                      {selfTest.signaling.error.message} {selfTest.signaling.error.actionableHint || ''}
                    </Typography>
                  )}
                </Alert>
              )}

              {selfTest.ice && (
                <Alert severity={selfTest.ice.hasPublicCandidate ? 'success' : selfTest.ice.ok ? 'warning' : 'error'}>
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    WebRTC STUN/ICE — {selfTest.ice.hasPublicCandidate ? 'Public Candidate Found' : selfTest.ice.ok ? 'Local Only (No STUN Reflexive)' : 'Failed'}
                  </Typography>
                  <Typography variant="caption" sx={{ display: 'block', mt: 0.25 }}>
                    {selfTest.ice.error || `Candidate types: ${selfTest.ice.candidateTypes.join(', ') || 'none'}`}
                  </Typography>
                </Alert>
              )}

              {selfTest.gpg && (
                <Alert severity={selfTest.gpg.available ? 'success' : 'warning'}>
                  <Typography variant="body2" sx={{ fontWeight: 600 }}>
                    Local GPG CLI — {selfTest.gpg.available ? 'Available' : 'Unavailable'}
                  </Typography>
                  <Typography variant="caption" sx={{ display: 'block', mt: 0.25 }}>
                    {selfTest.gpg.available
                      ? `${selfTest.gpg.version || 'gpg'} • ${selfTest.gpg.secretKeyCount} secret key(s), ${selfTest.gpg.publicKeyCount} public key(s)`
                      : selfTest.gpg.error || 'GPG binary not detected.'}
                  </Typography>
                </Alert>
              )}
            </Box>
          </Box>

          <Divider />

          {/* Quick Signaling Configuration */}
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
              Signaling Configuration
            </Typography>
            <TextField
              label="Signaling Database URL"
              size="small"
              fullWidth
              value={diagDbUrl}
              onChange={(e) => setDiagDbUrl(e.target.value)}
              InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '12px' } }}
            />
            <TextField
              label="Firebase Web API Key (Optional — Anonymous Auth)"
              size="small"
              fullWidth
              placeholder="AIza..."
              value={diagApiKey}
              onChange={(e) => setDiagApiKey(e.target.value)}
              helperText="If set, Void signs in anonymously with Firebase Auth and includes the key in drop link # fragments."
              InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '12px' } }}
            />
            <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
              <Button
                variant="outlined"
                size="small"
                disabled={diagSaving}
                onClick={handleSaveSignalingConfig}
              >
                {diagSaving ? 'Saving...' : 'Save & Re-Test'}
              </Button>
            </Box>
          </Box>

          <Divider />

          {/* Recommended Firebase Rules */}
          <Box>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
              <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                Recommended Firebase RTDB Rules
              </Typography>
              <Button
                size="small"
                startIcon={<ContentCopyIcon sx={{ fontSize: '14px !important' }} />}
                onClick={async () => {
                  const textToCopy =
                    rulesTab === 'auth'
                      ? RECOMMENDED_FIREBASE_RULES_AUTH
                      : RECOMMENDED_FIREBASE_RULES_OPEN;
                  await window.clipboard?.writeText(textToCopy);
                  setRulesCopied(true);
                  setTimeout(() => setRulesCopied(false), 1500);
                }}
              >
                {rulesCopied ? 'Copied!' : 'Copy Rules'}
              </Button>
            </Box>
            <Tabs value={rulesTab} onChange={(_, v) => setRulesTab(v)} sx={{ minHeight: 32, mb: 1 }}>
              <Tab value="auth" label="Anonymous Auth Rules" sx={{ minHeight: 32, py: 0.5, fontSize: '12px' }} />
              <Tab value="open" label="Open Capability Rules" sx={{ minHeight: 32, py: 0.5, fontSize: '12px' }} />
            </Tabs>
            <Typography variant="caption" sx={{ display: 'block', mb: 1, color: 'var(--color-on-surface-variant)' }}>
              {rulesTab === 'open'
                ? 'Works out of the box with no API key; enforces 24h max TTL, strict schema/size limits, and allows cleaning up expired sessions.'
                : 'Same strict schema/TTL rules plus requires enabling Anonymous Sign-In in Firebase Authentication and setting your Firebase Web API Key above.'}
            </Typography>
            <Box
              component="pre"
              sx={{
                fontFamily: 'var(--font-mono)',
                fontSize: '11px',
                p: 1.5,
                borderRadius: '12px',
                backgroundColor: 'rgba(0, 0, 0, 0.25)',
                overflowX: 'auto',
                m: 0,
              }}
            >
              {rulesTab === 'auth'
                ? RECOMMENDED_FIREBASE_RULES_AUTH
                : RECOMMENDED_FIREBASE_RULES_OPEN}
            </Box>
          </Box>

          <Divider />

          {/* Recovery Actions */}
          <Box sx={{ display: 'flex', gap: 1.5, flexWrap: 'wrap' }}>
            <Button variant="outlined" size="small" onClick={handleReconnectAll}>
              Reconnect All Active Drops
            </Button>
            <Button variant="outlined" color="warning" size="small" onClick={handleClearFinished}>
              Clear Finished & Expired
            </Button>
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDiagnosticsOpen(false)}>Close</Button>
        </DialogActions>
      </Dialog>
      )}
    </Box>
  );
}
