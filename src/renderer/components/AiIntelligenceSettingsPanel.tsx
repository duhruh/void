import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Divider,
  FormControl,
  FormControlLabel,
  InputLabel,
  MenuItem,
  Select,
  Switch,
  TextField,
  Typography,
} from '@mui/material';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import ComputerOutlinedIcon from '@mui/icons-material/ComputerOutlined';
import BlockOutlinedIcon from '@mui/icons-material/BlockOutlined';
import SearchOutlinedIcon from '@mui/icons-material/SearchOutlined';
import KeyOutlinedIcon from '@mui/icons-material/KeyOutlined';
import type { AppConfig } from '../../main/config';
import {
  DEFAULT_AI_CONFIG,
  type AiCapability,
  type AiConfig,
  type LocalRuntimeKind,
} from '../../main/core/ai/types';
import type { DetectedLocalRuntime } from '../../main/core/ai/localRuntimeProvider';
import CloudLocalityBadge from './CloudLocalityBadge';

export interface AiIntelligenceSettingsPanelProps {
  config: AppConfig;
  onUpdateConfig: (updater: (prev: AppConfig) => AppConfig) => Promise<void>;
}

const CLOUD_PROVIDER_ID = 'cloud-metadata';
const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

const CARD_SX = {
  p: 2.5,
  borderRadius: '16px',
  border: '1px solid var(--specular-edge)',
  backgroundColor: 'var(--color-surface)',
  boxShadow: 'var(--specular-edge-highlight)',
  display: 'flex',
  flexDirection: 'column',
  gap: 1.5,
} as const;

function validateLoopbackUrlInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null; // Blank uses default auto-detected loopback endpoint
  if (/[\s\0\r\n]/.test(trimmed)) {
    return 'Endpoint URL must not contain spaces or control characters.';
  }
  const schemeEnd = trimmed.indexOf('://');
  if (schemeEnd !== -1) {
    const rest = trimmed.slice(schemeEnd + 3);
    const pathStart = rest.search(/[/?#]/);
    const authority = pathStart === -1 ? rest : rest.slice(0, pathStart);
    if (authority.includes('@')) {
      return 'Embedded credentials are not allowed in local runtime URLs.';
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return 'Enter a valid loopback URL (e.g., http://127.0.0.1:11434).';
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return 'Only http:// and https:// loopback URLs are allowed.';
  }
  if (parsed.username || parsed.password) {
    return 'Embedded credentials are not allowed in local runtime URLs.';
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!ALLOWED_LOOPBACK_HOSTS.has(host)) {
    return `Only loopback hosts (127.0.0.1, ::1, localhost) are allowed; rejected "${parsed.hostname}".`;
  }
  return null;
}

function validateHttpsCloudUrlInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null; // Uses default https://api.openai.com/v1
  if (/[\s\0\r\n]/.test(trimmed)) {
    return 'Cloud endpoint URL must not contain spaces or control characters.';
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return 'Enter a valid https:// endpoint URL (e.g., https://api.openai.com/v1).';
  }
  if (parsed.protocol !== 'https:') {
    return 'Cloud metadata endpoints strictly require https://.';
  }
  if (parsed.username || parsed.password) {
    return 'Embedded credentials are not allowed in cloud endpoint URLs.';
  }
  return null;
}

function LocalityChip({
  kind,
  enabled,
  cloudActive,
}: {
  kind: 'disabled' | 'on-device' | 'cloud';
  enabled: boolean;
  cloudActive: boolean;
}) {
  if (!enabled || kind === 'disabled') {
    return (
      <Chip
        size="small"
        variant="outlined"
        icon={<BlockOutlinedIcon sx={{ fontSize: 14 }} />}
        label="Disabled"
      />
    );
  }
  if (kind === 'cloud') {
    return cloudActive ? (
      <CloudLocalityBadge cloudActive={true} />
    ) : (
      <Chip
        size="small"
        variant="outlined"
        color="warning"
        label="Cloud · Opt-In Off"
      />
    );
  }
  return (
    <Chip
      size="small"
      variant="outlined"
      color="success"
      icon={<ComputerOutlinedIcon sx={{ fontSize: 14 }} />}
      label="On-Device"
    />
  );
}

/**
 * Self-contained AI & Intelligence settings panel mounted inside Settings -> Security.
 * Manages Tier-1/Tier-2 provider selection, loopback runtime auto-detection and URL
 * validation, explicit Tier-2 cloud opt-in, write-only encrypted API key entry, and
 * per-capability consent revocation (RFC 0002 / Decision #5).
 */
export default function AiIntelligenceSettingsPanel({
  config,
  onUpdateConfig,
}: AiIntelligenceSettingsPanelProps) {
  const aiConfig: AiConfig = {
    ...DEFAULT_AI_CONFIG,
    ...config.ai,
    embeddedMicro: { enabled: false, ...config.ai?.embeddedMicro },
    localRuntime: { kind: 'auto', ...config.ai?.localRuntime },
    cloudMetadata: {
      enabled: false,
      confirmedCapabilities: [],
      ...config.ai?.cloudMetadata,
    },
  };

  const [localUrlDraft, setLocalUrlDraft] = useState(aiConfig.localRuntime?.baseUrl || '');
  const [localModelDraft, setLocalModelDraft] = useState(aiConfig.localRuntime?.model || '');
  const [detecting, setDetecting] = useState(false);
  const [detectedRuntimes, setDetectedRuntimes] = useState<DetectedLocalRuntime[] | null>(null);
  const [detectError, setDetectError] = useState<string | null>(null);

  const [cloudEndpointDraft, setCloudEndpointDraft] = useState(
    aiConfig.cloudMetadata?.provider || ''
  );
  const [cloudModelDraft, setCloudModelDraft] = useState(aiConfig.cloudMetadata?.model || '');
  const [apiKeyDraft, setApiKeyDraft] = useState('');
  const [hasStoredKey, setHasStoredKey] = useState<boolean>(false);
  const [keyBusy, setKeyBusy] = useState(false);
  const [keyFeedback, setKeyFeedback] = useState<{
    severity: 'success' | 'error';
    message: string;
  } | null>(null);

  useEffect(() => {
    setLocalUrlDraft(config.ai?.localRuntime?.baseUrl || '');
    setLocalModelDraft(config.ai?.localRuntime?.model || '');
    setCloudEndpointDraft(config.ai?.cloudMetadata?.provider || '');
    setCloudModelDraft(config.ai?.cloudMetadata?.model || '');
  }, [
    config.ai?.localRuntime?.baseUrl,
    config.ai?.localRuntime?.model,
    config.ai?.cloudMetadata?.provider,
    config.ai?.cloudMetadata?.model,
  ]);

  const refreshKeyStatus = useCallback(async () => {
    if (!window.ai?.hasCloudKey) return;
    try {
      const configured = await window.ai.hasCloudKey(CLOUD_PROVIDER_ID);
      setHasStoredKey(Boolean(configured));
    } catch {
      setHasStoredKey(false);
    }
  }, []);

  useEffect(() => {
    void refreshKeyStatus();
  }, [refreshKeyStatus]);

  const updateAi = useCallback(
    async (patch: Partial<AiConfig>) => {
      const nextAi: AiConfig = {
        ...aiConfig,
        ...patch,
        embeddedMicro: { ...aiConfig.embeddedMicro, ...patch.embeddedMicro },
        localRuntime: { ...aiConfig.localRuntime, ...patch.localRuntime },
        cloudMetadata: {
          enabled: aiConfig.cloudMetadata?.enabled ?? false,
          ...aiConfig.cloudMetadata,
          ...patch.cloudMetadata,
          confirmedCapabilities:
            patch.cloudMetadata?.confirmedCapabilities ??
            aiConfig.cloudMetadata?.confirmedCapabilities ??
            [],
        },
      };
      await onUpdateConfig((prev) => ({ ...prev, ai: nextAi }));
      if (window.ai?.updateConfig) {
        try {
          await window.ai.updateConfig(nextAi);
        } catch {
          // config persistence already handled by onUpdateConfig
        }
      }
    },
    [aiConfig, onUpdateConfig]
  );

  const localUrlError = validateLoopbackUrlInput(localUrlDraft);
  const cloudEndpointError = validateHttpsCloudUrlInput(cloudEndpointDraft);
  const cloudActive =
    aiConfig.enabled &&
    aiConfig.tier2Provider === 'cloud-metadata' &&
    Boolean(aiConfig.cloudMetadata?.enabled);
  const confirmedCapabilities = aiConfig.cloudMetadata?.confirmedCapabilities ?? [];

  const handleDetectRuntimes = async () => {
    if (!window.ai?.detectLocalRuntimes) {
      setDetectError('Local runtime auto-detection is unavailable in this environment.');
      return;
    }
    setDetecting(true);
    setDetectError(null);
    try {
      const results = await window.ai.detectLocalRuntimes();
      setDetectedRuntimes(results);
    } catch (err) {
      setDetectError(err instanceof Error ? err.message : 'Failed to probe local runtimes.');
    } finally {
      setDetecting(false);
    }
  };

  const handleSaveApiKey = async () => {
    const trimmed = apiKeyDraft.trim();
    if (!trimmed) return;
    if (!window.ai?.setCloudKey) {
      setKeyFeedback({
        severity: 'error',
        message: 'Encrypted API key storage is unavailable.',
      });
      return;
    }
    setKeyBusy(true);
    setKeyFeedback(null);
    try {
      await window.ai.setCloudKey(CLOUD_PROVIDER_ID, trimmed);
      setApiKeyDraft('');
      setHasStoredKey(true);
      setKeyFeedback({
        severity: 'success',
        message: 'API key encrypted via OS keychain (write-only; never shown again).',
      });
    } catch (err) {
      setKeyFeedback({
        severity: 'error',
        message: err instanceof Error ? err.message : 'Failed to store API key.',
      });
    } finally {
      setKeyBusy(false);
    }
  };

  const handleClearApiKey = async () => {
    if (!window.ai?.clearCloudKey) return;
    setKeyBusy(true);
    setKeyFeedback(null);
    try {
      await window.ai.clearCloudKey(CLOUD_PROVIDER_ID);
      setApiKeyDraft('');
      setHasStoredKey(false);
      setKeyFeedback({
        severity: 'success',
        message: 'Stored API key removed from OS keychain.',
      });
    } catch (err) {
      setKeyFeedback({
        severity: 'error',
        message: err instanceof Error ? err.message : 'Failed to clear API key.',
      });
    } finally {
      setKeyBusy(false);
    }
  };

  const handleRevokeCapability = async (capability: AiCapability) => {
    if (window.ai?.revokeCloudCapability) {
      try {
        const updated = await window.ai.revokeCloudCapability(capability);
        await onUpdateConfig((prev) => ({ ...prev, ai: updated }));
        return;
      } catch {
        // Fallback to config update below
      }
    }
    await updateAi({
      cloudMetadata: {
        ...aiConfig.cloudMetadata!,
        confirmedCapabilities: confirmedCapabilities.filter((c) => c !== capability),
      },
    });
  };

  return (
    <Box sx={CARD_SX} data-testid="ai-intelligence-settings-panel">
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <AutoAwesomeOutlinedIcon fontSize="small" color="primary" />
          <Box>
            <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
              AI &amp; Intelligence Providers
            </Typography>
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              Optional helpers only. Tier-0 secrets never leave your vault or reach any AI provider.
            </Typography>
          </Box>
        </Box>
        <CloudLocalityBadge cloudActive={cloudActive} />
      </Box>

      <FormControlLabel
        control={
          <Switch
            size="small"
            checked={aiConfig.enabled}
            onChange={(e) => void updateAi({ enabled: e.target.checked })}
            inputProps={{ 'aria-label': 'Enable AI features' }}
          />
        }
        label={<Typography variant="body2">Enable AI features (default off)</Typography>}
      />

      <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 1.5 }}>
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
            <Typography variant="caption" sx={{ fontWeight: 600 }}>
              Tier-1 Provider (Vault-Adjacent)
            </Typography>
            <LocalityChip
              enabled={aiConfig.enabled}
              cloudActive={false}
              kind={aiConfig.tier1Provider === 'disabled' ? 'disabled' : 'on-device'}
            />
          </Box>
          <FormControl size="small" fullWidth>
            <InputLabel id="ai-tier1-provider-label">Tier-1 Provider</InputLabel>
            <Select
              labelId="ai-tier1-provider-label"
              label="Tier-1 Provider"
              value={aiConfig.tier1Provider}
              onChange={(e) =>
                void updateAi({
                  tier1Provider: e.target.value as AiConfig['tier1Provider'],
                })
              }
            >
              <MenuItem value="disabled">Disabled</MenuItem>
              <MenuItem value="embedded-micro">Embedded Micro (On-Device)</MenuItem>
            </Select>
          </FormControl>
          <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
            Strictly on-device. Cloud providers are hard-blocked for Tier-1 data.
          </Typography>
        </Box>

        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
            <Typography variant="caption" sx={{ fontWeight: 600 }}>
              Tier-2 Provider (Metadata &amp; Policy)
            </Typography>
            <LocalityChip
              enabled={aiConfig.enabled}
              cloudActive={cloudActive}
              kind={
                aiConfig.tier2Provider === 'disabled'
                  ? 'disabled'
                  : aiConfig.tier2Provider === 'cloud-metadata'
                  ? 'cloud'
                  : 'on-device'
              }
            />
          </Box>
          <FormControl size="small" fullWidth>
            <InputLabel id="ai-tier2-provider-label">Tier-2 Provider</InputLabel>
            <Select
              labelId="ai-tier2-provider-label"
              label="Tier-2 Provider"
              value={aiConfig.tier2Provider}
              onChange={(e) =>
                void updateAi({
                  tier2Provider: e.target.value as AiConfig['tier2Provider'],
                })
              }
            >
              <MenuItem value="disabled">Disabled</MenuItem>
              <MenuItem value="local-runtime">Local Runtime (Loopback On-Device)</MenuItem>
              <MenuItem value="cloud-metadata">Cloud Metadata-Only (Opt-In)</MenuItem>
            </Select>
          </FormControl>
        </Box>
      </Box>

      <Divider sx={{ my: 0.5 }} />

      {/* Local Runtime Config */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            Local Runtime (Ollama / LM Studio / llama.cpp / OS NPU)
          </Typography>
          <Button
            size="small"
            variant="outlined"
            startIcon={detecting ? <CircularProgress size={14} /> : <SearchOutlinedIcon fontSize="small" />}
            disabled={detecting}
            onClick={handleDetectRuntimes}
            sx={{ textTransform: 'none', borderRadius: '8px' }}
          >
            {detecting ? 'Detecting...' : 'Auto-Detect'}
          </Button>
        </Box>

        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '180px 1fr' }, gap: 1.25 }}>
          <FormControl size="small" fullWidth>
            <InputLabel id="ai-local-runtime-kind-label">Runtime</InputLabel>
            <Select
              labelId="ai-local-runtime-kind-label"
              label="Runtime"
              value={aiConfig.localRuntime?.kind || 'auto'}
              onChange={(e) =>
                void updateAi({
                  localRuntime: {
                    ...aiConfig.localRuntime,
                    kind: e.target.value as LocalRuntimeKind,
                  },
                })
              }
            >
              <MenuItem value="auto">Auto-detect</MenuItem>
              <MenuItem value="ollama">Ollama</MenuItem>
              <MenuItem value="lm-studio">LM Studio</MenuItem>
              <MenuItem value="llama-cpp">llama.cpp</MenuItem>
              <MenuItem value="os-npu">OS NPU</MenuItem>
            </Select>
          </FormControl>

          <TextField
            size="small"
            fullWidth
            label="Loopback Endpoint URL (optional)"
            placeholder="http://127.0.0.1:11434"
            value={localUrlDraft}
            error={Boolean(localUrlError)}
            helperText={
              localUrlError ||
              'Strictly loopback only: 127.0.0.1, ::1, or localhost.'
            }
            onChange={(e) => setLocalUrlDraft(e.target.value)}
            onBlur={() => {
              if (!localUrlError) {
                const cleaned = localUrlDraft.trim();
                void updateAi({
                  localRuntime: {
                    ...aiConfig.localRuntime!,
                    baseUrl: cleaned || undefined,
                  },
                });
              }
            }}
          />
        </Box>

        <TextField
          size="small"
          fullWidth
          label="Local Model Name (optional)"
          placeholder="e.g., llama3.2, qwen2.5-coder"
          value={localModelDraft}
          onChange={(e) => setLocalModelDraft(e.target.value)}
          onBlur={() => {
            void updateAi({
              localRuntime: {
                ...aiConfig.localRuntime!,
                model: localModelDraft.trim() || undefined,
              },
            });
          }}
        />

        {detectError && (
          <Alert severity="error" sx={{ py: 0.5 }}>
            {detectError}
          </Alert>
        )}

        {detectedRuntimes && (
          <Box
            data-testid="detected-local-runtimes"
            sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}
          >
            {detectedRuntimes.map((rt) => (
              <Box
                key={rt.kind}
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 1,
                  px: 1.25,
                  py: 0.75,
                  borderRadius: '10px',
                  border: '1px solid var(--specular-edge, rgba(128,128,128,0.2))',
                }}
              >
                <Box sx={{ minWidth: 0 }}>
                  <Typography variant="caption" sx={{ fontWeight: 600, display: 'block' }}>
                    {rt.label}
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    {rt.endpoint}
                    {rt.available && rt.models.length > 0
                      ? ` · Models: ${rt.models.slice(0, 3).join(', ')}${rt.models.length > 3 ? '…' : ''}`
                      : ''}
                  </Typography>
                </Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                  <Chip
                    size="small"
                    color={rt.available ? 'success' : 'default'}
                    variant="outlined"
                    label={rt.available ? 'Detected' : 'Offline'}
                  />
                  {rt.available && rt.baseUrl && (
                    <Button
                      size="small"
                      sx={{ textTransform: 'none' }}
                      onClick={() => {
                        setLocalUrlDraft(rt.baseUrl);
                        if (rt.models[0]) setLocalModelDraft(rt.models[0]);
                        void updateAi({
                          tier2Provider: 'local-runtime',
                          localRuntime: {
                            kind: rt.kind,
                            baseUrl: rt.baseUrl,
                            model: rt.models[0] || localModelDraft.trim() || undefined,
                          },
                        });
                      }}
                    >
                      Use
                    </Button>
                  )}
                </Box>
              </Box>
            ))}
          </Box>
        )}
      </Box>

      <Divider sx={{ my: 0.5 }} />

      {/* Cloud Metadata-Only Config */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            Cloud Metadata-Only (Tier-2 Sanitized Opt-In)
          </Typography>
          <CloudLocalityBadge cloudActive={cloudActive} />
        </Box>

        <FormControlLabel
          control={
            <Switch
              size="small"
              checked={Boolean(aiConfig.cloudMetadata?.enabled)}
              onChange={(e) =>
                void updateAi({
                  cloudMetadata: {
                    ...aiConfig.cloudMetadata!,
                    enabled: e.target.checked,
                  },
                })
              }
              inputProps={{ 'aria-label': 'Enable Tier-2 sanitized cloud metadata AI' }}
            />
          }
          label={
            <Typography variant="body2">
              Allow scrubbed Tier-2 metadata requests to HTTPS cloud endpoint
            </Typography>
          }
        />

        <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)', mt: -0.75 }}>
          Even when enabled, each capability requires a first-use confirmation modal before any
          metadata leaves your device. Secret values are scrubbed deterministically and Tier-0/Tier-1
          data are always blocked.
        </Typography>

        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 180px' }, gap: 1.25 }}>
          <TextField
            size="small"
            fullWidth
            label="HTTPS Endpoint (OpenAI-compatible)"
            placeholder="https://api.openai.com/v1"
            value={cloudEndpointDraft}
            error={Boolean(cloudEndpointError)}
            helperText={cloudEndpointError || 'Requires https:// (http:// is rejected).'}
            onChange={(e) => setCloudEndpointDraft(e.target.value)}
            onBlur={() => {
              if (!cloudEndpointError) {
                void updateAi({
                  cloudMetadata: {
                    ...aiConfig.cloudMetadata!,
                    provider: cloudEndpointDraft.trim() || undefined,
                  },
                });
              }
            }}
          />
          <TextField
            size="small"
            fullWidth
            label="Cloud Model"
            placeholder="gpt-4o-mini"
            value={cloudModelDraft}
            onChange={(e) => setCloudModelDraft(e.target.value)}
            onBlur={() => {
              void updateAi({
                cloudMetadata: {
                  ...aiConfig.cloudMetadata!,
                  model: cloudModelDraft.trim() || undefined,
                },
              });
            }}
          />
        </Box>

        {/* Write-only encrypted API key input */}
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
              <KeyOutlinedIcon fontSize="small" color="action" />
              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                API Key (write-only, OS keychain encrypted)
              </Typography>
            </Box>
            <Chip
              size="small"
              variant="outlined"
              color={hasStoredKey ? 'success' : 'default'}
              label={hasStoredKey ? 'Configured' : 'Not configured'}
              data-testid="cloud-api-key-status"
            />
          </Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <TextField
              size="small"
              fullWidth
              type="password"
              autoComplete="off"
              placeholder={hasStoredKey ? 'Enter new key to replace stored key' : 'sk-...'}
              value={apiKeyDraft}
              disabled={keyBusy}
              onChange={(e) => setApiKeyDraft(e.target.value)}
              inputProps={{ 'aria-label': 'Cloud API key (write-only)' }}
            />
            <Button
              size="small"
              variant="contained"
              disabled={keyBusy || !apiKeyDraft.trim()}
              onClick={handleSaveApiKey}
              sx={{ textTransform: 'none', borderRadius: '8px', flexShrink: 0 }}
            >
              Save Key
            </Button>
            {hasStoredKey && (
              <Button
                size="small"
                variant="outlined"
                color="error"
                disabled={keyBusy}
                onClick={handleClearApiKey}
                sx={{ textTransform: 'none', borderRadius: '8px', flexShrink: 0 }}
              >
                Clear
              </Button>
            )}
          </Box>
          {keyFeedback && (
            <Alert severity={keyFeedback.severity} sx={{ py: 0.25 }}>
              {keyFeedback.message}
            </Alert>
          )}
        </Box>

        {/* Confirmed Capabilities with per-capability Revoke */}
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
          <Typography variant="caption" sx={{ fontWeight: 600 }}>
            Confirmed Cloud Capabilities
          </Typography>
          {confirmedCapabilities.length === 0 ? (
            <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
              None remembered yet. You will be prompted before the first cloud request per workflow.
            </Typography>
          ) : (
            <Box
              data-testid="confirmed-cloud-capabilities-list"
              sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}
            >
              {confirmedCapabilities.map((cap) => (
                <Box
                  key={cap}
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    px: 1.25,
                    py: 0.5,
                    borderRadius: '8px',
                    border: '1px solid var(--specular-edge, rgba(128,128,128,0.2))',
                  }}
                >
                  <Typography variant="body2" sx={{ fontFamily: 'var(--font-mono, monospace)', fontSize: '0.78rem' }}>
                    {cap}
                  </Typography>
                  <Button
                    size="small"
                    color="error"
                    onClick={() => void handleRevokeCapability(cap)}
                    sx={{ textTransform: 'none', py: 0.25 }}
                  >
                    Revoke
                  </Button>
                </Box>
              ))}
            </Box>
          )}
        </Box>
      </Box>
    </Box>
  );
}
