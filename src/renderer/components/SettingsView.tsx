import React, { useEffect, useRef, useState } from 'react';
import { useTheme } from '@mui/material/styles';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Divider,
  FormControlLabel,
  IconButton,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  Radio,
  RadioGroup,
  Switch,
  TextField,
  Typography,
} from '@mui/material';
import DeleteIcon from '@mui/icons-material/DeleteOutlineOutlined';
import PaletteIcon from '@mui/icons-material/PaletteOutlined';
import TuneIcon from '@mui/icons-material/TuneOutlined';
import KeyboardIcon from '@mui/icons-material/KeyboardOutlined';
import TerminalIcon from '@mui/icons-material/TerminalOutlined';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import VerifiedUserIcon from '@mui/icons-material/VerifiedUserOutlined';
import SystemUpdateAltIcon from '@mui/icons-material/SystemUpdateAltOutlined';
import CheckCircleIcon from '@mui/icons-material/CheckCircleOutlineOutlined';
import OpenInNewIcon from '@mui/icons-material/OpenInNewOutlined';
import RefreshIcon from '@mui/icons-material/RefreshOutlined';
import type {
  AppConfig,
  SeasonalEffectsMode,
  VoidDropIceServer,
  VoidDropSignalingConfig,
} from '../../main/config';
import type { ReleaseNotesInfo } from '../../main/core/types';
import { renderSafeMarkdown, isSafeHttpsUrl } from '../utils/markdownSanitizer';
import {
  DEFAULT_SIGNALING_URL,
  SignalingClient,
  SignalingHealthResult,
  normalizeSignalingUrl,
  resolveActiveSignalingConfig,
  validateIceServers,
} from '../utils/voidDropSignaling';
import SecurityPostureCard from './SecurityPostureCard';
import EmbeddedMicroSettingsCard from './EmbeddedMicroSettingsCard';
import AiIntelligenceSettingsPanel from './AiIntelligenceSettingsPanel';
import FirewallAllowlistSettingsCard from './FirewallAllowlistSettingsCard';
import { VoidLockup } from './motion';

export type SettingsCategory =
  | 'appearance'
  | 'general'
  | 'shortcuts'
  | 'gopass'
  | 'pinentry'
  | 'security'
  | 'updates';

export interface SettingsViewProps {
  config: AppConfig;
  onUpdateConfig: (updater: (prev: AppConfig) => AppConfig) => Promise<void>;
  appVersion: string;
  onCheckForUpdates: () => void;
  saveState: 'idle' | 'saving' | 'saved';
  initialCategory?: SettingsCategory;
  onUpgradeToAgePq?: () => void;
  onOpenIdentityManager?: () => void;
}

const CATEGORIES: Array<{
  id: SettingsCategory;
  label: string;
  description: string;
  icon: React.ReactElement;
}> = [
  {
    id: 'appearance',
    label: 'Appearance',
    description: 'Theme & seasonal effects',
    icon: <PaletteIcon fontSize="small" />,
  },
  {
    id: 'general',
    label: 'General & Startup',
    description: 'Sync, startup & clipboard',
    icon: <TuneIcon fontSize="small" />,
  },
  {
    id: 'shortcuts',
    label: 'Shortcuts',
    description: 'Global & Quick Access hotkeys',
    icon: <KeyboardIcon fontSize="small" />,
  },
  {
    id: 'gopass',
    label: 'gopass & Generator',
    description: 'CLI path & pwgen args',
    icon: <TerminalIcon fontSize="small" />,
  },
  {
    id: 'pinentry',
    label: 'GPG Pinentry',
    description: 'Default GPG prompt',
    icon: <ShieldIcon fontSize="small" />,
  },
  {
    id: 'security',
    label: 'Security',
    description: 'Posture audit & Void Drop',
    icon: <VerifiedUserIcon fontSize="small" />,
  },
  {
    id: 'updates',
    label: 'Updates & About',
    description: 'Version & update check',
    icon: <SystemUpdateAltIcon fontSize="small" />,
  },
];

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

export default function SettingsView({
  config,
  onUpdateConfig,
  appVersion,
  onCheckForUpdates,
  saveState,
  initialCategory = 'appearance',
  onUpgradeToAgePq,
  onOpenIdentityManager,
}: SettingsViewProps) {
  const theme = useTheme();
  const isDarkMode = theme.palette.mode === 'dark';

  const [category, setCategory] = useState<SettingsCategory>(initialCategory);
  const [recordingField, setRecordingField] = useState<string | null>(null);

  // Pinentry status state
  const [pinentryStatus, setPinentryStatus] = useState<{
    gpgAvailable: boolean;
    active: boolean;
    binaryExists: boolean;
    binaryPath: string;
    error?: string;
  } | null>(null);
  const [testingPinentry, setTestingPinentry] = useState(false);
  const [pinentryTestMsg, setPinentryTestMsg] = useState('');

  // Void Drop signaling profile state
  const signalingProfile = config.void_drop_signaling;
  const signalingMode: 'default' | 'self-hosted' =
    signalingProfile?.mode === 'self-hosted' ? 'self-hosted' : 'default';
  const [customSignalUrlDraft, setCustomSignalUrlDraft] = useState(
    signalingProfile?.custom_url || ''
  );
  const [customSignalApiKeyDraft, setCustomSignalApiKeyDraft] = useState(
    signalingProfile?.custom_api_key || ''
  );
  const [signalUrlError, setSignalUrlError] = useState<string | null>(null);
  const [newIceUrl, setNewIceUrl] = useState('');
  const [newIceUsername, setNewIceUsername] = useState('');
  const [newIceCredential, setNewIceCredential] = useState('');
  const [iceError, setIceError] = useState<string | null>(null);
  const [testingSignaling, setTestingSignaling] = useState(false);
  const [signalingTestResult, setSignalingTestResult] = useState<SignalingHealthResult | null>(null);

  // Local draft state for debounced text/number fields
  const [clipboardDelayDraft, setClipboardDelayDraft] = useState(
    String(config.application.clipboard_purge_delay_seconds)
  );
  const [executablePathDraft, setExecutablePathDraft] = useState(
    config.gopass_core.executable_path
  );
  const [pwgenArgsDraft, setPwgenArgsDraft] = useState(
    config.application.pwgen_arguments
  );

  const focusedFieldRef = useRef<string | null>(null);
  const timersRef = useRef<Record<string, ReturnType<typeof setTimeout>>>({});
  const pendingCommitsRef = useRef<Record<string, () => void>>({});
  const onUpdateConfigRef = useRef(onUpdateConfig);
  onUpdateConfigRef.current = onUpdateConfig;

  const [releaseNotes, setReleaseNotes] = useState<ReleaseNotesInfo | null>(null);
  const [releaseNotesLoading, setReleaseNotesLoading] = useState(false);

  const loadReleaseNotes = async () => {
    if (!window.gopass?.getReleaseNotes) return;
    setReleaseNotesLoading(true);
    try {
      const info = await window.gopass.getReleaseNotes(appVersion);
      setReleaseNotes(info);
    } catch (err: any) {
      const cleanVersion = (appVersion || '').replace(/^v/i, '');
      setReleaseNotes({
        ok: false,
        version: cleanVersion,
        tagName: `v${cleanVersion}`,
        url: `https://github.com/duhruh/void/releases/tag/v${cleanVersion}`,
        allReleasesUrl: 'https://github.com/duhruh/void/releases',
        error: err?.message || 'Unable to fetch release notes.',
      });
    } finally {
      setReleaseNotesLoading(false);
    }
  };

  useEffect(() => {
    if (category === 'updates' && !releaseNotes && !releaseNotesLoading && window.gopass?.getReleaseNotes) {
      void loadReleaseNotes();
    }
  }, [category]);

  // Keep draft inputs in sync with external config changes when not actively editing that field
  useEffect(() => {
    if (
      focusedFieldRef.current !== 'clipboard_purge_delay_seconds' &&
      !pendingCommitsRef.current['clipboard_purge_delay_seconds']
    ) {
      setClipboardDelayDraft(String(config.application.clipboard_purge_delay_seconds));
    }
  }, [config.application.clipboard_purge_delay_seconds]);

  useEffect(() => {
    if (
      focusedFieldRef.current !== 'executable_path' &&
      !pendingCommitsRef.current['executable_path']
    ) {
      setExecutablePathDraft(config.gopass_core.executable_path);
    }
  }, [config.gopass_core.executable_path]);

  useEffect(() => {
    if (
      focusedFieldRef.current !== 'pwgen_arguments' &&
      !pendingCommitsRef.current['pwgen_arguments']
    ) {
      setPwgenArgsDraft(config.application.pwgen_arguments);
    }
  }, [config.application.pwgen_arguments]);

  useEffect(() => {
    if (
      focusedFieldRef.current !== 'custom_signal_url' &&
      !pendingCommitsRef.current['custom_signal_url']
    ) {
      setCustomSignalUrlDraft(config.void_drop_signaling?.custom_url || '');
    }
  }, [config.void_drop_signaling?.custom_url]);

  useEffect(() => {
    if (
      focusedFieldRef.current !== 'custom_signal_api_key' &&
      !pendingCommitsRef.current['custom_signal_api_key']
    ) {
      setCustomSignalApiKeyDraft(config.void_drop_signaling?.custom_api_key || '');
    }
  }, [config.void_drop_signaling?.custom_api_key]);

  const flushField = (fieldKey: string) => {
    if (timersRef.current[fieldKey]) {
      clearTimeout(timersRef.current[fieldKey]);
      delete timersRef.current[fieldKey];
    }
    const commit = pendingCommitsRef.current[fieldKey];
    if (commit) {
      delete pendingCommitsRef.current[fieldKey];
      commit();
    }
  };

  const flushAllPending = () => {
    Object.keys(pendingCommitsRef.current).forEach((key) => flushField(key));
  };

  const scheduleFieldSave = (fieldKey: string, commit: () => void) => {
    pendingCommitsRef.current[fieldKey] = commit;
    if (timersRef.current[fieldKey]) {
      clearTimeout(timersRef.current[fieldKey]);
    }
    timersRef.current[fieldKey] = setTimeout(() => {
      flushField(fieldKey);
    }, 450);
  };

  // Flush any pending debounced writes on unmount
  useEffect(() => {
    return () => {
      flushAllPending();
    };
  }, []);

  const refreshPinentryStatus = () => {
    if (window.pinentry?.getStatus) {
      window.pinentry
        .getStatus()
        .then(setPinentryStatus)
        .catch(() => setPinentryStatus(null));
    }
  };

  // Load pinentry status on mount and when switching to the pinentry category
  useEffect(() => {
    if (category === 'pinentry') {
      refreshPinentryStatus();
    }
  }, [category]);

  useEffect(() => {
    refreshPinentryStatus();
  }, []);

  // Global key capture for shortcut recording
  useEffect(() => {
    if (!recordingField) return;

    const handleGlobalKeyDown = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();

      const keys: string[] = [];
      if (e.ctrlKey) keys.push('Control');
      if (e.altKey) keys.push('Alt');
      if (e.shiftKey) keys.push('Shift');
      if (e.metaKey) keys.push('Command');

      const key = e.key;
      const isModifierOnly = ['Control', 'Alt', 'Shift', 'Meta', 'CapsLock'].includes(key);

      if (!isModifierOnly) {
        let electronKey = key;
        if (key === ' ') {
          electronKey = 'Space';
        } else if (key === 'Escape') {
          setRecordingField(null);
          return;
        } else if (key.length === 1) {
          electronKey = key.toUpperCase();
        } else {
          electronKey = key.charAt(0).toUpperCase() + key.slice(1);
        }

        keys.push(electronKey);
        const combined = keys.join('+');
        const field = recordingField;

        onUpdateConfigRef.current((prev) => ({
          ...prev,
          application: {
            ...prev.application,
            [field]: combined,
          },
        }));
        setRecordingField(null);
      }
    };

    window.addEventListener('keydown', handleGlobalKeyDown, true);
    return () => {
      window.removeEventListener('keydown', handleGlobalKeyDown, true);
    };
  }, [recordingField]);

  const handleSelectCategory = (next: SettingsCategory) => {
    if (next !== category) {
      flushAllPending();
      setRecordingField(null);
      setCategory(next);
    }
  };

  const handleClipboardDelayChange = (raw: string) => {
    setClipboardDelayDraft(raw);
    scheduleFieldSave('clipboard_purge_delay_seconds', () => {
      const parsed = parseInt(raw, 10);
      if (!Number.isNaN(parsed) && parsed > 0) {
        onUpdateConfigRef.current((prev) => ({
          ...prev,
          application: {
            ...prev.application,
            clipboard_purge_delay_seconds: parsed,
          },
        }));
      }
    });
  };

  const handleClipboardDelayBlur = () => {
    focusedFieldRef.current = null;
    if (timersRef.current['clipboard_purge_delay_seconds']) {
      clearTimeout(timersRef.current['clipboard_purge_delay_seconds']);
      delete timersRef.current['clipboard_purge_delay_seconds'];
    }
    delete pendingCommitsRef.current['clipboard_purge_delay_seconds'];

    const parsed = parseInt(clipboardDelayDraft, 10);
    const valid = !Number.isNaN(parsed) && parsed > 0 ? parsed : 45;
    setClipboardDelayDraft(String(valid));
    if (valid !== config.application.clipboard_purge_delay_seconds) {
      onUpdateConfigRef.current((prev) => ({
        ...prev,
        application: {
          ...prev.application,
          clipboard_purge_delay_seconds: valid,
        },
      }));
    }
  };

  const handleExecutablePathChange = (val: string) => {
    setExecutablePathDraft(val);
    scheduleFieldSave('executable_path', () => {
      onUpdateConfigRef.current((prev) => ({
        ...prev,
        gopass_core: {
          ...prev.gopass_core,
          executable_path: val,
        },
      }));
    });
  };

  const handlePwgenArgsChange = (val: string) => {
    setPwgenArgsDraft(val);
    scheduleFieldSave('pwgen_arguments', () => {
      onUpdateConfigRef.current((prev) => ({
        ...prev,
        application: {
          ...prev.application,
          pwgen_arguments: val,
        },
      }));
    });
  };

  const updateSignalingProfile = (patch: Partial<VoidDropSignalingConfig>) => {
    onUpdateConfigRef.current((prev) => ({
      ...prev,
      void_drop_signaling: {
        mode: prev.void_drop_signaling?.mode === 'self-hosted' ? 'self-hosted' : 'default',
        ...prev.void_drop_signaling,
        ...patch,
      },
    }));
  };

  const handleCustomSignalUrlChange = (val: string) => {
    setCustomSignalUrlDraft(val);
    setSignalingTestResult(null);
    const trimmed = val.trim();
    if (trimmed) {
      try {
        normalizeSignalingUrl(trimmed);
        setSignalUrlError(null);
      } catch (err: any) {
        setSignalUrlError(err?.message || 'Invalid signaling URL.');
        return;
      }
    } else {
      setSignalUrlError(null);
    }
    scheduleFieldSave('custom_signal_url', () => {
      updateSignalingProfile({ custom_url: trimmed });
    });
  };

  const handleCustomSignalApiKeyChange = (val: string) => {
    setCustomSignalApiKeyDraft(val);
    setSignalingTestResult(null);
    scheduleFieldSave('custom_signal_api_key', () => {
      updateSignalingProfile({ custom_api_key: val.trim() });
    });
  };

  const configuredIceServers: VoidDropIceServer[] = config.void_drop_signaling?.ice_servers || [];

  const handleAddIceServer = () => {
    const trimmedUrl = newIceUrl.trim();
    const candidate: VoidDropIceServer = {
      urls: trimmedUrl,
      ...(newIceUsername.trim() ? { username: newIceUsername.trim() } : {}),
      ...(newIceCredential ? { credential: newIceCredential } : {}),
    };
    const validation = validateIceServers([candidate]);
    if (!validation.valid || validation.servers.length === 0) {
      setIceError(validation.errors[0] || 'Enter a valid stun:, stuns:, turn:, or turns: URL.');
      return;
    }
    setIceError(null);
    const nextServers: VoidDropIceServer[] = [...configuredIceServers, candidate];
    updateSignalingProfile({ ice_servers: nextServers });
    setNewIceUrl('');
    setNewIceUsername('');
    setNewIceCredential('');
  };

  const handleRemoveIceServer = (index: number) => {
    const nextServers = configuredIceServers.filter((_, i) => i !== index);
    updateSignalingProfile({ ice_servers: nextServers });
  };

  const handleTestSignalingConnection = async () => {
    flushField('custom_signal_url');
    flushField('custom_signal_api_key');
    setTestingSignaling(true);
    setSignalingTestResult(null);
    try {
      const effectiveConfig: AppConfig = {
        ...config,
        void_drop_signaling: {
          mode: signalingMode,
          custom_url: customSignalUrlDraft.trim(),
          custom_api_key: customSignalApiKeyDraft.trim(),
          ice_servers: configuredIceServers,
        },
      };
      const resolved = resolveActiveSignalingConfig(effectiveConfig);
      const client = new SignalingClient({
        databaseUrl: resolved.databaseUrl,
        apiKey: resolved.apiKey,
        mode: resolved.mode,
      });
      const result = await client.checkHealth();
      setSignalingTestResult(result);
    } catch (err: any) {
      setSignalingTestResult({
        ok: false,
        latencyMs: 0,
        authMode: customSignalApiKeyDraft.trim() ? 'bearer' : 'open',
        host: customSignalUrlDraft.trim() || DEFAULT_SIGNALING_URL,
        error: err,
      });
    } finally {
      setTestingSignaling(false);
    }
  };

  const handleResetShortcuts = () => {
    setRecordingField(null);
    onUpdateConfig((prev) => ({
      ...prev,
      application: {
        ...prev.application,
        global_hotkey: 'CommandOrControl+Shift+P',
        shortcut_copy_password: 'Control+C',
        shortcut_copy_username: 'Alt+U',
        shortcut_copy_totp: 'Alt+O',
        shortcut_preview_totp: 'Alt+T',
        shortcut_edit_secret: 'Alt+E',
        global_pwgen_hotkey: 'CommandOrControl+Shift+G',
        pwgen_arguments: '20',
      },
    }));
  };

  const renderShortcutField = (label: string, field: string) => {
    const isRecordingThis = recordingField === field;
    const value = (config.application as any)[field] || '';

    return (
      <Box key={field} sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
        <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
          {label}
        </Typography>
        <Box sx={{ display: 'flex', gap: 1, alignItems: 'flex-start' }}>
          <TextField
            fullWidth
            size="small"
            value={isRecordingThis ? 'Press key combination (or Esc to cancel)...' : value}
            InputProps={{ readOnly: true }}
            error={isRecordingThis}
            helperText={isRecordingThis ? 'Listening...' : ''}
          />
          <Button
            variant={isRecordingThis ? 'contained' : 'outlined'}
            color={isRecordingThis ? 'error' : 'primary'}
            onClick={() => setRecordingField(isRecordingThis ? null : field)}
            sx={{ height: '40px', minWidth: '100px', borderRadius: '8px', textTransform: 'none' }}
          >
            {isRecordingThis ? 'Stop' : 'Record'}
          </Button>
        </Box>
      </Box>
    );
  };

  const saveIndicatorText =
    saveState === 'saving'
      ? 'Saving...'
      : saveState === 'saved'
      ? 'All changes saved'
      : 'Auto-save on';

  const activeMeta = CATEGORIES.find((c) => c.id === category)!;

  return (
    <Box sx={{ display: 'flex', flex: 1, overflow: 'hidden' }}>
      {/* Left Category Navigation Sidebar */}
      <Box
        sx={{
          width: '240px',
          flexShrink: 0,
          borderRight: '1px solid var(--specular-edge)',
          display: 'flex',
          flexDirection: 'column',
          backgroundColor: 'var(--color-titlebar-bg)',
        }}
      >
        <Box sx={{ p: '16px 16px 12px 16px', display: 'flex', flexDirection: 'column', gap: 0.75 }}>
          <Typography
            variant="h6"
            sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, lineHeight: 1.2 }}
          >
            Settings
          </Typography>
          <Box
            data-testid="settings-save-status"
            sx={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 0.5,
              color:
                saveState === 'saved'
                  ? 'var(--color-success)'
                  : saveState === 'saving'
                  ? 'var(--color-primary)'
                  : 'var(--color-outline)',
              fontSize: '11px',
              fontWeight: 500,
            }}
          >
            {saveState === 'saved' && <CheckCircleIcon sx={{ fontSize: '13px' }} />}
            <span>{saveIndicatorText}</span>
          </Box>
        </Box>

        <Divider />

        <List sx={{ flex: 1, overflowY: 'auto', p: '8px' }}>
          {CATEGORIES.map((item) => {
            const isSelected = category === item.id;
            return (
              <ListItem
                key={item.id}
                onClick={() => handleSelectCategory(item.id)}
                sx={{
                  borderRadius: '100px',
                  mb: '4px',
                  px: '12px',
                  py: '8px',
                  cursor: 'pointer',
                  backgroundColor: isSelected ? 'var(--color-primary-container)' : 'transparent',
                  color: isSelected ? 'var(--color-on-primary-container)' : 'inherit',
                  transition: 'background-color var(--transition-short)',
                  '&:hover': {
                    backgroundColor: isSelected
                      ? 'var(--color-primary-container)'
                      : 'var(--glass-hover-bg)',
                  },
                }}
              >
                <ListItemIcon
                  sx={{
                    minWidth: '34px',
                    color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)',
                  }}
                >
                  {item.icon}
                </ListItemIcon>
                <ListItemText
                  primary={item.label}
                  secondary={item.description}
                  primaryTypographyProps={{
                    fontSize: '13px',
                    fontWeight: isSelected ? 600 : 500,
                  }}
                  secondaryTypographyProps={{
                    fontSize: '11px',
                    noWrap: true,
                    sx: {
                      color: isSelected
                        ? 'var(--color-on-primary-container)'
                        : 'var(--color-on-surface-variant)',
                      opacity: isSelected ? 0.85 : 0.75,
                    },
                  }}
                />
              </ListItem>
            );
          })}
        </List>
      </Box>

      {/* Right Content Pane */}
      <Box sx={{ flex: 1, overflowY: 'auto', p: 4, minWidth: 0 }}>
        <Box sx={{ maxWidth: '720px', display: 'flex', flexDirection: 'column', gap: 3 }}>
          <Box>
            <Typography variant="h5" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>
              {activeMeta.label}
            </Typography>
            <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)', mt: 0.5 }}>
              {activeMeta.description}. Changes are saved automatically.
            </Typography>
          </Box>

          {category === 'appearance' && (
            <>
              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Theme Mode
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Choose how Void adapts to light and dark color schemes.
                  </Typography>
                </Box>
                <RadioGroup
                  row
                  value={config.theme.mode}
                  onChange={(e) => {
                    const mode = e.target.value as 'system' | 'light' | 'dark';
                    onUpdateConfig((prev) => ({
                      ...prev,
                      theme: { ...prev.theme, mode },
                    }));
                  }}
                >
                  <FormControlLabel value="system" control={<Radio size="small" />} label="System Default" />
                  <FormControlLabel value="light" control={<Radio size="small" />} label="Light Mode" />
                  <FormControlLabel value="dark" control={<Radio size="small" />} label="Dark Mode" />
                </RadioGroup>
              </Box>

              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Seasonal & Holiday Effects
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Control subtle seasonal overlays shown around holidays and equinoxes.
                  </Typography>
                </Box>
                <RadioGroup
                  row
                  value={config.theme.seasonal_effects ?? 'full'}
                  onChange={(e) => {
                    const seasonal_effects = e.target.value as SeasonalEffectsMode;
                    onUpdateConfig((prev) => ({
                      ...prev,
                      theme: { ...prev.theme, seasonal_effects },
                    }));
                  }}
                >
                  <FormControlLabel value="full" control={<Radio size="small" />} label="Full" />
                  <FormControlLabel value="subtle" control={<Radio size="small" />} label="Subtle (Edges Only)" />
                  <FormControlLabel value="off" control={<Radio size="small" />} label="Off" />
                </RadioGroup>
              </Box>
            </>
          )}

          {category === 'general' && (
            <>
              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Synchronization
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Automatically sync your password store with git after edits.
                  </Typography>
                </Box>
                <FormControlLabel
                  control={
                    <Switch
                      size="small"
                      checked={config.gopass_core.auto_sync_on_write}
                      onChange={(e) => {
                        const checked = e.target.checked;
                        onUpdateConfig((prev) => ({
                          ...prev,
                          gopass_core: { ...prev.gopass_core, auto_sync_on_write: checked },
                        }));
                      }}
                    />
                  }
                  label={<Typography variant="body2">Auto Git Sync on changes (write/delete)</Typography>}
                />
              </Box>

              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Startup Behavior
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Configure how Void launches when you sign in or start the app.
                  </Typography>
                </Box>
                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                  <FormControlLabel
                    control={
                      <Switch
                        size="small"
                        checked={config.application.show_dashboard_on_startup}
                        onChange={(e) => {
                          const checked = e.target.checked;
                          onUpdateConfig((prev) => ({
                            ...prev,
                            application: { ...prev.application, show_dashboard_on_startup: checked },
                          }));
                        }}
                      />
                    }
                    label={<Typography variant="body2">Show Dashboard on application startup</Typography>}
                  />
                  <FormControlLabel
                    control={
                      <Switch
                        size="small"
                        checked={config.application.start_at_login}
                        onChange={(e) => {
                          const checked = e.target.checked;
                          onUpdateConfig((prev) => ({
                            ...prev,
                            application: { ...prev.application, start_at_login: checked },
                          }));
                        }}
                      />
                    }
                    label={<Typography variant="body2">Start Void on system startup (Login)</Typography>}
                  />
                </Box>
              </Box>

              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Clipboard
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Automatically clear copied passwords from the system clipboard after a delay.
                  </Typography>
                </Box>
                <TextField
                  fullWidth
                  size="small"
                  type="number"
                  label="Purge Clipboard delay (seconds)"
                  value={clipboardDelayDraft}
                  onFocus={() => {
                    focusedFieldRef.current = 'clipboard_purge_delay_seconds';
                  }}
                  onChange={(e) => handleClipboardDelayChange(e.target.value)}
                  onBlur={handleClipboardDelayBlur}
                  inputProps={{ min: 1 }}
                />
              </Box>
            </>
          )}

          {category === 'shortcuts' && (
            <Box sx={{ ...CARD_SX, gap: 2 }}>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 1 }}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Keyboard Shortcuts
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Click Record and press your desired key combination. Press Esc to cancel.
                  </Typography>
                </Box>
                <Button
                  size="small"
                  variant="outlined"
                  onClick={handleResetShortcuts}
                  sx={{ textTransform: 'none', borderRadius: '8px', flexShrink: 0 }}
                >
                  Reset to Defaults
                </Button>
              </Box>
              <Divider />
              {renderShortcutField('Toggle Quick Access (Global)', 'global_hotkey')}
              {renderShortcutField('Toggle Password Generator (Global)', 'global_pwgen_hotkey')}
              {renderShortcutField('Copy Password (Inside Quick Access)', 'shortcut_copy_password')}
              {renderShortcutField('Copy Username (Inside Quick Access)', 'shortcut_copy_username')}
              {renderShortcutField('Copy TOTP (Inside Quick Access)', 'shortcut_copy_totp')}
              {renderShortcutField('Preview TOTP (Inside Quick Access)', 'shortcut_preview_totp')}
              {renderShortcutField('Edit Secret (Inside Quick Access)', 'shortcut_edit_secret')}
            </Box>
          )}

          {category === 'gopass' && (
            <>
              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    gopass Core
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Specify the command name or absolute path to the gopass executable.
                  </Typography>
                </Box>
                <TextField
                  fullWidth
                  size="small"
                  label="Executable Path"
                  value={executablePathDraft}
                  onFocus={() => {
                    focusedFieldRef.current = 'executable_path';
                  }}
                  onChange={(e) => handleExecutablePathChange(e.target.value)}
                  onBlur={() => {
                    focusedFieldRef.current = null;
                    flushField('executable_path');
                  }}
                  InputProps={{
                    sx: { fontFamily: 'var(--font-mono)', fontSize: '13px' },
                  }}
                />
              </Box>

              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Password Generator
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Default arguments passed to <code>gopass pwgen</code> when generating passwords.
                  </Typography>
                </Box>
                <TextField
                  fullWidth
                  size="small"
                  label="gopass pwgen Arguments"
                  value={pwgenArgsDraft}
                  onFocus={() => {
                    focusedFieldRef.current = 'pwgen_arguments';
                  }}
                  onChange={(e) => handlePwgenArgsChange(e.target.value)}
                  onBlur={() => {
                    focusedFieldRef.current = null;
                    flushField('pwgen_arguments');
                  }}
                  InputProps={{
                    sx: { fontFamily: 'var(--font-mono)', fontSize: '13px' },
                  }}
                />
              </Box>
            </>
          )}

          {category === 'pinentry' && (
            <Box sx={CARD_SX}>
              <Box>
                <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                  GPG Pinentry
                </Typography>
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  Use Void&apos;s themed prompt whenever GPG requests your passphrase or confirmation.
                </Typography>
              </Box>

              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                <FormControlLabel
                  control={
                    <Switch
                      size="small"
                      checked={config.pinentry?.enabled !== false}
                      onChange={async (e) => {
                        const checked = e.target.checked;
                        await onUpdateConfig((prev) => ({
                          ...prev,
                          pinentry: {
                            enabled: checked,
                            launch_when_closed: prev.pinentry?.launch_when_closed !== false,
                            installed_version: prev.pinentry?.installed_version || '',
                            binary_path: prev.pinentry?.binary_path || '',
                            previous_pinentry: prev.pinentry?.previous_pinentry,
                          },
                        }));
                        refreshPinentryStatus();
                      }}
                    />
                  }
                  label={<Typography variant="body2">Use Void Pinentry as default GPG prompt</Typography>}
                />

                <Box sx={{ pl: 3 }}>
                  <FormControlLabel
                    control={
                      <Switch
                        size="small"
                        disabled={config.pinentry?.enabled === false}
                        checked={config.pinentry?.launch_when_closed !== false}
                        onChange={async (e) => {
                          const checked = e.target.checked;
                          await onUpdateConfig((prev) => ({
                            ...prev,
                            pinentry: {
                              enabled: prev.pinentry?.enabled !== false,
                              launch_when_closed: checked,
                              installed_version: prev.pinentry?.installed_version || '',
                              binary_path: prev.pinentry?.binary_path || '',
                              previous_pinentry: prev.pinentry?.previous_pinentry,
                            },
                          }));
                          refreshPinentryStatus();
                        }}
                      />
                    }
                    label={<Typography variant="body2">Auto-launch Void when closed</Typography>}
                  />
                  <Typography
                    variant="caption"
                    sx={{ display: 'block', color: 'var(--color-on-surface-variant)', pl: 4.5, mt: -0.5 }}
                  >
                    Always show the Void prompt even if Void isn&apos;t running in the tray; otherwise fall back to your previous system pinentry.
                  </Typography>
                </Box>
              </Box>

              <Divider sx={{ my: 0.5 }} />

              <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                  {!pinentryStatus
                    ? 'Status: Unknown'
                    : !pinentryStatus.gpgAvailable
                    ? 'Status: GPG not detected'
                    : pinentryStatus.active
                    ? 'Status: Active'
                    : pinentryStatus.binaryExists
                    ? 'Status: Inactive'
                    : 'Status: Not installed'}
                  {pinentryStatus?.error ? ` (${pinentryStatus.error})` : ''}
                </Typography>
                <Button
                  size="small"
                  variant="outlined"
                  disabled={testingPinentry || !pinentryStatus?.gpgAvailable}
                  onClick={async () => {
                    if (!window.pinentry?.testPrompt) return;
                    setTestingPinentry(true);
                    setPinentryTestMsg('');
                    try {
                      const res = await window.pinentry.testPrompt();
                      setPinentryTestMsg(res.ok ? 'Prompt launched.' : res.error || 'Test failed.');
                    } finally {
                      setTestingPinentry(false);
                    }
                  }}
                  sx={{ textTransform: 'none', borderRadius: '8px' }}
                >
                  {testingPinentry ? 'Testing...' : 'Test Prompt'}
                </Button>
              </Box>
              {pinentryTestMsg && (
                <Typography variant="caption" sx={{ color: 'var(--color-primary)' }}>
                  {pinentryTestMsg}
                </Typography>
              )}
            </Box>
          )}

          {category === 'security' && (
            <>
              <SecurityPostureCard
                open={true}
                onUpgradeToAgePq={onUpgradeToAgePq}
                onOpenIdentityManager={onOpenIdentityManager}
              />

              <EmbeddedMicroSettingsCard
                config={config}
                onUpdateConfig={onUpdateConfig}
                isDarkMode={isDarkMode}
              />

              <AiIntelligenceSettingsPanel
                config={config}
                onUpdateConfig={onUpdateConfig}
              />

              <FirewallAllowlistSettingsCard />

              <Box sx={CARD_SX}>
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Void Drop Security
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Control how active Void Drops are stored in memory and purged on lock or sleep.
                  </Typography>
                </Box>
                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                  <Box>
                    <FormControlLabel
                      control={
                        <Switch
                          size="small"
                          checked={Boolean(config.void_drop_security?.strict_ram_only)}
                          onChange={(e) => {
                            const checked = e.target.checked;
                            onUpdateConfig((prev) => ({
                              ...prev,
                              void_drop_security: {
                                ...prev.void_drop_security,
                                strict_ram_only: checked,
                              },
                            }));
                          }}
                        />
                      }
                      label={<Typography variant="body2">Strict RAM-only Void Drops (do not survive app restarts)</Typography>}
                    />
                    <Typography variant="caption" sx={{ display: 'block', color: 'var(--color-on-surface-variant)', pl: 4.5, mt: -0.5 }}>
                      When off, active drops are stored in OS-keychain-encrypted <code>void-drops.enc</code> (never in <code>config.json</code>) so they survive restarts.
                    </Typography>
                  </Box>
                  <Box>
                    <FormControlLabel
                      control={
                        <Switch
                          size="small"
                          checked={Boolean(config.void_drop_security?.purge_on_lock_or_suspend)}
                          onChange={(e) => {
                            const checked = e.target.checked;
                            onUpdateConfig((prev) => ({
                              ...prev,
                              void_drop_security: {
                                ...prev.void_drop_security,
                                purge_on_lock_or_suspend: checked,
                              },
                            }));
                          }}
                        />
                      }
                      label={<Typography variant="body2">Purge active Void Drops on screen lock or sleep</Typography>}
                    />
                    <Typography variant="caption" sx={{ display: 'block', color: 'var(--color-on-surface-variant)', pl: 4.5, mt: -0.5 }}>
                      When enabled, locking your screen or suspending your device immediately wipes active drops and closes tunnels.
                    </Typography>
                  </Box>
                </Box>
              </Box>

              <Box sx={CARD_SX} data-testid="void-drop-signaling-settings">
                <Box>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                    Void Drop Signaling
                  </Typography>
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Choose the default signaling service or connect to your own self-hosted relay and STUN/TURN servers.
                  </Typography>
                </Box>

                <RadioGroup
                  row
                  value={signalingMode}
                  onChange={(e) => {
                    const nextMode = e.target.value as 'default' | 'self-hosted';
                    setSignalingTestResult(null);
                    setSignalUrlError(null);
                    updateSignalingProfile({ mode: nextMode });
                  }}
                >
                  <FormControlLabel value="default" control={<Radio size="small" />} label="Default" />
                  <FormControlLabel value="self-hosted" control={<Radio size="small" />} label="Self-Hosted" />
                </RadioGroup>

                {signalingMode === 'default' ? (
                  <Typography variant="caption" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    Active endpoint:{' '}
                    <code>{config.developer?.signaling_database_url || DEFAULT_SIGNALING_URL}</code>
                  </Typography>
                ) : (
                  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
                    <TextField
                      fullWidth
                      size="small"
                      label="Custom Signaling URL"
                      placeholder="https://drop-signal.example.com or http://127.0.0.1:8787"
                      value={customSignalUrlDraft}
                      error={Boolean(signalUrlError)}
                      helperText={
                        signalUrlError ||
                        'Requires https:// for remote relays. Loopback http://localhost and http://127.0.0.1 are allowed for local VMs/sandboxes.'
                      }
                      onFocus={() => {
                        focusedFieldRef.current = 'custom_signal_url';
                      }}
                      onChange={(e) => handleCustomSignalUrlChange(e.target.value)}
                      onBlur={() => {
                        focusedFieldRef.current = null;
                        if (!signalUrlError) {
                          flushField('custom_signal_url');
                        }
                      }}
                      InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '12px' } }}
                    />
                    <TextField
                      fullWidth
                      size="small"
                      type="password"
                      label="API Key (Optional)"
                      placeholder="VOID_SIGNALING_API_KEY"
                      value={customSignalApiKeyDraft}
                      helperText="Sent via Authorization: Bearer header for REST calls and ?auth= query param for SSE."
                      onFocus={() => {
                        focusedFieldRef.current = 'custom_signal_api_key';
                      }}
                      onChange={(e) => handleCustomSignalApiKeyChange(e.target.value)}
                      onBlur={() => {
                        focusedFieldRef.current = null;
                        flushField('custom_signal_api_key');
                      }}
                      InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '12px' } }}
                    />
                  </Box>
                )}

                <Divider sx={{ my: 0.5 }} />

                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                  <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-on-surface-variant)' }}>
                    Custom STUN / TURN Servers (Optional)
                  </Typography>
                  {configuredIceServers.length > 0 && (
                    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
                      {configuredIceServers.map((srv, idx) => (
                        <Box
                          key={`${Array.isArray(srv.urls) ? srv.urls.join(',') : srv.urls}-${idx}`}
                          sx={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            gap: 1,
                            px: 1.25,
                            py: 0.75,
                            borderRadius: '8px',
                            border: '1px solid var(--color-surface-variant)',
                          }}
                        >
                          <Typography variant="caption" sx={{ fontFamily: 'var(--font-mono)', wordBreak: 'break-all' }}>
                            {Array.isArray(srv.urls) ? srv.urls.join(', ') : srv.urls}
                            {srv.username ? ` (user: ${srv.username})` : ''}
                          </Typography>
                          <IconButton
                            size="small"
                            aria-label={`Remove ICE server ${idx + 1}`}
                            onClick={() => handleRemoveIceServer(idx)}
                          >
                            <DeleteIcon fontSize="small" />
                          </IconButton>
                        </Box>
                      ))}
                    </Box>
                  )}
                  <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'flex-start' }}>
                    <TextField
                      size="small"
                      label="STUN / TURN URL"
                      placeholder="turns:turn.example.com:5349"
                      value={newIceUrl}
                      onChange={(e) => {
                        setNewIceUrl(e.target.value);
                        if (iceError) setIceError(null);
                      }}
                      sx={{ flex: '2 1 220px' }}
                      InputProps={{ sx: { fontFamily: 'var(--font-mono)', fontSize: '12px' } }}
                    />
                    <TextField
                      size="small"
                      label="Username"
                      value={newIceUsername}
                      onChange={(e) => setNewIceUsername(e.target.value)}
                      sx={{ flex: '1 1 120px' }}
                    />
                    <TextField
                      size="small"
                      type="password"
                      label="Credential"
                      value={newIceCredential}
                      onChange={(e) => setNewIceCredential(e.target.value)}
                      sx={{ flex: '1 1 120px' }}
                    />
                    <Button
                      size="small"
                      variant="outlined"
                      onClick={handleAddIceServer}
                      sx={{ height: '40px', textTransform: 'none', borderRadius: '8px' }}
                    >
                      Add Server
                    </Button>
                  </Box>
                  {iceError && (
                    <Typography variant="caption" color="error">
                      {iceError}
                    </Typography>
                  )}
                </Box>

                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, pt: 0.5 }}>
                  <Button
                    size="small"
                    variant="outlined"
                    disabled={testingSignaling || (signalingMode === 'self-hosted' && Boolean(signalUrlError))}
                    onClick={handleTestSignalingConnection}
                    sx={{ textTransform: 'none', borderRadius: '8px' }}
                  >
                    {testingSignaling ? 'Testing Connection...' : 'Test Connection'}
                  </Button>
                </Box>

                {signalingTestResult && (
                  <Alert severity={signalingTestResult.ok ? 'success' : 'error'} sx={{ py: 0.5 }}>
                    <Typography variant="caption" sx={{ fontWeight: 600, display: 'block' }}>
                      {signalingTestResult.ok
                        ? `Connected to ${signalingTestResult.host} (${signalingTestResult.latencyMs}ms)`
                        : `Connection failed: ${signalingTestResult.error?.message || 'Unable to reach signaling relay.'}`}
                    </Typography>
                    {!signalingTestResult.ok && signalingTestResult.error?.actionableHint && (
                      <Typography variant="caption" sx={{ display: 'block' }}>
                        {signalingTestResult.error.actionableHint}
                      </Typography>
                    )}
                  </Alert>
                )}
              </Box>
            </>
          )}

          {category === 'updates' && (
            <>
              <Box sx={{ ...CARD_SX, gap: 2 }}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                  <VoidLockup
                    variant="integrated"
                    animated
                    height={44}
                    isDarkMode={isDarkMode}
                    label="Void"
                  />
                  <Box>
                    <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
                      Current Version: v{appVersion}
                    </Typography>
                  </Box>
                </Box>

                <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)', lineHeight: 1.6 }}>
                  Local-first, post-quantum secrets manager and AI agent credential vault.
                </Typography>

                <Divider />

                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 2, flexWrap: 'wrap' }}>
                  <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
                    App Version & Updates
                  </Typography>
                  <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                    <Button
                      size="small"
                      variant="outlined"
                      endIcon={<OpenInNewIcon fontSize="small" />}
                      onClick={() =>
                        void window.windowControl?.openExternal('https://github.com/duhruh/void/releases')
                      }
                      sx={{ textTransform: 'none', borderRadius: '8px' }}
                    >
                      All Releases
                    </Button>
                    <Button
                      size="small"
                      variant="contained"
                      onClick={onCheckForUpdates}
                      sx={{ textTransform: 'none', borderRadius: '8px' }}
                    >
                      Check for Updates Now
                    </Button>
                  </Box>
                </Box>
              </Box>

              <Box sx={{ ...CARD_SX, gap: 1.5 }} data-testid="release-notes-card">
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, flexWrap: 'wrap' }}>
                  <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                    What&apos;s New in {releaseNotes?.tagName || `v${appVersion}`}
                  </Typography>
                  <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                    <Button
                      size="small"
                      variant="text"
                      disabled={releaseNotesLoading}
                      startIcon={releaseNotesLoading ? <CircularProgress size={14} /> : <RefreshIcon fontSize="small" />}
                      onClick={() => void loadReleaseNotes()}
                      sx={{ textTransform: 'none' }}
                    >
                      Refresh
                    </Button>
                    <Button
                      size="small"
                      variant="outlined"
                      endIcon={<OpenInNewIcon fontSize="small" />}
                      onClick={() =>
                        void window.windowControl?.openExternal(
                          releaseNotes?.url || `https://github.com/duhruh/void/releases/tag/v${appVersion.replace(/^v/i, '')}`
                        )
                      }
                      sx={{ textTransform: 'none', borderRadius: '8px' }}
                    >
                      View on GitHub
                    </Button>
                  </Box>
                </Box>

                {releaseNotesLoading && !releaseNotes ? (
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, py: 2 }}>
                    <CircularProgress size={18} />
                    <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)' }}>
                      Loading release notes…
                    </Typography>
                  </Box>
                ) : releaseNotes?.ok && releaseNotes.body ? (
                  <Box
                    data-testid="release-notes-body"
                    onClick={(e) => {
                      const anchor = (e.target as HTMLElement | null)?.closest?.('a');
                      const href = anchor?.getAttribute('href');
                      if (href && isSafeHttpsUrl(href)) {
                        e.preventDefault();
                        void window.windowControl?.openExternal(href);
                      }
                    }}
                    sx={{
                      maxHeight: 360,
                      overflowY: 'auto',
                      pr: 1,
                      fontSize: '0.84rem',
                      lineHeight: 1.6,
                      color: 'var(--color-on-surface-variant)',
                      '& h1': { fontSize: '1.05rem', fontWeight: 700, color: 'var(--color-on-surface)', mt: 0, mb: 1 },
                      '& h2, & h3': { fontSize: '0.92rem', fontWeight: 600, color: 'var(--color-on-surface)', mt: 1.75, mb: 0.75 },
                      '& p': { mt: 0, mb: 1 },
                      '& ul, & ol': { pl: 2.5, mt: 0, mb: 1 },
                      '& li': { mb: 0.5 },
                      '& code': {
                        fontFamily: 'var(--font-mono)',
                        fontSize: '0.78rem',
                        px: 0.5,
                        py: 0.15,
                        borderRadius: '4px',
                        backgroundColor: 'rgba(128, 128, 128, 0.15)',
                      },
                      '& a': { color: 'var(--color-primary)', textDecoration: 'underline', cursor: 'pointer' },
                    }}
                    dangerouslySetInnerHTML={{
                      __html: renderSafeMarkdown(releaseNotes.body, { httpsOnly: true }),
                    }}
                  />
                ) : (
                  <Alert
                    severity="info"
                    action={
                      <Button
                        size="small"
                        color="inherit"
                        onClick={() =>
                          void window.windowControl?.openExternal(
                            releaseNotes?.url || `https://github.com/duhruh/void/releases/tag/v${appVersion.replace(/^v/i, '')}`
                          )
                        }
                        sx={{ textTransform: 'none' }}
                      >
                        Open Release Notes
                      </Button>
                    }
                  >
                    <Typography variant="caption">
                      {releaseNotes?.error
                        ? `Could not load release notes inline (${releaseNotes.error}).`
                        : 'Release notes are available on GitHub.'}
                    </Typography>
                  </Alert>
                )}
              </Box>
            </>
          )}
        </Box>
      </Box>
    </Box>
  );
}
