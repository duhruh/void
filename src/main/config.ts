import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import {
  VOID_DROP_SECRET_FIELDS,
  stripDropSecrets,
  type VoidDropMetadata,
} from './voidDropStore';
import type { SshAuthMode, VaultConfig, VaultKind, VcsKind } from './core/types';
import type {
  VoidDropRecipientEncryptionMode,
  VoidDropSenderSignatureLayer,
  VoidDropSignatureAlgorithm,
} from './voidDropEnvelope';
import {
  ALL_AI_CAPABILITIES,
  DEFAULT_AI_CONFIG,
  type AiCapability,
  type AiConfig,
  type LocalRuntimeKind,
} from './core/ai/types';

export type { VoidDropMetadata, VaultConfig, AiConfig };

const VALID_AI_CAPABILITIES = new Set<AiCapability>(ALL_AI_CAPABILITIES);
const VALID_AI_TIER1_PROVIDERS = new Set<AiConfig['tier1Provider']>([
  'disabled',
  'embedded-micro',
]);
const VALID_AI_TIER2_PROVIDERS = new Set<AiConfig['tier2Provider']>([
  'disabled',
  'local-runtime',
  'cloud-metadata',
]);
const VALID_LOCAL_RUNTIME_KINDS = new Set<LocalRuntimeKind>([
  'auto',
  'ollama',
  'lm-studio',
  'llama-cpp',
  'os-npu',
]);

function sanitizeNonSecretString(value: unknown, maxLength = 256): string | undefined {
  if (typeof value !== 'string') return undefined;
  if (CONTROL_LINE_BREAK_PATTERN.test(value)) return undefined;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maxLength) return undefined;
  if (AGE_SECRET_KEY_PATTERN.test(trimmed)) return undefined;
  return trimmed;
}

/**
 * Strictly allowlists safe, non-secret AI configuration properties.
 * Strips unknown keys and forbids raw API keys, tokens, headers, or private keys in config.json.
 */
export function sanitizeAiConfig(raw: unknown): AiConfig {
  const base: AiConfig = {
    ...DEFAULT_AI_CONFIG,
    embeddedMicro: { enabled: false },
    localRuntime: { kind: 'auto' },
    cloudMetadata: { enabled: false, confirmedCapabilities: [] },
  };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return base;
  }
  const obj = raw as Record<string, unknown>;

  const enabled = typeof obj.enabled === 'boolean' ? obj.enabled : false;
  const tier1Provider =
    typeof obj.tier1Provider === 'string' &&
    VALID_AI_TIER1_PROVIDERS.has(obj.tier1Provider as AiConfig['tier1Provider'])
      ? (obj.tier1Provider as AiConfig['tier1Provider'])
      : 'disabled';
  const tier2Provider =
    typeof obj.tier2Provider === 'string' &&
    VALID_AI_TIER2_PROVIDERS.has(obj.tier2Provider as AiConfig['tier2Provider'])
      ? (obj.tier2Provider as AiConfig['tier2Provider'])
      : 'disabled';

  const rawMicro =
    obj.embeddedMicro && typeof obj.embeddedMicro === 'object' && !Array.isArray(obj.embeddedMicro)
      ? (obj.embeddedMicro as Record<string, unknown>)
      : {};
  const modelId = sanitizeNonSecretString(rawMicro.modelId, 128);
  const verifiedSha256 =
    typeof rawMicro.verifiedSha256 === 'string' && /^[0-9a-f]{64}$/i.test(rawMicro.verifiedSha256.trim())
      ? rawMicro.verifiedSha256.trim().toLowerCase()
      : undefined;

  const rawLocal =
    obj.localRuntime && typeof obj.localRuntime === 'object' && !Array.isArray(obj.localRuntime)
      ? (obj.localRuntime as Record<string, unknown>)
      : {};
  const localKind =
    typeof rawLocal.kind === 'string' &&
    VALID_LOCAL_RUNTIME_KINDS.has(rawLocal.kind as LocalRuntimeKind)
      ? (rawLocal.kind as LocalRuntimeKind)
      : 'auto';
  const baseUrl = sanitizeNonSecretString(rawLocal.baseUrl, 256);
  const localModel = sanitizeNonSecretString(rawLocal.model, 128);

  const rawCloud =
    obj.cloudMetadata && typeof obj.cloudMetadata === 'object' && !Array.isArray(obj.cloudMetadata)
      ? (obj.cloudMetadata as Record<string, unknown>)
      : {};
  const cloudProvider = sanitizeNonSecretString(rawCloud.provider, 64);
  const cloudModel = sanitizeNonSecretString(rawCloud.model, 128);
  const confirmedSet = new Set<AiCapability>();
  if (Array.isArray(rawCloud.confirmedCapabilities)) {
    for (const item of rawCloud.confirmedCapabilities) {
      if (typeof item === 'string' && VALID_AI_CAPABILITIES.has(item as AiCapability)) {
        confirmedSet.add(item as AiCapability);
      }
    }
  }

  return {
    enabled,
    tier1Provider,
    tier2Provider,
    embeddedMicro: {
      enabled: typeof rawMicro.enabled === 'boolean' ? rawMicro.enabled : false,
      ...(modelId ? { modelId } : {}),
      ...(verifiedSha256 ? { verifiedSha256 } : {}),
    },
    localRuntime: {
      kind: localKind,
      ...(baseUrl ? { baseUrl } : {}),
      ...(localModel ? { model: localModel } : {}),
    },
    cloudMetadata: {
      enabled: typeof rawCloud.enabled === 'boolean' ? rawCloud.enabled : false,
      ...(cloudProvider ? { provider: cloudProvider } : {}),
      ...(cloudModel ? { model: cloudModel } : {}),
      confirmedCapabilities: Array.from(confirmedSet),
    },
  };
}

const VALID_VAULT_KINDS = new Set<VaultKind>(['gopass', 'age-git', 'void-native']);
const VALID_VCS_KINDS = new Set<VcsKind>(['jj', 'git']);
const VALID_SSH_AUTH_MODES = new Set<SshAuthMode>(['void-managed', 'system']);
const AGE_SECRET_KEY_PATTERN = /^AGE-SECRET-KEY-/i;
const CONTROL_LINE_BREAK_PATTERN = /[\r\n\0]/;

function sanitizeRemoteUrl(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  if (CONTROL_LINE_BREAK_PATTERN.test(value)) return undefined;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 512) return undefined;
  if (AGE_SECRET_KEY_PATTERN.test(trimmed)) return undefined;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.username || parsed.password) {
        return undefined;
      }
    } catch {
      return undefined;
    }
  }
  return trimmed;
}

function sanitizeIdentityList(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const cleaned: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string') continue;
    if (CONTROL_LINE_BREAK_PATTERN.test(item)) continue;
    const trimmed = item.trim();
    if (trimmed.length === 0) continue;
    if (AGE_SECRET_KEY_PATTERN.test(trimmed)) continue;
    cleaned.push(item);
  }
  return cleaned;
}

/**
 * Strictly allowlist and sanitize persisted VaultConfig entries.
 * Strips unknown/secret keys and rejects raw AGE-SECRET-KEY-* values in identity lists.
 */
export function sanitizeVaultConfigs(vaults: unknown): VaultConfig[] {
  if (!Array.isArray(vaults)) return [];
  const result: VaultConfig[] = [];
  for (const entry of vaults) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const raw = entry as Record<string, unknown>;
    if (typeof raw.id !== 'string' || raw.id.trim().length === 0) continue;
    if (typeof raw.alias !== 'string' || raw.alias.trim().length === 0) continue;
    if (typeof raw.kind !== 'string' || !VALID_VAULT_KINDS.has(raw.kind as VaultKind)) continue;

    const clean: VaultConfig = {
      id: raw.id,
      alias: raw.alias,
      kind: raw.kind as VaultKind,
      path: typeof raw.path === 'string' ? raw.path : '',
    };

    if (typeof raw.isDefault === 'boolean') clean.isDefault = raw.isDefault;
    if (typeof raw.readOnly === 'boolean') clean.readOnly = raw.readOnly;
    if (typeof raw.vcs === 'string' && VALID_VCS_KINDS.has(raw.vcs as VcsKind)) {
      clean.vcs = raw.vcs as VcsKind;
    }
    if (typeof raw.autoSyncOnWrite === 'boolean') clean.autoSyncOnWrite = raw.autoSyncOnWrite;
    const remoteUrl = sanitizeRemoteUrl(raw.remoteUrl);
    if (remoteUrl) {
      clean.remoteUrl = remoteUrl;
    }
    if (
      typeof raw.sshAuthMode === 'string' &&
      VALID_SSH_AUTH_MODES.has(raw.sshAuthMode as SshAuthMode)
    ) {
      clean.sshAuthMode = raw.sshAuthMode as SshAuthMode;
    }
    const sshKeyPath = sanitizeNonSecretString(raw.sshKeyPath, 512);
    if (sshKeyPath) {
      clean.sshKeyPath = sshKeyPath;
    }
    if (typeof raw.legacyExecutablePath === 'string') {
      clean.legacyExecutablePath = raw.legacyExecutablePath;
    }
    if (typeof raw.legacyStoreAlias === 'string') {
      clean.legacyStoreAlias = raw.legacyStoreAlias;
    }
    const identityPaths = sanitizeIdentityList(raw.identityPaths);
    if (identityPaths && identityPaths.length > 0) {
      clean.identityPaths = identityPaths;
    }
    const pluginIdentities = sanitizeIdentityList(raw.pluginIdentities);
    if (pluginIdentities && pluginIdentities.length > 0) {
      clean.pluginIdentities = pluginIdentities;
    }
    if (typeof raw.needsRotation === 'boolean') clean.needsRotation = raw.needsRotation;

    result.push(clean);
  }
  return result;
}

export interface VoidDropRecord {
  sessionId: string;
  name: string;
  isFile: boolean;
  size: number;
  mimeType?: string;
  created: number;
  expiresAt: number;
  url?: string;
  status: 'pending' | 'connecting' | 'sending' | 'completed' | 'failed' | 'consumed';
  /** @deprecated Use opaque `fileToken` issued by main-process FileTokenStore. */
  filePath?: string;
  fileToken?: string;
  text?: string;
  gpgSign?: boolean;
  gpgEncrypt?: boolean;
  recipientKeyId?: string;
  aesKeyHex?: string;
  signature?: string;
  preparedGpgPayload?: string;
  maxAccess?: number;
  accessCount?: number;
  consumedAt?: number;
  lastError?: string;
  remoteCleaned?: boolean;
  envelopeVersion?: 3;
  recipientEncryptionMode?: VoidDropRecipientEncryptionMode;
  recipientAddress?: string;
  preparedEncryptedPayload?: string;
  signatureAlgorithm?: VoidDropSignatureAlgorithm;
  senderSignature?: VoidDropSenderSignatureLayer;
}

/**
 * Check whether any persisted Void Drop entry contains legacy secret fields.
 */
export function hasLegacyDropSecrets(drops: unknown): boolean {
  if (!Array.isArray(drops)) return false;
  return drops.some((entry) => {
    if (!entry || typeof entry !== 'object') return false;
    const record = entry as Record<string, unknown>;
    return VOID_DROP_SECRET_FIELDS.some(
      (field) => Object.prototype.hasOwnProperty.call(record, field) && record[field] !== undefined
    );
  });
}

/**
 * Strip all secret payload fields from Void Drop entries before writing to config.json.
 */
export function sanitizeVoidDropsForDisk(drops?: VoidDropRecord[]): VoidDropMetadata[] {
  if (!Array.isArray(drops)) return [];
  return drops.filter((d): d is VoidDropRecord => !!d && typeof d === 'object').map(stripDropSecrets);
}

export type SeasonalEffectsMode = 'full' | 'subtle' | 'off';

export interface VoidDropIceServer {
  urls: string | string[];
  username?: string;
  credential?: string;
}

export interface PendingMigrationTouchRestore {
  slot: 'dec';
  previousPolicy: 'on';
  downgradedAt: number;
  method?: 'ykman' | 'scdaemon';
}

export function sanitizePendingMigrationTouchRestore(
  raw: unknown
): PendingMigrationTouchRestore | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;
  if (obj.slot !== 'dec' || obj.previousPolicy !== 'on') {
    return null;
  }
  if (typeof obj.downgradedAt !== 'number' || !Number.isFinite(obj.downgradedAt)) {
    return null;
  }
  const clean: PendingMigrationTouchRestore = {
    slot: 'dec',
    previousPolicy: 'on',
    downgradedAt: obj.downgradedAt,
  };
  if (obj.method === 'ykman' || obj.method === 'scdaemon') {
    clean.method = obj.method;
  }
  return clean;
}

export interface VoidDropSignalingConfig {
  mode: 'default' | 'self-hosted';
  custom_url?: string;
  custom_api_key?: string;
  ice_servers?: VoidDropIceServer[];
}

export interface AppConfig {
  $schema?: string;
  version: string;
  application: {
    start_at_login: boolean;
    hide_on_blur: boolean;
    clipboard_purge_delay_seconds: number;
    global_hotkey: string;
    show_dashboard_on_startup: boolean;
    default_home_view?: 'briefing' | 'vault';
    shortcut_copy_password: string;
    shortcut_copy_username: string;
    shortcut_copy_totp: string;
    shortcut_preview_totp?: string;
    shortcut_edit_secret: string;
    global_pwgen_hotkey: string;
    pwgen_arguments: string;
  };
  gopass_core: {
    executable_path: string;
    auto_sync_on_write: boolean;
    default_store: string;
  };
  vaults?: VaultConfig[];
  pinentry?: {
    enabled: boolean;
    launch_when_closed: boolean;
    installed_version: string;
    binary_path: string;
    previous_pinentry?: string;
  };
  theme: {
    mode: 'system' | 'light' | 'dark';
    profile: string;
    allow_dynamic_system_accent: boolean;
    seasonal_effects?: SeasonalEffectsMode;
    custom_profile_seed: {
      light: {
        seed_color: string;
        tokens: Record<string, string>;
      };
      dark: {
        seed_color: string;
        tokens: Record<string, string>;
      };
    };
  };
  developer?: {
    enabled?: boolean;
    simulate_updates?: boolean;
    enable_screenshots?: boolean;
    preview_holiday?: string;
    signaling_database_url?: string;
    signaling_api_key?: string;
    ice_servers?: Array<{ urls: string | string[]; username?: string; credential?: string }>;
  };
  void_drops?: VoidDropRecord[];
  void_drop_security?: {
    strict_ram_only?: boolean;
    purge_on_lock_or_suspend?: boolean;
  };
  void_drop_signaling?: VoidDropSignalingConfig;
  ai?: AiConfig;
  pending_migration_touch_restore?: PendingMigrationTouchRestore | null;
}

const DEFAULT_SIGNALING_DATABASE_URL = 'https://signal.void.duhruh.dev/';
const LEGACY_SIGNALING_DATABASE_URLS = new Set([
  'https://void-52b64-default-rtdb.firebaseio.com',
  'https://void-52b64-default-rtdb.firebaseio.com/',
]);

const DEFAULT_CONFIG: AppConfig = {
  $schema: 'https://gopass.pw/schemas/desktop-config.v1.json',
  version: '1.0.0',
  application: {
    start_at_login: true,
    hide_on_blur: true,
    clipboard_purge_delay_seconds: 30,
    global_hotkey: 'CommandOrControl+Shift+P',
    show_dashboard_on_startup: true,
    default_home_view: 'briefing',
    shortcut_copy_password: 'Control+C',
    shortcut_copy_username: 'Alt+U',
    shortcut_copy_totp: 'Alt+O',
    shortcut_preview_totp: 'Alt+T',
    shortcut_edit_secret: 'Alt+E',
    global_pwgen_hotkey: 'CommandOrControl+Shift+G',
    pwgen_arguments: '20',
  },
  gopass_core: {
    executable_path: 'gopass',
    auto_sync_on_write: true,
    default_store: 'root',
  },
  pinentry: {
    enabled: true,
    launch_when_closed: true,
    installed_version: '',
    binary_path: '',
  },
  theme: {
    mode: 'system',
    profile: 'custom',
    allow_dynamic_system_accent: true,
    seasonal_effects: 'full',
    custom_profile_seed: {
      light: {
        seed_color: '#6750A4',
        tokens: {
          'md.sys.color.primary': '#6750A4',
          'md.sys.color.on-primary': '#FFFFFF',
          'md.sys.color.primary-container': '#EADDFF',
          'md.sys.color.on-primary-container': '#21005D',
          'md.sys.color.surface': '#FEF7FF',
          'md.sys.color.on-surface': '#1D1B20',
          'md.sys.color.surface-variant': '#E7E0EC',
          'md.sys.color.on-surface-variant': '#49454F',
        },
      },
      dark: {
        seed_color: '#D0BCFF',
        tokens: {
          'md.sys.color.primary': '#D0BCFF',
          'md.sys.color.on-primary': '#381E72',
          'md.sys.color.primary-container': '#4F378B',
          'md.sys.color.on-primary-container': '#EADDFF',
          'md.sys.color.surface': '#141218',
          'md.sys.color.on-surface': '#E6E1E5',
          'md.sys.color.surface-variant': '#49454F',
          'md.sys.color.on-surface-variant': '#CAC4D0',
        },
      },
    },
  },
  developer: {
    enabled: false,
    simulate_updates: false,
    enable_screenshots: false,
    preview_holiday: 'auto',
    signaling_database_url: DEFAULT_SIGNALING_DATABASE_URL,
    signaling_api_key: '',
  },
  void_drops: [],
  void_drop_security: {
    strict_ram_only: false,
    purge_on_lock_or_suspend: false,
  },
  void_drop_signaling: {
    mode: 'default',
  },
  ai: {
    ...DEFAULT_AI_CONFIG,
    embeddedMicro: { enabled: false },
    localRuntime: { kind: 'auto' },
    cloudMetadata: { enabled: false, confirmedCapabilities: [] },
  },
};

export function getConfigPath(): string {
  const platform = process.platform;
  const home = os.homedir();

  if (platform === 'darwin') {
    return path.join(home, 'Library', 'Application Support', 'Void', 'config.json');
  } else if (platform === 'win32') {
    const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
    return path.join(appData, 'Void', 'config.json');
  } else {
    // Linux and fallback
    const configHome = process.env.XDG_CONFIG_HOME || path.join(home, '.config');
    return path.join(configHome, 'Void', 'config.json');
  }
}

/**
 * Reconcile the synthesized default `gopass` vault entry against authoritative `gopass_core`
 * settings while preserving v2-managed fields (`isDefault`, `readOnly`, `path`, `vcs`, `needsRotation`, etc.).
 */
export function reconcileDefaultGopassVault(
  vaults: VaultConfig[],
  gopassCore?: AppConfig['gopass_core']
): VaultConfig[] {
  if (!gopassCore) return vaults;
  const hasDefaultGopass = vaults.some((v) => v.id === 'default' && v.kind === 'gopass');
  if (!hasDefaultGopass) return vaults;

  const storeAlias = gopassCore.default_store || 'root';
  return vaults.map((vault) => {
    if (vault.id !== 'default' || vault.kind !== 'gopass') {
      return vault;
    }
    const shouldSyncAlias = !vault.alias || vault.alias === vault.legacyStoreAlias;
    return {
      ...vault,
      ...(shouldSyncAlias ? { alias: storeAlias } : {}),
      legacyStoreAlias: storeAlias,
      legacyExecutablePath: gopassCore.executable_path,
      autoSyncOnWrite: gopassCore.auto_sync_on_write,
    };
  });
}

/**
 * Non-destructively synthesize a default v2 `vaults[]` entry from legacy `gopass_core` config
 * when `vaults` is missing or empty. Reconciles an existing `default` gopass entry with
 * `gopass_core` settings while leaving other vaults untouched.
 */
export function migrateLegacyGopassConfig(
  config: Pick<AppConfig, 'gopass_core' | 'vaults'>
): VaultConfig[] {
  if (Array.isArray(config.vaults) && config.vaults.length > 0) {
    return reconcileDefaultGopassVault(config.vaults, config.gopass_core);
  }
  const storeAlias = config.gopass_core?.default_store || 'root';
  return [
    {
      id: 'default',
      alias: storeAlias,
      kind: 'gopass',
      path: '',
      isDefault: true,
      autoSyncOnWrite: config.gopass_core?.auto_sync_on_write,
      legacyExecutablePath: config.gopass_core?.executable_path,
      legacyStoreAlias: storeAlias,
    },
  ];
}

/**
 * Load app configuration from disk
 */
export function loadConfig(configFilePath?: string): AppConfig {
  const filePath = configFilePath || getConfigPath();
  try {
    if (fs.existsSync(filePath)) {
      const data = fs.readFileSync(filePath, 'utf-8');
      const loaded = JSON.parse(data);
      const hadLegacyDropSecrets = hasLegacyDropSecrets(loaded.void_drops);
      const gopassCore = { ...DEFAULT_CONFIG.gopass_core, ...(loaded.gopass_core || {}) };
      const rawHomeView = loaded.application?.default_home_view;
      const defaultHomeView: 'briefing' | 'vault' =
        rawHomeView === 'vault' ? 'vault' : 'briefing';
      const mergedDeveloper = {
        ...DEFAULT_CONFIG.developer,
        ...(loaded.developer || {}),
        preview_holiday: 'auto',
      };
      if (
        typeof mergedDeveloper.signaling_database_url === 'string' &&
        LEGACY_SIGNALING_DATABASE_URLS.has(mergedDeveloper.signaling_database_url.trim())
      ) {
        mergedDeveloper.signaling_database_url = DEFAULT_SIGNALING_DATABASE_URL;
      }
      // Merge with defaults to ensure missing properties are filled
      const config: AppConfig = {
        ...DEFAULT_CONFIG,
        ...loaded,
        application: {
          ...DEFAULT_CONFIG.application,
          ...(loaded.application || {}),
          default_home_view: defaultHomeView,
        },
        gopass_core: gopassCore,
        vaults: migrateLegacyGopassConfig({
          gopass_core: gopassCore,
          vaults: sanitizeVaultConfigs(loaded.vaults),
        }),
        pinentry: { ...DEFAULT_CONFIG.pinentry!, ...(loaded.pinentry || {}) },
        theme: {
          ...DEFAULT_CONFIG.theme,
          ...(loaded.theme || {}),
          custom_profile_seed: {
            light: { ...DEFAULT_CONFIG.theme.custom_profile_seed.light, ...(loaded.theme?.custom_profile_seed?.light || {}) },
            dark: { ...DEFAULT_CONFIG.theme.custom_profile_seed.dark, ...(loaded.theme?.custom_profile_seed?.dark || {}) },
          },
        },
        developer: mergedDeveloper,
        void_drops: sanitizeVoidDropsForDisk(loaded.void_drops),
        void_drop_security: {
          ...DEFAULT_CONFIG.void_drop_security,
          ...(loaded.void_drop_security || {}),
        },
        void_drop_signaling: {
          mode:
            loaded.void_drop_signaling?.mode === 'self-hosted' ? 'self-hosted' : 'default',
          ...(typeof loaded.void_drop_signaling?.custom_url === 'string'
            ? { custom_url: loaded.void_drop_signaling.custom_url }
            : {}),
          ...(typeof loaded.void_drop_signaling?.custom_api_key === 'string'
            ? { custom_api_key: loaded.void_drop_signaling.custom_api_key }
            : {}),
          ...(Array.isArray(loaded.void_drop_signaling?.ice_servers)
            ? { ice_servers: loaded.void_drop_signaling.ice_servers }
            : {}),
        },
        ai: sanitizeAiConfig(loaded.ai),
        ...(loaded.pending_migration_touch_restore !== undefined
          ? {
              pending_migration_touch_restore: sanitizePendingMigrationTouchRestore(
                loaded.pending_migration_touch_restore
              ),
            }
          : {}),
      };

      // Immediately scrub legacy plaintext Void Drop secrets from disk on startup
      if (hadLegacyDropSecrets) {
        try {
          saveConfig(config, filePath);
        } catch (scrubErr) {
          console.error('Failed to scrub legacy Void Drop secrets from config:', scrubErr);
        }
      }

      return config;
    }
  } catch (err) {
    console.error('Error loading config, using default:', err);
  }
  return {
    ...DEFAULT_CONFIG,
    vaults: migrateLegacyGopassConfig({ gopass_core: DEFAULT_CONFIG.gopass_core }),
  };
}

/**
 * Save configuration atomically to disk
 */
export function saveConfig(config: AppConfig, configFilePath?: string): void {
  const filePath = configFilePath || getConfigPath();
  const dir = path.dirname(filePath);

  try {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    const tempFile = `${filePath}.tmp`;
    const configToPersist: AppConfig = {
      ...config,
      application: {
        ...config.application,
        default_home_view:
          config.application?.default_home_view === 'vault' ? 'vault' : 'briefing',
      },
      ...(config.developer
        ? {
            developer: {
              ...config.developer,
              preview_holiday: 'auto',
            },
          }
        : {}),
      ...(config.vaults !== undefined
        ? { vaults: sanitizeVaultConfigs(config.vaults) }
        : {}),
      ...(config.ai !== undefined
        ? { ai: sanitizeAiConfig(config.ai) }
        : {}),
      ...(config.pending_migration_touch_restore !== undefined
        ? {
            pending_migration_touch_restore: sanitizePendingMigrationTouchRestore(
              config.pending_migration_touch_restore
            ),
          }
        : {}),
      void_drops: sanitizeVoidDropsForDisk(config.void_drops),
    };
    fs.writeFileSync(tempFile, JSON.stringify(configToPersist, null, 2), 'utf-8');
    fs.renameSync(tempFile, filePath);
  } catch (err) {
    console.error('Failed to save config atomically:', err);
    throw err;
  }
}
