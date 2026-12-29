import React, { useEffect, useState, useMemo } from 'react';
import { useTheme } from '@mui/material/styles';
import {
  Alert,
  Box,
  Typography,
  TextField,
  Button,
  IconButton,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  Divider,
  Paper,
  InputAdornment,
  Slider,
  FormControlLabel,
  Switch,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  Tooltip,
  Menu,
  MenuItem,
  CircularProgress,
} from '@mui/material';
import FolderIcon from '@mui/icons-material/FolderOutlined';
import OpenFolderIcon from '@mui/icons-material/FolderOpenOutlined';
import KeyIcon from '@mui/icons-material/VpnKeyOutlined';
import SearchIcon from '@mui/icons-material/SearchOutlined';
import AddIcon from '@mui/icons-material/AddOutlined';
import DeleteIcon from '@mui/icons-material/DeleteOutlineOutlined';
import CopyIcon from '@mui/icons-material/ContentCopyOutlined';
import EyeIcon from '@mui/icons-material/VisibilityOutlined';
import EyeOffIcon from '@mui/icons-material/VisibilityOffOutlined';
import SyncIcon from '@mui/icons-material/SyncOutlined';
import SettingsIcon from '@mui/icons-material/SettingsOutlined';
import CodeIcon from '@mui/icons-material/CodeOutlined';
import TuneIcon from '@mui/icons-material/TuneOutlined';
import ShieldIcon from '@mui/icons-material/ShieldOutlined';
import PeopleIcon from '@mui/icons-material/PeopleOutlineOutlined';
import AttachFileIcon from '@mui/icons-material/AttachFileOutlined';
import HistoryIcon from '@mui/icons-material/HistoryOutlined';
import GenerateIcon from '@mui/icons-material/AutorenewOutlined';
import DriveFileMoveIcon from '@mui/icons-material/DriveFileMoveOutlined';
import CallMergeIcon from '@mui/icons-material/CallMergeOutlined';
import DriveFileRenameOutlineIcon from '@mui/icons-material/DriveFileRenameOutlineOutlined';
import CloseIcon from '@mui/icons-material/CloseOutlined';
import UnfoldLessIcon from '@mui/icons-material/UnfoldLessOutlined';
import UnfoldMoreIcon from '@mui/icons-material/UnfoldMoreOutlined';
import CleaningServicesIcon from '@mui/icons-material/CleaningServicesOutlined';
import HealthAndSafetyIcon from '@mui/icons-material/HealthAndSafetyOutlined';
import HubIcon from '@mui/icons-material/HubOutlined';
import TouchAppIcon from '@mui/icons-material/TouchAppOutlined';

import { AppConfig } from '../../main/config';
import { SecretData, type MergeSecretPayload, type MergeSecretResult } from '../../main/gopass';
import MoveSecretDialog, { MoveDialogMode, MoveDialogConfirmMeta } from './MoveSecretDialog';
import MergeSecretDialog from './MergeSecretDialog';
import {
  extractAllDirectories,
  filterVisibleFolders,
  getAncestorFolders,
  getParentFolders,
  normalizeSecretPath,
  planSecretsMoveToDirectory,
  resolveFullFolderPath,
  toRelativeFolderPath,
  validateSecretPath,
} from '../utils/secretPaths';
import type { UpdateStatus } from '../../main/updater';
import VoidDrop, { type VoidDropPrefillRequest } from './VoidDrop';
import TotpCard from './TotpCard';
import TotpMigrationDialog from './TotpMigrationDialog';
import { recordKnownTotpPath } from '../utils/totpPathCache';
import QrCodeIcon from '@mui/icons-material/QrCode2Outlined';
import { generateAesKeyHex, generateSecureId } from '../utils/voidDropCrypto';
import { detectFileMimeType } from '../utils/mimeType';
import { buildVoidDropUrl, resolveActiveSignalingConfig } from '../utils/voidDropSignaling';
import { VoidLockup, VoidSingularity } from './motion';
import SettingsView from './SettingsView';
import DeveloperView, { type DeveloperCategory } from './DeveloperView';
import AuditLogView from './AuditLogView';
import BrokerPolicyEditor from './BrokerPolicyEditor';
import DocQaDrawer, { type DocQaSelectableEntry } from './DocQaDrawer';
import AutoAwesomeIcon from '@mui/icons-material/AutoAwesomeOutlined';
import SecurityBriefingHome from './SecurityBriefingHome';
import IntegrationsView from './IntegrationsView';
import RepoOnboardingWizard from './RepoOnboardingWizard';
import DashboardSingularityFooter, {
  type BinaryVaultImportRequest,
  type DashboardSingularityFooterHandle,
  type VoidDropStartRequest,
} from './DashboardSingularityFooter';
import VaultManagerDialog, { getVaultKindBadge } from './VaultManagerDialog';
import MigrationWizardModal from './MigrationWizardModal';
import VaultCleanupModal from './VaultCleanupModal';
import SecurityWorkflowsModal from './SecurityWorkflowsModal';
import type { MoveOperation, VaultDescriptor } from '../../main/core/types';
import Chip from '@mui/material/Chip';
import SeasonalOverlay from '../seasonal/SeasonalOverlay';
import { SEASONAL_EVENTS_BY_ID, isHolidayId } from '../seasonal/seasonalSchedule';
import { renderSafeMarkdown, isSafeExternalUrl } from '../utils/markdownSanitizer';
import { resolveAmbientState } from '../utils/ambientState';
import { Document, Page, pdfjs } from 'react-pdf';
import ChevronLeftIcon from '@mui/icons-material/ChevronLeftOutlined';
import ChevronRightIcon from '@mui/icons-material/ChevronRightOutlined';
import RemoveIcon from '@mui/icons-material/RemoveOutlined';

// Configure react-pdf worker
import pdfWorkerRaw from 'pdfjs-dist/build/pdf.worker.min.mjs?raw';

if (typeof window !== 'undefined') {
  try {
    if (typeof URL.createObjectURL === 'function') {
      const blob = new Blob([pdfWorkerRaw], { type: 'application/javascript' });
      pdfjs.GlobalWorkerOptions.workerSrc = URL.createObjectURL(blob);
    } else {
      pdfjs.GlobalWorkerOptions.workerSrc = new URL(
        'pdfjs-dist/build/pdf.worker.min.mjs',
        import.meta.url
      ).toString();
    }
  } catch (e) {
    console.error('Failed to create worker blob URL, falling back to URL:', e);
    pdfjs.GlobalWorkerOptions.workerSrc = new URL(
      'pdfjs-dist/build/pdf.worker.min.mjs',
      import.meta.url
    ).toString();
  }
}

interface DashboardProps {
  config: AppConfig;
  setConfig: React.Dispatch<React.SetStateAction<AppConfig | null>>;
}

export default function Dashboard({ config, setConfig }: DashboardProps) {
  const theme = useTheme();
  const [secrets, setSecrets] = useState<string[]>([]);
  const [folderQuery, setFolderQuery] = useState('');
  const [secretQuery, setSecretQuery] = useState('');
  const [selectedFolder, setSelectedFolder] = useState<string | null>(null);
  const COLLAPSED_FOLDERS_STORAGE_KEY = 'void-collapsed-folders';
  const [collapsedByStore, setCollapsedByStore] = useState<Record<string, string[]>>(() => {
    try {
      const raw = localStorage.getItem('void-collapsed-folders');
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return parsed as Record<string, string[]>;
        }
      }
    } catch {
      // Ignore storage read errors
    }
    return {};
  });
  const dragExpandTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const dragExpandFolderRef = React.useRef<string | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(COLLAPSED_FOLDERS_STORAGE_KEY, JSON.stringify(collapsedByStore));
    } catch {
      // Ignore storage write errors
    }
  }, [collapsedByStore]);

  const clearDragExpandTimer = () => {
    if (dragExpandTimerRef.current) {
      clearTimeout(dragExpandTimerRef.current);
      dragExpandTimerRef.current = null;
    }
    dragExpandFolderRef.current = null;
  };

  useEffect(() => {
    return () => {
      clearDragExpandTimer();
    };
  }, []);

  // Mounts/Stores State
  const [mounts, setMounts] = useState<Array<{ alias: string; path: string; isRoot: boolean }>>([]);
  const [vaults, setVaults] = useState<VaultDescriptor[]>([]);
  const [dataSourceVault, setDataSourceVault] = useState<VaultDescriptor | null>(null);
  const [secretIdByPath, setSecretIdByPath] = useState<Record<string, string>>({});
  const [entryTypeByPath, setEntryTypeByPath] = useState<Record<string, string>>({});
  const [vaultIndexState, setVaultIndexState] = useState<'idle' | 'locked' | 'unlocking' | 'error'>('idle');
  const [vaultIndexError, setVaultIndexError] = useState<string | null>(null);
  const vaultsRef = React.useRef<VaultDescriptor[]>([]);
  vaultsRef.current = vaults;
  const entryTypeByPathRef = React.useRef<Record<string, string>>({});
  entryTypeByPathRef.current = entryTypeByPath;
  const [selectedStore, setSelectedStore] = useState<string>('all');
  const [manageMountsOpen, setManageMountsOpen] = useState(false);
  const [vaultManagerInitialTab, setVaultManagerInitialTab] = useState(0);
  const [migrationWizardOpen, setMigrationWizardOpen] = useState(false);
  const [migrationSourceVaultId, setMigrationSourceVaultId] = useState<string | undefined>(undefined);
  const [pendingRestoreBusy, setPendingRestoreBusy] = useState(false);
  const [pendingRestoreAdminPin, setPendingRestoreAdminPin] = useState('');
  const [pendingRestoreError, setPendingRestoreError] = useState('');
  const [docQaOpen, setDocQaOpen] = useState(false);
  const [docQaEntryId, setDocQaEntryId] = useState<string | null>(null);
  const [docQaVaultIdOverride, setDocQaVaultIdOverride] = useState<string | null>(null);
  const dataSourceVaultRef = React.useRef<VaultDescriptor | null>(dataSourceVault);
  dataSourceVaultRef.current = dataSourceVault;
  const secretIdByPathRef = React.useRef<Record<string, string>>(secretIdByPath);
  secretIdByPathRef.current = secretIdByPath;
  const [vaultCleanupOpen, setVaultCleanupOpen] = useState(false);
  const [securityWorkflowsOpen, setSecurityWorkflowsOpen] = useState(false);
  const [repoOnboardingOpen, setRepoOnboardingOpen] = useState(false);
  const [repoOnboardingInitialDir, setRepoOnboardingInitialDir] = useState<string | undefined>(undefined);
  const singularityFooterRef = React.useRef<DashboardSingularityFooterHandle | null>(null);

  // Binary/File State
  const [binaryBase64, setBinaryBase64] = useState<string | null>(null);
  const [binaryLoading, setBinaryLoading] = useState(false);
  const [binaryError, setBinaryError] = useState<string | null>(null);
  const [binaryRetryTick, setBinaryRetryTick] = useState(0);
  const binaryLoadedPathRef = React.useRef<string | null>(null);
  const [dragOver, setDragOver] = useState(false);
  const [pendingImportFile, setPendingImportFile] = useState<{ path: string; name: string; size: number; type: string; fileToken?: string } | null>(null);

  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const notesRef = React.useRef<HTMLTextAreaElement | null>(null);
  
  // Active Secret State
  const [selectedSecretPath, setSelectedSecretPath] = useState<string | null>(null);
  const [activeSecret, setActiveSecret] = useState<SecretData>({
    password: '',
    metadata: {},
    rawBody: '',
  });
  const [secretLoadState, setSecretLoadState] = useState<'idle' | 'loading' | 'loaded' | 'error'>('idle');
  const [secretLoadError, setSecretLoadError] = useState<string | null>(null);
  const [secretWaitingForTouch, setSecretWaitingForTouch] = useState(false);
  const selectSecretSeqRef = React.useRef(0);
  const secretTouchTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [isEditing, setIsEditing] = useState(false);
  const [isCreatingNew, setIsCreatingNew] = useState(false);
  const [newSecretPath, setNewSecretPath] = useState('');
  const [editedSecretPath, setEditedSecretPath] = useState('');
  const initialEditSecretRef = React.useRef<SecretData | null>(null);

  const cancelPendingSecretLoad = React.useCallback((options?: { clearSelection?: boolean }) => {
    selectSecretSeqRef.current += 1;
    if (secretTouchTimerRef.current) {
      clearTimeout(secretTouchTimerRef.current);
      secretTouchTimerRef.current = null;
    }
    setSecretWaitingForTouch(false);
    setSecretLoadError(null);
    setSecretLoadState('idle');
    if (options?.clearSelection) {
      setSelectedSecretPath(null);
      setActiveSecret({ password: '', metadata: {}, rawBody: '', totpUri: undefined });
      setBinaryBase64(null);
    }
    void window.vault?.cancelPendingGet?.();
  }, []);

  useEffect(() => {
    return () => {
      if (secretTouchTimerRef.current) {
        clearTimeout(secretTouchTimerRef.current);
        secretTouchTimerRef.current = null;
      }
    };
  }, []);

  // Move / Rename / Merge / Multi-select / Drag-and-drop State
  const [moveDialogMode, setMoveDialogMode] = useState<MoveDialogMode | null>(null);
  const [mergeDialogInitial, setMergeDialogInitial] = useState<{
    dest: string | null;
    source?: string | null;
  } | null>(null);
  const [isMoving, setIsMoving] = useState(false);
  const [selectedSecretPaths, setSelectedSecretPaths] = useState<Set<string>>(new Set());
  const [lastClickedSecret, setLastClickedSecret] = useState<string | null>(null);
  const [draggedSecrets, setDraggedSecrets] = useState<string[]>([]);
  const [dropTargetFolder, setDropTargetFolder] = useState<string | null>(null);
  const [secretContextMenu, setSecretContextMenu] = useState<{
    mouseX: number;
    mouseY: number;
    secretPath: string;
  } | null>(null);
  const [folderContextMenu, setFolderContextMenu] = useState<{
    mouseX: number;
    mouseY: number;
    folderKey: string;
    fullFolderPath: string;
  } | null>(null);

  const SECRET_DRAG_MIME = 'application/x-void-secret-path';
  const isReadOnlyVault = Boolean(dataSourceVault?.readOnly);
  const isEditingRef = React.useRef(isEditing);
  const isCreatingNewRef = React.useRef(isCreatingNew);

  useEffect(() => {
    isEditingRef.current = isEditing;
  }, [isEditing]);

  useEffect(() => {
    isCreatingNewRef.current = isCreatingNew;
  }, [isCreatingNew]);

  // Sync / App state
  const [syncStatus, setSyncStatus] = useState<'clean' | 'syncing' | 'error'>('clean');
  const [syncError, setSyncError] = useState('');
  const [activeTab, setActiveTab] = useState<
    'briefing' | 'vault' | 'drop' | 'integrations' | 'audit' | 'settings' | 'developer'
  >(() => (config.application?.default_home_view === 'vault' ? 'vault' : 'briefing'));
  const [totpMigrationOpen, setTotpMigrationOpen] = useState(false);
  const [voidDropPrefill, setVoidDropPrefill] = useState<VoidDropPrefillRequest | null>(null);
  const [developerCategory, setDeveloperCategory] = useState<DeveloperCategory>('debug');
  const [seasonalIdleOverride, setSeasonalIdleOverride] = useState<number | null>(null);
  const [settingsSaveState, setSettingsSaveState] = useState<'idle' | 'saving' | 'saved'>('idle');

  const configRef = React.useRef<AppConfig>(config);
  configRef.current = config;
  const configSaveQueueRef = React.useRef<Promise<void>>(Promise.resolve());
  const savedIndicatorTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (savedIndicatorTimerRef.current) {
        clearTimeout(savedIndicatorTimerRef.current);
      }
    };
  }, []);

  // Custom Menu Bar States
  const [fileMenuAnchor, setFileMenuAnchor] = useState<null | HTMLElement>(null);
  const [editMenuAnchor, setEditMenuAnchor] = useState<null | HTMLElement>(null);
  const [helpMenuAnchor, setHelpMenuAnchor] = useState<null | HTMLElement>(null);
  const [aboutOpen, setAboutOpen] = useState(false);

  // Custom themed AlertDialog state
  const [appAlertDialog, setAppAlertDialog] = useState<{
    open: boolean;
    title: string;
    message: string;
    severity: 'info' | 'error' | 'success' | 'warning';
    showConfirm?: boolean;
    onConfirm?: () => void;
    onCancel?: () => void;
  } | null>(null);

  const showAppAlert = (title: string, message: string, severity: 'info' | 'error' | 'success' | 'warning' = 'info') => {
    setAppAlertDialog({ open: true, title, message, severity });
  };

  const showAppConfirm = (title: string, message: string, onConfirm: () => void, onCancel?: () => void) => {
    setAppAlertDialog({
      open: true,
      title,
      message,
      severity: 'warning',
      showConfirm: true,
      onConfirm,
      onCancel
    });
  };

  // Update State
  const [updateInfo, setUpdateInfo] = useState<{
    updateAvailable: boolean;
    version?: string;
    phase?: UpdateStatus['phase'];
  } | null>(null);
  const [appVersion, setAppVersion] = useState<string>('1.0.0');
  const [updateDialogOpen, setUpdateDialogOpen] = useState(false);
  const [downloadProgress, setDownloadProgress] = useState<number | null>(null);
  const [isUpdating, setIsUpdating] = useState(false);
  const [updatePhase, setUpdatePhase] = useState<UpdateStatus['phase']>('idle');
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [updateMessage, setUpdateMessage] = useState<string>('');
  const isDarkTheme = theme.palette.mode === 'dark';
  const isPatchingUpdate = updatePhase === 'downloading' && /patch|verif/i.test(updateMessage);

  const applyUpdateStatusSnapshot = (status: UpdateStatus) => {
    setUpdatePhase(status.phase);
    setUpdateMessage(status.message || '');
    if (status.error) {
      setUpdateError(status.error);
    } else if (status.phase !== 'error') {
      setUpdateError(null);
    }
    if (typeof status.progress === 'number') {
      setDownloadProgress(status.progress);
    }
    if (status.phase === 'available' || status.phase === 'downloading' || status.phase === 'ready' || status.phase === 'installing') {
      setUpdateInfo({
        updateAvailable: true,
        version: status.targetVersion,
        phase: status.phase,
      });
      setIsUpdating(status.phase === 'downloading' || status.phase === 'installing');
    } else if (status.phase === 'up-to-date') {
      setUpdateInfo({ updateAvailable: false, phase: 'up-to-date' });
      setIsUpdating(false);
    } else if (status.phase === 'error') {
      setIsUpdating(false);
    }
  };

  const handleCheckForUpdates = async (isManual = false) => {
    if (window.gopass) {
      try {
        const result = await window.gopass.checkForUpdates();
        if (result.status) {
          applyUpdateStatusSnapshot(result.status);
        }
        if (result.updateAvailable) {
          setUpdateInfo({
            updateAvailable: true,
            version: result.version,
            phase: result.status?.phase || 'available',
          });
          if (isManual) {
            setUpdateDialogOpen(true);
          }
        } else {
          setUpdateInfo({ updateAvailable: false, phase: result.status?.phase || 'up-to-date' });
          if (isManual) {
            if (result.error) {
              showAppAlert("Update Check Error", `Error checking for updates: ${result.error}`, "error");
            } else {
              showAppAlert("Up to Date", `Void is up to date!\n\nVersion v${appVersion} is currently the latest version.`, "success");
            }
          }
        }
      } catch (err: any) {
        console.error('Failed to check for updates:', err);
        if (isManual) {
          showAppAlert("Update Check Error", `Failed to check for updates: ${err.message || String(err)}`, "error");
        }
      }
    }
  };

  const handleStartDownloadUpdate = async () => {
    if (!window.gopass) return;
    setIsUpdating(true);
    setUpdateError(null);
    setDownloadProgress(0);
    setUpdatePhase('downloading');
    setUpdateMessage('Downloading update...');
    try {
      if (window.gopass.downloadUpdate) {
        const result = await window.gopass.downloadUpdate();
        applyUpdateStatusSnapshot(result);
        if (result.phase === 'error') {
          showAppAlert("Download Failed", `Update download failed: ${result.error || result.message}`, "error");
        }
      } else {
        await window.gopass.installUpdate();
      }
    } catch (err: any) {
      console.error('Update download failed:', err);
      showAppAlert("Download Failed", `Update download failed: ${err.message || String(err)}`, "error");
      setIsUpdating(false);
      setDownloadProgress(null);
      setUpdatePhase('error');
    }
  };

  const handleApplyUpdateNow = async () => {
    if (!window.gopass) return;
    setIsUpdating(true);
    setUpdatePhase('installing');
    try {
      if (window.gopass.applyUpdate) {
        await window.gopass.applyUpdate();
      } else {
        await window.gopass.installUpdate();
      }
    } catch (err: any) {
      console.error('Update installation failed:', err);
      showAppAlert("Installation Failed", `Update installation failed: ${err.message || String(err)}`, "error");
      setIsUpdating(false);
      setUpdatePhase('ready');
    }
  };

  // Developer Mode click logic (refs avoid re-rendering Dashboard on every click)
  const logoClicksRef = React.useRef(0);
  const lastLogoClickTimeRef = React.useRef(0);
  const [toast, setToast] = useState<{ open: boolean; message: string } | null>(null);

  const showToast = (message: string) => {
    setToast({ open: true, message });
    setTimeout(() => {
      setToast(prev => prev && prev.message === message ? null : prev);
    }, 3000);
  };

  const handleUpdateConfig = React.useCallback(
    (updater: (prev: AppConfig) => AppConfig) => {
      const nextConfig = updater(configRef.current);
      configRef.current = nextConfig;
      setConfig(nextConfig);
      setSettingsSaveState('saving');
      if (savedIndicatorTimerRef.current) {
        clearTimeout(savedIndicatorTimerRef.current);
        savedIndicatorTimerRef.current = null;
      }

      const savePromise = configSaveQueueRef.current
        .catch(() => {})
        .then(async () => {
          if (window.config?.saveConfig) {
            await window.config.saveConfig(nextConfig);
          }
        })
        .then(() => {
          setSettingsSaveState('saved');
          if (savedIndicatorTimerRef.current) {
            clearTimeout(savedIndicatorTimerRef.current);
          }
          savedIndicatorTimerRef.current = setTimeout(() => {
            setSettingsSaveState('idle');
            savedIndicatorTimerRef.current = null;
          }, 2000);
        })
        .catch((err) => {
          console.error('Failed to auto-save config:', err);
          setSettingsSaveState('idle');
        });

      configSaveQueueRef.current = savePromise;
      return savePromise;
    },
    [setConfig]
  );

  const handleSelectHomeView = (view: 'briefing' | 'vault', options?: { selectPath?: string }) => {
    setActiveTab(view);
    if (options?.selectPath) {
      void selectSecret(options.selectPath);
    }
    void handleUpdateConfig((prev) => ({
      ...prev,
      application: {
        ...prev.application,
        default_home_view: view,
      },
    }));
  };

  // Guard: leave Developer tab if Developer Mode is turned off externally
  useEffect(() => {
    if (!config.developer?.enabled && activeTab === 'developer') {
      setActiveTab('vault');
      setSeasonalIdleOverride(null);
    }
  }, [config.developer?.enabled, activeTab]);

  const handleDisableDeveloperMode = async () => {
    await handleUpdateConfig((prev) => ({
      ...prev,
      developer: {
        ...prev.developer,
        enabled: false,
        simulate_updates: false,
        enable_screenshots: false,
        preview_holiday: 'auto',
      },
    }));
    setUpdateInfo({ updateAvailable: false });
    setSeasonalIdleOverride(null);
    setActiveTab('vault');
    showToast('Developer Mode Disabled.');
  };

  const handleLogoClick = async () => {
    const now = Date.now();
    let clicks = 1;
    if (now - lastLogoClickTimeRef.current < 1000) {
      clicks = logoClicksRef.current + 1;
    }
    logoClicksRef.current = clicks;
    lastLogoClickTimeRef.current = now;

    if (clicks >= 10) {
      logoClicksRef.current = 0;
      const isEnabled = !configRef.current.developer?.enabled;
      await handleUpdateConfig((prev) => ({
        ...prev,
        developer: {
          ...prev.developer,
          enabled: isEnabled,
          simulate_updates: isEnabled ? (prev.developer?.simulate_updates ?? false) : false,
          enable_screenshots: isEnabled ? (prev.developer?.enable_screenshots ?? false) : false,
          preview_holiday: isEnabled ? (prev.developer?.preview_holiday ?? 'auto') : 'auto',
        },
      }));

      if (!isEnabled) {
        setUpdateInfo({ updateAvailable: false });
        setSeasonalIdleOverride(null);
        if (activeTab === 'developer') {
          setActiveTab('vault');
        }
      }

      showToast(isEnabled 
        ? "Developer Mode Enabled! Developer options unlocked." 
        : "Developer Mode Disabled."
      );
    }
  };

  // Entropy Generator state
  const [pwdLength, setPwdLength] = useState(16);
  const [includeSymbols, setIncludeSymbols] = useState(true);
  const [includeDigits, setIncludeDigits] = useState(true);
  const [passphraseGenerator, setPassphraseGenerator] = useState(false);

  // Recipient list
  const [recipients, setRecipients] = useState<string[]>([]);

  const resolveVaultForStore = (storeValue: string, vaultList: VaultDescriptor[]): VaultDescriptor | null => {
    if (storeValue === 'all') {
      return vaultList.find((v) => v.isDefault) || vaultList[0] || null;
    }
    return vaultList.find((v) => v.id === storeValue || v.alias === storeValue) || null;
  };

  // Load secret paths from the active vault backend (strictly keeping dataSourceVault synced with displayed rows)
  const loadSecretsList = async (
    storeOverride?: string,
    vaultListOverride?: VaultDescriptor[],
    options?: { allowLockedIndex?: boolean }
  ): Promise<string[]> => {
    const targetStore = storeOverride ?? selectedStore;
    const targetVault = resolveVaultForStore(targetStore, vaultListOverride ?? vaultsRef.current);

    if (targetVault && targetVault.kind !== 'gopass' && window.vault?.listEntries) {
      if (targetVault.indexLocked && !options?.allowLockedIndex) {
        setSecretIdByPath({});
        setEntryTypeByPath({});
        setDataSourceVault(targetVault);
        setSecrets([]);
        setVaultIndexError(null);
        setVaultIndexState('locked');
        return [];
      }
      if (targetVault.indexLocked) {
        setVaultIndexError(null);
        setVaultIndexState('unlocking');
      }
      try {
        const entries = await window.vault.listEntries(targetVault.id);
        const paths: string[] = [];
        const idMap: Record<string, string> = {};
        const typeMap: Record<string, string> = {};
        for (const entry of entries) {
          const logicalPath = entry.path || entry.id;
          paths.push(logicalPath);
          idMap[logicalPath] = entry.id;
          typeMap[logicalPath] = entry.type;
        }
        const unlockedVault: VaultDescriptor = { ...targetVault, indexLocked: false };
        const nextVaults = vaultsRef.current.map((v) =>
          v.id === targetVault.id ? { ...v, indexLocked: false } : v
        );
        vaultsRef.current = nextVaults;
        setVaults(nextVaults);
        setSecretIdByPath(idMap);
        setEntryTypeByPath(typeMap);
        setDataSourceVault(unlockedVault);
        setSecrets(paths);
        setVaultIndexError(null);
        setVaultIndexState('idle');
        return paths;
      } catch (err) {
        console.error('Failed to load entries from vault:', err);
        setSecretIdByPath({});
        setEntryTypeByPath({});
        setDataSourceVault(targetVault);
        setSecrets([]);
        if (targetVault.supportsEncryptedIndex) {
          setVaultIndexError(
            err instanceof Error ? err.message : String(err || 'Failed to unlock vault.')
          );
          setVaultIndexState('error');
        } else {
          setVaultIndexState('idle');
        }
        return [];
      }
    }

    if (window.gopass) {
      try {
        const paths = await window.gopass.listSecrets();
        setSecretIdByPath({});
        setEntryTypeByPath({});
        setDataSourceVault(targetVault?.kind === 'gopass' ? targetVault : null);
        setSecrets(paths);
        setVaultIndexError(null);
        setVaultIndexState('idle');
        return paths;
      } catch (err) {
        console.error('Failed to load secrets:', err);
      }
    }
    return secrets;
  };

  // Load mounts list & registered multi-vault descriptors
  const loadMountsList = async (): Promise<VaultDescriptor[]> => {
    if (window.gopass) {
      try {
        const list = await window.gopass.listMounts();
        setMounts(list);
      } catch (err) {
        console.error('Failed to load mounts:', err);
      }
    }
    if (window.vault?.listVaults) {
      try {
        const vList = await window.vault.listVaults();
        vaultsRef.current = vList;
        setVaults(vList);
        return vList;
      } catch (err) {
        console.error('Failed to load vaults:', err);
      }
    }
    return vaultsRef.current;
  };

  const openMigrationWizard = (sourceVaultId?: string) => {
    setMigrationSourceVaultId(sourceVaultId);
    setMigrationWizardOpen(true);
  };

  useEffect(() => {
    if (window.vault?.listVaults) {
      loadMountsList().then((vList) => {
        const defaultVault = vList.find((v) => v.isDefault) || vList[0] || null;
        const initialStore =
          selectedStore === 'all' && defaultVault && defaultVault.kind !== 'gopass'
            ? defaultVault.id
            : selectedStore;
        if (initialStore !== selectedStore) {
          setSelectedStore(initialStore);
        }
        loadSecretsList(initialStore, vList, { allowLockedIndex: false });
      });
    } else {
      loadSecretsList();
      loadMountsList();
    }
    
    // Check if Quick Access focused a secret on initial mount
    const focused = localStorage.getItem('focused-secret-path');
    if (focused) {
      localStorage.removeItem('focused-secret-path');
      selectSecret(focused);
    }

    const cleanups: Array<() => void> = [];

    if (window.windowControl?.onDashboardAction) {
      const unsubscribeAction = window.windowControl.onDashboardAction((action) => {
        if (action.action === 'intent') {
          if (action.intent === 'share') {
            setVoidDropPrefill({
              id: Date.now(),
              text: '',
              name: action.entry || 'Void Drop',
              quickPreset: true,
            });
            setActiveTab('drop');
          } else if (action.intent === 'redact-drop') {
            setVoidDropPrefill({
              id: Date.now(),
              text: '',
              name: 'Redacted Drop',
            });
            setActiveTab('drop');
          } else if (action.intent === 'audit') {
            setActiveTab('audit');
          } else if (action.intent === 'lease') {
            if (configRef.current.developer?.enabled) {
              setActiveTab('developer');
            } else {
              setActiveTab('vault');
              if (action.handle) {
                selectSecret(action.handle);
              }
            }
          } else if (action.intent === 'ask') {
            setActiveTab('vault');
          } else if (action.intent === 'scan') {
            setRepoOnboardingInitialDir(action.dirPath);
            setRepoOnboardingOpen(true);
          } else if (action.intent === 'cleanup') {
            setVaultCleanupOpen(true);
          } else if (action.intent === 'workflows') {
            setSecurityWorkflowsOpen(true);
          }
          return;
        }
        setActiveTab('vault');
        if (action.action === 'edit') {
          selectSecret(action.path);
        } else if (action.action === 'ask') {
          selectSecret(action.path);
          const currentVault = dataSourceVaultRef.current;
          const idMap = secretIdByPathRef.current;
          const resolvedId =
            currentVault && currentVault.kind !== 'gopass'
              ? idMap[action.path] || action.path
              : action.path;
          setDocQaVaultIdOverride(action.vaultId ?? null);
          setDocQaEntryId(resolvedId);
          setDocQaOpen(true);
        } else if (action.action === 'create') {
          const draft = action.draft;
          cancelPendingSecretLoad();
          setIsCreatingNew(true);
          setIsEditing(true);
          setSelectedSecretPath(null);
          setPendingImportFile(null);
          setNewSecretPath(draft?.path || '');
          setActiveSecret({
            password: draft?.password || '',
            metadata: draft?.metadata ? { ...draft.metadata } : { username: '' },
            rawBody: '',
          });
          setShowPassword(true);
        }
      });
      if (unsubscribeAction) cleanups.push(unsubscribeAction);
    }

    if (window.windowControl?.onPurgeVolatileState) {
      const unsubscribePurge = window.windowControl.onPurgeVolatileState(() => {
        setShowPassword(false);
        setBinaryBase64(null);
        setSecretQuery('');
        setFolderQuery('');
        setDocQaOpen(false);
        setDocQaEntryId(null);
        setDocQaVaultIdOverride(null);
        if (!isEditingRef.current && !isCreatingNewRef.current) {
          cancelPendingSecretLoad({ clearSelection: true });
          setNewSecretPath('');
          if (dataSourceVaultRef.current?.supportsEncryptedIndex) {
            const lockedId = dataSourceVaultRef.current.id;
            const relocked = vaultsRef.current.map((v) =>
              v.id === lockedId ? { ...v, indexLocked: true } : v
            );
            vaultsRef.current = relocked;
            setVaults(relocked);
            setSecrets([]);
            setSecretIdByPath({});
            setEntryTypeByPath({});
            setVaultIndexError(null);
            setVaultIndexState('locked');
          }
        }
      });
      if (unsubscribePurge) cleanups.push(unsubscribePurge);
    }

    if (window.gopass?.onSecretsChanged) {
      const unsubscribeSecrets = window.gopass.onSecretsChanged(() => {
        loadSecretsList();
      });
      if (unsubscribeSecrets) cleanups.push(unsubscribeSecrets);
    }

    if (window.gopass) {
      window.gopass.getVersion().then((v) => {
        setAppVersion(v);
        config.version = v;
      }).catch(err => console.error('Failed to get version:', err));

      handleCheckForUpdates(false);

      const interval = setInterval(() => {
        handleCheckForUpdates(false);
      }, 60 * 60 * 1000);

      const unsubscribeProgress = window.gopass.onUpdateProgress((progress) => {
        setDownloadProgress(progress);
      });

      const unsubscribeStatus = window.gopass.onUpdateStatus?.((status) => {
        applyUpdateStatusSnapshot(status);
      });

      return () => {
        clearInterval(interval);
        unsubscribeProgress();
        if (unsubscribeStatus) unsubscribeStatus();
        cleanups.forEach(fn => fn());
      };
    }

    return () => {
      cleanups.forEach(fn => fn());
    };
  }, []);

  // Local Ctrl+K / Cmd+K focuses/blooms the persistent Dashboard Singularity Footer Bar
  useEffect(() => {
    const onSingularityShortcut = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        singularityFooterRef.current?.focus({ expand: true });
      }
    };
    window.addEventListener('keydown', onSingularityShortcut);
    return () => window.removeEventListener('keydown', onSingularityShortcut);
  }, []);

  // Local Ctrl+N / Ctrl+Shift+N to open Quick Create and F2 to rename/move selected secret
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        activeTab === 'briefing' ||
        activeTab === 'integrations' ||
        activeTab === 'audit' ||
        activeTab === 'settings' ||
        activeTab === 'developer' ||
        moveDialogMode
      )
        return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n') {
        e.preventDefault();
        window.windowControl?.openQuickCreate?.();
        return;
      }
      if (e.key === 'F2' && !isEditing && selectedSecretPath && !isReadOnlyVault) {
        const tag = (document.activeElement?.tagName || '').toUpperCase();
        if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
        e.preventDefault();
        setMoveDialogMode({ kind: 'secret', secretPath: selectedSecretPath });
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [activeTab, moveDialogMode, isEditing, selectedSecretPath, isReadOnlyVault]);

  const selectedBrokerHandle = useMemo(() => {
    if (!selectedSecretPath || isCreatingNew) return '';
    const vaultId = dataSourceVault?.id || 'gopass';
    const entryId =
      dataSourceVault && dataSourceVault.kind !== 'gopass'
        ? secretIdByPath[selectedSecretPath] || selectedSecretPath
        : selectedSecretPath;
    return `void://${vaultId}/${entryId}`;
  }, [selectedSecretPath, isCreatingNew, dataSourceVault, secretIdByPath]);

  const activeDocQaVaultId = dataSourceVault?.id || 'gopass';
  const activeDocQaEntryId = useMemo(() => {
    if (!selectedSecretPath || isCreatingNew) return null;
    return dataSourceVault && dataSourceVault.kind !== 'gopass'
      ? secretIdByPath[selectedSecretPath] || selectedSecretPath
      : selectedSecretPath;
  }, [selectedSecretPath, isCreatingNew, dataSourceVault, secretIdByPath]);

  const docQaAvailableEntries = useMemo<DocQaSelectableEntry[]>(() => {
    return secrets.map((secretPath) => {
      const id =
        dataSourceVault && dataSourceVault.kind !== 'gopass'
          ? secretIdByPath[secretPath] || secretPath
          : secretPath;
      return {
        id,
        path: secretPath,
        kind: secretPath.toLowerCase().endsWith('.pdf') ? 'pdf' : 'markdown',
      };
    });
  }, [secrets, dataSourceVault, secretIdByPath]);

  // Detect binary file secrets
  const isFileSecret = useMemo(() => {
    if (!activeSecret) return false;
    
    // Explicitly check for password indicator or metadata headers first
    if (
      activeSecret.password === '[Void Secure File]' ||
      activeSecret.metadata['Content-Disposition'] !== undefined ||
      activeSecret.metadata['Content-Transfer-Encoding'] !== undefined
    ) {
      return true;
    }

    const lastSegment = selectedSecretPath ? selectedSecretPath.split('/').pop() || '' : '';
    const dotIndex = lastSegment.lastIndexOf('.');
    const ext = dotIndex !== -1 ? lastSegment.slice(dotIndex + 1).toLowerCase() : '';
    
    // Whitelist of common file extensions to prevent treating domain names (e.g. facebook.com) as files
    const commonFileExtensions = new Set([
      // Images
      'png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'svg', 'ico', 'bmp', 'tiff',
      // Media
      'mp4', 'm4v', 'webm', 'mov', 'ogv', 'mkv', 'avi', 'mp3', 'wav', 'ogg', 'oga', 'opus', 'm4a', 'flac', 'aac', 'weba',
      // Documents
      'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'rtf', 'csv', 'md', 'markdown', 'pages', 'numbers', 'key', 'log', 'sql',
      // Archives
      'zip', 'tar', 'gz', 'tgz', 'rar', '7z', 'dmg', 'iso', 'bz2', 'xz',
      // Executables/Binaries
      'exe', 'bin', 'dll', 'so', 'appimage', 'deb', 'rpm', 'msi',
      // Developer/Config
      'json', 'xml', 'yaml', 'yml', 'ini', 'conf', 'cfg', 'sh', 'bat', 'ps1', 'py', 'js', 'ts', 'go', 'rs', 'c', 'cpp', 'h',
      // Certificates/Keys
      'key', 'crt', 'pem', 'pub', 'gpg', 'asc', 'sig', 'p12', 'pfx'
    ]);

    return !!(ext && commonFileExtensions.has(ext));
  }, [activeSecret, selectedSecretPath]);

  const fileDetails = useMemo(() => {
    if (!isFileSecret || !selectedSecretPath) return null;
    
    let filename = selectedSecretPath.split('/').pop() || 'file';
    if (activeSecret.metadata['filename']) {
      filename = activeSecret.metadata['filename'];
    } else if (activeSecret.metadata['Content-Disposition']) {
      const match = activeSecret.metadata['Content-Disposition'].match(/filename="([^"]+)"/);
      if (match) filename = match[1];
    }

    const mimeType = detectFileMimeType({
      base64: binaryBase64,
      filename,
      declaredType: activeSecret.metadata['mimeType'],
    });

    return { filename, mimeType };
  }, [isFileSecret, activeSecret, selectedSecretPath, binaryBase64]);

  const getByteSize = (b64: string) => {
    let len = b64.length;
    if (b64.endsWith('==')) len -= 2;
    else if (b64.endsWith('=')) len -= 1;
    return Math.floor((len * 3) / 4);
  };

  const displayFileSize = useMemo(() => {
    if (activeSecret.metadata['size']) {
      const bytes = parseInt(activeSecret.metadata['size']);
      if (!isNaN(bytes)) {
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
      }
    }
    if (binaryBase64) {
      const bytes = getByteSize(binaryBase64);
      if (bytes < 1024) return `${bytes} B`;
      if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
      return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    }
    return 'Unknown Size';
  }, [activeSecret.metadata, binaryBase64]);

  // Fetch binary contents when a file secret is loaded (never racing selectSecret's active decrypt)
  useEffect(() => {
    if (
      selectedSecretPath &&
      isFileSecret &&
      secretLoadState !== 'loading' &&
      secretLoadState !== 'error'
    ) {
      if (binaryLoadedPathRef.current === selectedSecretPath) {
        return;
      }
      let cancelled = false;
      setBinaryLoading(true);
      setBinaryError(null);
      setBinaryBase64(null);
      const readPromise =
        dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault?.readBinary
          ? window.vault.readBinary(
              dataSourceVault.id,
              secretIdByPath[selectedSecretPath] || selectedSecretPath
            )
          : window.gopass.readBinarySecret(selectedSecretPath);
      readPromise
        .then((b64) => {
          if (cancelled) return;
          binaryLoadedPathRef.current = selectedSecretPath;
          setBinaryBase64(b64);
          setBinaryError(null);
          setBinaryLoading(false);
        })
        .catch((err) => {
          if (cancelled) return;
          console.error('Failed to load binary secret content:', err);
          setBinaryError(
            err instanceof Error ? err.message : String(err || 'Failed to decrypt binary preview.')
          );
          setBinaryLoading(false);
        });
      return () => {
        cancelled = true;
      };
    } else if (!selectedSecretPath || !isFileSecret) {
      binaryLoadedPathRef.current = null;
      setBinaryBase64(null);
      setBinaryError(null);
      setBinaryLoading(false);
    }
  }, [selectedSecretPath, isFileSecret, secretLoadState, binaryRetryTick, dataSourceVault?.id, dataSourceVault?.kind]);

  const allDirectories = useMemo(() => extractAllDirectories(secrets), [secrets]);
  const subMountAliases = useMemo(
    () => new Set(mounts.filter((m) => !m.isRoot).map((m) => m.alias)),
    [mounts]
  );

  useEffect(() => {
    setSelectedSecretPaths(new Set());
    setLastClickedSecret(null);
  }, [selectedStore, dataSourceVault?.id]);

  // Filter secrets by active store
  const secretsInStore = useMemo(() => {
    if (dataSourceVault && dataSourceVault.kind !== 'gopass') {
      return secrets;
    }
    const subAliases = mounts.filter(m => !m.isRoot).map(m => m.alias);
    return secrets.filter((s) => {
      if (selectedStore === 'all') return true;
      const parts = s.split('/');
      const firstPart = parts[0];
      const hasSubMount = subAliases.includes(firstPart);
      
      if (selectedStore === 'root') {
        return !hasSubMount;
      } else {
        return firstPart === selectedStore;
      }
    });
  }, [secrets, selectedStore, mounts, dataSourceVault]);

  // Compute folder tree structure
  const allStoreFolders = useMemo(() => {
    const set = new Set<string>();
    secretsInStore.forEach((pathStr) => {
      let prefix = '';
      if (selectedStore !== 'all' && selectedStore !== 'root') {
        prefix = selectedStore + '/';
      }
      
      let relativePath = pathStr;
      if (prefix && pathStr.startsWith(prefix)) {
        relativePath = pathStr.substring(prefix.length);
      }
      
      const relParts = relativePath.split('/');
      for (let i = 1; i < relParts.length; i++) {
        const folderPart = relParts.slice(0, i).join('/');
        if (folderPart) {
          set.add(folderPart);
        }
      }
    });

    return Array.from(set).sort();
  }, [secretsInStore, selectedStore]);

  const collapsedFolders = useMemo(
    () => new Set(collapsedByStore[selectedStore] || []),
    [collapsedByStore, selectedStore]
  );

  const parentFolders = useMemo(
    () => getParentFolders(allStoreFolders),
    [allStoreFolders]
  );

  const folders = useMemo(
    () => filterVisibleFolders(allStoreFolders, collapsedFolders, folderQuery),
    [allStoreFolders, collapsedFolders, folderQuery]
  );

  const allParentsCollapsed = useMemo(
    () =>
      parentFolders.size > 0 &&
      Array.from(parentFolders).every((f) => collapsedFolders.has(f)),
    [parentFolders, collapsedFolders]
  );

  const toggleFolderCollapsed = (folderKey: string) => {
    setCollapsedByStore((prev) => {
      const current = new Set(prev[selectedStore] || []);
      if (current.has(folderKey)) {
        current.delete(folderKey);
      } else {
        current.add(folderKey);
      }
      return { ...prev, [selectedStore]: Array.from(current) };
    });
  };

  const expandFolderKey = (folderKey: string) => {
    setCollapsedByStore((prev) => {
      const list = prev[selectedStore] || [];
      if (!list.includes(folderKey)) return prev;
      return { ...prev, [selectedStore]: list.filter((f) => f !== folderKey) };
    });
  };

  const expandAncestorsOf = (folderKey: string) => {
    const ancestors = getAncestorFolders(folderKey);
    if (ancestors.length === 0) return;
    setCollapsedByStore((prev) => {
      const list = prev[selectedStore] || [];
      const next = list.filter((f) => !ancestors.includes(f));
      if (next.length === list.length) return prev;
      return { ...prev, [selectedStore]: next };
    });
  };

  const handleToggleAllFolders = () => {
    setCollapsedByStore((prev) => ({
      ...prev,
      [selectedStore]: allParentsCollapsed ? [] : Array.from(parentFolders),
    }));
  };

  // Compute secrets inside chosen folder
  const secretsInFolder = useMemo(() => {
    return secretsInStore.filter((s) => {
      let prefix = '';
      if (selectedStore !== 'all' && selectedStore !== 'root') {
        prefix = selectedStore + '/';
      }
      
      let relativePath = s;
      if (prefix && s.startsWith(prefix)) {
        relativePath = s.substring(prefix.length);
      }
      
      const parts = relativePath.split('/');
      const folder = parts.length > 1 ? parts.slice(0, -1).join('/') : 'root';
      
      const matchesFolder = 
        selectedFolder === null ? true : 
        selectedFolder === 'root' ? folder === 'root' : 
        folder === selectedFolder;
        
      const matchesSearch = s.toLowerCase().includes(secretQuery.toLowerCase());
      return matchesFolder && matchesSearch;
    });
  }, [secretsInStore, selectedStore, selectedFolder, secretQuery]);

  const loadSecretForMerge = async (secretPath: string): Promise<SecretData> => {
    if (dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault?.getEntry) {
      const entryId = secretIdByPath[secretPath] || secretPath;
      const entry = await window.vault.getEntry(dataSourceVault.id, entryId);
      return {
        password: entry.secret,
        metadata: entry.metadata || {},
        rawBody: entry.body || '',
        ...(entry.totpUri ? { totpUri: entry.totpUri } : {}),
      };
    }
    if (!window.gopass) {
      throw new Error('Vault backend is not available.');
    }
    return window.gopass.showSecret(secretPath);
  };

  const executeSecretMerge = async (payload: MergeSecretPayload): Promise<MergeSecretResult> => {
    const destinationPath = payload.destinationPath.trim();
    const sourcePath = payload.sourcePath.trim();

    if (
      dataSourceVault &&
      dataSourceVault.kind !== 'gopass' &&
      window.vault?.getEntry &&
      window.vault?.putEntry &&
      window.vault?.deleteEntry
    ) {
      const destId = secretIdByPath[destinationPath] || destinationPath;
      const sourceId = secretIdByPath[sourcePath] || sourcePath;
      const existingDest = await window.vault.getEntry(dataSourceVault.id, destId);

      await window.vault.putEntry(dataSourceVault.id, {
        ...existingDest,
        secret: payload.password,
        metadata: payload.metadata,
        body: payload.rawBody,
        ...(payload.totpUri ? { totpUri: payload.totpUri } : { totpUri: undefined }),
        updatedAt: Date.now(),
      });

      if (!payload.deleteSource) {
        return { destinationPath, sourcePath, deletedSource: false };
      }

      try {
        await window.vault.deleteEntry(dataSourceVault.id, sourceId);
        return { destinationPath, sourcePath, deletedSource: true };
      } catch (err: any) {
        return {
          destinationPath,
          sourcePath,
          deletedSource: false,
          deleteError: err?.message || String(err),
        };
      }
    }

    if (window.gopass?.mergeSecrets) {
      return window.gopass.mergeSecrets({ ...payload, destinationPath, sourcePath });
    }
    throw new Error('Merge operation is not supported for this vault backend.');
  };

  // Select Secret details
  const selectSecret = async (pathStr: string) => {
    const requestId = ++selectSecretSeqRef.current;
    if (secretTouchTimerRef.current) {
      clearTimeout(secretTouchTimerRef.current);
      secretTouchTimerRef.current = null;
    }
    setIsCreatingNew(false);
    setIsEditing(false);
    setPendingImportFile(null);
    setSelectedSecretPath(pathStr);
    // Immediately clear the previous secret so a stale password can never be shown or copied
    // while waiting for hardware decryption or if the new decrypt fails/cancels.
    setActiveSecret({ password: '', metadata: {}, rawBody: '', totpUri: undefined });
    setShowPassword(false);
    binaryLoadedPathRef.current = null;
    setBinaryBase64(null);
    setBinaryError(null);
    setBinaryLoading(false);
    setSecretLoadError(null);
    setSecretWaitingForTouch(false);
    setSecretLoadState('loading');

    secretTouchTimerRef.current = setTimeout(() => {
      if (selectSecretSeqRef.current === requestId) {
        setSecretWaitingForTouch(true);
      }
    }, 450);

    try {
      if (dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault?.getEntry) {
        const entryId = secretIdByPath[pathStr] || pathStr;
        const knownBinary = entryTypeByPathRef.current[pathStr] === 'binary';
        if (knownBinary && window.vault.readBinary) {
          try {
            const b64 = await window.vault.readBinary(dataSourceVault.id, entryId);
            if (selectSecretSeqRef.current !== requestId) return;
            if (secretTouchTimerRef.current) {
              clearTimeout(secretTouchTimerRef.current);
              secretTouchTimerRef.current = null;
            }
            const fileName = pathStr.split('/').pop() || 'file';
            binaryLoadedPathRef.current = pathStr;
            setActiveSecret({
              password: '[Void Secure File]',
              metadata: { filename: fileName },
              rawBody: '',
            });
            setBinaryBase64(b64);
            setBinaryError(null);
            setBinaryLoading(false);
            setShowPassword(false);
            setSecretWaitingForTouch(false);
            setSecretLoadError(null);
            setSecretLoadState('loaded');
            return;
          } catch (binErr) {
            const binMsg = binErr instanceof Error ? binErr.message : String(binErr ?? '');
            if (!/not found|ENOENT/i.test(binMsg)) {
              throw binErr;
            }
          }
        }
        const entry = await window.vault.getEntry(dataSourceVault.id, entryId);
        if (selectSecretSeqRef.current !== requestId) return;
        if (secretTouchTimerRef.current) {
          clearTimeout(secretTouchTimerRef.current);
          secretTouchTimerRef.current = null;
        }
        recordKnownTotpPath(pathStr, Boolean(entry.totpUri));
        setActiveSecret({
          password: entry.secret,
          metadata: entry.metadata || {},
          rawBody: entry.body || '',
          ...(entry.totpUri ? { totpUri: entry.totpUri } : {}),
        });
        setShowPassword(false);
        setSecretWaitingForTouch(false);
        setSecretLoadError(null);
        setSecretLoadState('loaded');
      } else if (window.gopass) {
        const details = await window.gopass.showSecret(pathStr);
        if (selectSecretSeqRef.current !== requestId) return;
        if (secretTouchTimerRef.current) {
          clearTimeout(secretTouchTimerRef.current);
          secretTouchTimerRef.current = null;
        }
        recordKnownTotpPath(pathStr, Boolean(details.totpUri));
        setActiveSecret(details);
        setShowPassword(false);
        setSecretWaitingForTouch(false);
        setSecretLoadError(null);
        setSecretLoadState('loaded');
      } else {
        if (secretTouchTimerRef.current) {
          clearTimeout(secretTouchTimerRef.current);
          secretTouchTimerRef.current = null;
        }
        setSecretWaitingForTouch(false);
        setSecretLoadState('idle');
      }
    } catch (err) {
      if (selectSecretSeqRef.current !== requestId) return;
      if (secretTouchTimerRef.current) {
        clearTimeout(secretTouchTimerRef.current);
        secretTouchTimerRef.current = null;
      }
      console.error('Failed to load secret details:', err);
      setActiveSecret({ password: '', metadata: {}, rawBody: '', totpUri: undefined });
      setSecretWaitingForTouch(false);
      setSecretLoadError(
        err instanceof Error ? err.message : String(err || 'Failed to decrypt secret.')
      );
      setSecretLoadState('error');
    }
  };

  // Setup empty editor for creating new secret
  const handleAddNewSecret = (overrideFullFolder?: string) => {
    cancelPendingSecretLoad();
    setIsCreatingNew(true);
    setIsEditing(true);
    setSelectedSecretPath(null);
    setPendingImportFile(null);
    setEditedSecretPath('');
    initialEditSecretRef.current = null;
    
    let defaultPrefix = '';
    if (overrideFullFolder !== undefined) {
      defaultPrefix = overrideFullFolder ? `${overrideFullFolder}/` : '';
    } else {
      if (selectedStore !== 'all' && selectedStore !== 'root') {
        defaultPrefix = `${selectedStore}/`;
      }
      if (selectedFolder && selectedFolder !== 'root') {
        defaultPrefix += `${selectedFolder}/`;
      }
    }
    setNewSecretPath(defaultPrefix);
    
    setActiveSecret({
      password: '',
      metadata: { username: '' },
      rawBody: '',
      totpUri: undefined,
    });
    setShowPassword(true);
  };

  const handleStartEdit = () => {
    if (!selectedSecretPath) return;
    setEditedSecretPath(selectedSecretPath);
    initialEditSecretRef.current = {
      password: activeSecret.password,
      metadata: { ...activeSecret.metadata },
      rawBody: activeSecret.rawBody,
    };
    setIsEditing(true);
  };

  // Add/Remove Metadata fields
  const handleAddMetaRow = () => {
    setActiveSecret((prev) => ({
      ...prev,
      metadata: { ...prev.metadata, '': '' },
    }));
  };

  const handleUpdateMetaKey = (oldKey: string, newKey: string) => {
    setActiveSecret((prev) => {
      const copy = { ...prev.metadata };
      const val = copy[oldKey];
      delete copy[oldKey];
      copy[newKey] = val;
      return { ...prev, metadata: copy };
    });
  };

  const handleUpdateMetaValue = (key: string, value: string) => {
    setActiveSecret((prev) => ({
      ...prev,
      metadata: { ...prev.metadata, [key]: value },
    }));
  };

  const handleDeleteMetaKey = (key: string) => {
    setActiveSecret((prev) => {
      const copy = { ...prev.metadata };
      delete copy[key];
      return { ...prev, metadata: copy };
    });
  };

  // Execute single or batch move operations across gopass, Age+Git, or Void Native vaults
  const executeMoves = async (
    moves: MoveOperation[],
    force: boolean,
    options?: MoveDialogConfirmMeta
  ) => {
    if (moves.length === 0 || isReadOnlyVault) return;
    setIsMoving(true);
    setSyncStatus('syncing');
    try {
      let moved: MoveOperation[] = [];
      let failed: Array<{ from: string; to: string; error: string }> = [];

      const useVaultApi = Boolean(dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault);

      if (useVaultApi && dataSourceVault && window.vault) {
        const mappedMoves = moves.map((op) => ({
          from: secretIdByPath[op.from] || op.from,
          to: op.to,
          displayFrom: op.from,
        }));
        const displayById = new Map<string, string>(
          mappedMoves.map((m) => [m.from, m.displayFrom])
        );

        if (mappedMoves.length === 1 && window.vault.moveEntry) {
          await window.vault.moveEntry(dataSourceVault.id, mappedMoves[0].from, mappedMoves[0].to, force);
          moved = [moves[0]];
        } else if (window.vault.moveEntries) {
          const result = await window.vault.moveEntries(
            dataSourceVault.id,
            mappedMoves.map(({ from, to }) => ({ from, to })),
            force
          );
          moved = result.moved.map((m) => ({
            from: displayById.get(m.from) ?? m.from,
            to: m.to,
          }));
          failed = result.failed.map((f) => ({
            from: displayById.get(f.from) ?? f.from,
            to: f.to,
            error: f.error,
          }));
        } else if (window.vault.moveEntry) {
          for (const op of mappedMoves) {
            try {
              await window.vault.moveEntry(dataSourceVault.id, op.from, op.to, force);
              moved.push({ from: op.displayFrom, to: op.to });
            } catch (err: any) {
              failed.push({
                from: op.displayFrom,
                to: op.to,
                error: err?.message || String(err),
              });
            }
          }
        } else {
          throw new Error('Move operation is not supported for this vault backend.');
        }
      } else if (window.gopass) {
        if (moves.length === 1 && window.gopass.moveSecret) {
          await window.gopass.moveSecret(moves[0].from, moves[0].to, force);
          moved = [moves[0]];
        } else if (window.gopass.moveSecrets) {
          const result = await window.gopass.moveSecrets(moves, force);
          moved = result.moved;
          failed = result.failed;
        } else if (window.gopass.moveSecret) {
          for (const op of moves) {
            try {
              await window.gopass.moveSecret(op.from, op.to, force);
              moved.push(op);
            } catch (err: any) {
              failed.push({
                from: op.from,
                to: op.to,
                error: err?.message || String(err),
              });
            }
          }
        } else {
          throw new Error('Move operation is not supported in this build.');
        }
      } else {
        throw new Error('No vault backend available.');
      }

      const updatedSecrets = await loadSecretsList();

      if (selectedSecretPath) {
        const match = moved.find((m) => m.from === selectedSecretPath);
        if (match) {
          setSelectedSecretPath(match.to);
          setEditedSecretPath(match.to);
        }
      }

      if (
        options?.renamedFolderFrom &&
        options?.renamedFolderTo !== undefined
      ) {
        const oldRel = toRelativeFolderPath(options.renamedFolderFrom, selectedStore);
        const newRel = toRelativeFolderPath(options.renamedFolderTo, selectedStore);
        if (oldRel) {
          setCollapsedByStore((prev) => {
            const list = prev[selectedStore] || [];
            const filtered = list.filter(
              (f) => f !== oldRel && !f.startsWith(`${oldRel}/`)
            );
            if (filtered.length === list.length) return prev;
            return { ...prev, [selectedStore]: filtered };
          });
        }
        if (newRel && newRel !== 'root') {
          expandAncestorsOf(newRel);
        }
        if (selectedFolder) {
          const currentFull = resolveFullFolderPath(selectedFolder, selectedStore);
          if (
            currentFull === options.renamedFolderFrom ||
            currentFull.startsWith(`${options.renamedFolderFrom}/`)
          ) {
            const updatedFull =
              currentFull === options.renamedFolderFrom
                ? options.renamedFolderTo
                : `${options.renamedFolderTo}${currentFull.slice(options.renamedFolderFrom.length)}`;
            setSelectedFolder(toRelativeFolderPath(updatedFull, selectedStore));
          }
        }
      } else if (selectedFolder && selectedFolder !== 'root' && moved.length > 0) {
        const currentFull = resolveFullFolderPath(selectedFolder, selectedStore);
        const stillHasSecrets = updatedSecrets.some((s) => s.startsWith(`${currentFull}/`));
        if (!stillHasSecrets) {
          setSelectedFolder(null);
        }
      }

      setSelectedSecretPaths(new Set());
      setLastClickedSecret(null);

      if (failed.length > 0) {
        setSyncStatus('error');
        const details = failed.map((f) => `${f.from} → ${f.to}: ${f.error}`).join('\n');
        setSyncError(details);
        showAppAlert(
          'Move Partially Failed',
          `Moved ${moved.length} secret(s), but ${failed.length} failed:\n\n${details}`,
          'error'
        );
      } else {
        setMoveDialogMode(null);
        setSyncStatus('clean');
        if (moved.length === 1) {
          showToast(`Moved to "${moved[0].to}"`);
        } else {
          showToast(`Moved ${moved.length} secrets to "${options?.targetLabel || 'destination'}"`);
        }
      }
    } catch (err: any) {
      console.error('Failed to move secret(s):', err);
      await loadSecretsList();
      const msg = err?.message || String(err);
      setSyncStatus('error');
      setSyncError(msg);
      showAppAlert('Move Failed', msg, 'error');
    } finally {
      setIsMoving(false);
    }
  };

  // Save Secret
  const handleSaveSecret = async () => {
    const finalPath = isCreatingNew ? newSecretPath : selectedSecretPath;
    if (!finalPath) return;

    if (!isCreatingNew && selectedSecretPath && !isReadOnlyVault) {
      const normalizedTarget = normalizeSecretPath(editedSecretPath);
      if (normalizedTarget !== selectedSecretPath) {
        const validation = validateSecretPath(editedSecretPath, secrets, {
          sourcePath: selectedSecretPath,
        });
        if (!validation.valid) {
          showAppAlert('Invalid Path', validation.error || 'Invalid secret path.', 'warning');
          return;
        }

        const initial = initialEditSecretRef.current;
        const contentChanged =
          !initial ||
          initial.password !== activeSecret.password ||
          initial.rawBody !== activeSecret.rawBody ||
          JSON.stringify(initial.metadata) !== JSON.stringify(activeSecret.metadata);

        const performSaveAndMove = async (force: boolean) => {
          try {
            setSyncStatus('syncing');
            const useVaultApi = Boolean(
              dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault
            );

            if (useVaultApi && dataSourceVault && window.vault) {
              const entryId = secretIdByPath[selectedSecretPath] || selectedSecretPath;
              if (!window.vault.moveEntry) {
                throw new Error('Move operation is not supported for this vault backend.');
              }
              await window.vault.moveEntry(dataSourceVault.id, entryId, normalizedTarget, force);
              if (pendingImportFile && window.vault.putEntry && window.vault.writeBinary) {
                if (!pendingImportFile.fileToken) {
                  throw new Error(
                    'Attach binary files via the file picker for Void Native / Age Git vaults (direct renderer paths are blocked).'
                  );
                }
                await window.vault.putEntry(dataSourceVault.id, {
                  id: entryId,
                  path: normalizedTarget,
                  type: 'binary',
                  tags: [],
                  updatedAt: Date.now(),
                  brokerable: false,
                  secret: '',
                  metadata: {
                    ...activeSecret.metadata,
                    filename: pendingImportFile.name,
                    size: String(pendingImportFile.size),
                    mimeType: pendingImportFile.type || 'application/octet-stream',
                  },
                  body: activeSecret.rawBody,
                });
                await window.vault.writeBinary(
                  dataSourceVault.id,
                  normalizedTarget,
                  pendingImportFile.fileToken
                );
                setPendingImportFile(null);
              } else if (!isFileSecret && contentChanged && window.vault.putEntry) {
                await window.vault.putEntry(dataSourceVault.id, {
                  id: entryId,
                  path: normalizedTarget,
                  type: 'login',
                  tags: [],
                  updatedAt: Date.now(),
                  brokerable: false,
                  secret: activeSecret.password,
                  metadata: activeSecret.metadata,
                  body: activeSecret.rawBody,
                });
              }
            } else if (window.gopass) {
              if (!window.gopass.moveSecret) {
                throw new Error('Move operation is not supported in this build.');
              }
              await window.gopass.moveSecret(selectedSecretPath, normalizedTarget, force);
              if (pendingImportFile) {
                await window.gopass.importBinarySecret(normalizedTarget, pendingImportFile.path);
                setPendingImportFile(null);
              } else if (!isFileSecret && contentChanged) {
                await window.gopass.insertSecret(
                  normalizedTarget,
                  activeSecret.password,
                  activeSecret.metadata,
                  activeSecret.rawBody
                );
              }
            } else {
              return;
            }

            setIsEditing(false);
            setIsCreatingNew(false);
            setSelectedSecretPath(normalizedTarget);
            setEditedSecretPath(normalizedTarget);
            await loadSecretsList();
            setSyncStatus('clean');
            showToast(`Moved to "${normalizedTarget}"`);
          } catch (err: any) {
            console.error('Failed to save and move secret:', err);
            const msg = err?.message || 'Failed to save and move secret';
            setSyncStatus('error');
            setSyncError(msg);
            showAppAlert('Move Failed', msg, 'error');
          }
        };

        if (validation.willOverwrite) {
          showAppConfirm(
            'Overwrite Secret?',
            `A secret already exists at "${normalizedTarget}". Do you want to overwrite it?`,
            () => {
              performSaveAndMove(true);
            }
          );
          return;
        }

        await performSaveAndMove(false);
        return;
      }
    }

    try {
      setSyncStatus('syncing');
      if (dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault?.putEntry) {
        const entryId = !isCreatingNew && selectedSecretPath ? secretIdByPath[selectedSecretPath] || finalPath : finalPath;
        if (pendingImportFile) {
          if (!pendingImportFile.fileToken || !window.vault.writeBinary) {
            throw new Error(
              'Attach binary files via the file picker for Void Native / Age Git vaults (direct renderer paths are blocked).'
            );
          }
          await window.vault.putEntry(dataSourceVault.id, {
            id: entryId,
            path: finalPath,
            type: 'binary',
            tags: [],
            updatedAt: Date.now(),
            brokerable: false,
            secret: '',
            metadata: {
              ...activeSecret.metadata,
              filename: pendingImportFile.name,
              size: String(pendingImportFile.size),
              mimeType: pendingImportFile.type || 'application/octet-stream',
            },
            body: activeSecret.rawBody,
          });
          await window.vault.writeBinary(dataSourceVault.id, finalPath, pendingImportFile.fileToken);
          setPendingImportFile(null);
        } else {
          await window.vault.putEntry(dataSourceVault.id, {
            id: entryId,
            path: finalPath,
            type: isFileSecret ? 'binary' : 'login',
            tags: [],
            updatedAt: Date.now(),
            brokerable: false,
            secret: activeSecret.password,
            metadata: activeSecret.metadata,
            body: activeSecret.rawBody,
            ...(activeSecret.totpUri ? { totpUri: activeSecret.totpUri } : {}),
          });
          recordKnownTotpPath(finalPath, Boolean(activeSecret.totpUri));
        }
      } else if (window.gopass) {
        if (pendingImportFile) {
          await window.gopass.importBinarySecret(finalPath, pendingImportFile.path);
          setPendingImportFile(null);
        } else {
          await window.gopass.insertSecret(
            finalPath,
            activeSecret.password,
            activeSecret.metadata,
            activeSecret.rawBody,
            activeSecret.totpUri
          );
          recordKnownTotpPath(finalPath, Boolean(activeSecret.totpUri));
        }
      } else {
        return;
      }
      setIsEditing(false);
      setIsCreatingNew(false);
      setSelectedSecretPath(finalPath);
      setSecretWaitingForTouch(false);
      setSecretLoadError(null);
      setSecretLoadState('loaded');
      await loadSecretsList();
      setSyncStatus('clean');
    } catch (err: any) {
      console.error('Failed to save secret:', err);
      setSyncStatus('error');
      setSyncError(err.message || 'Failed to save secret');
    }
  };

  const handleStartVoidDropFromFooter = React.useCallback(
    async (req: VoidDropStartRequest) => {
      if (req.vaultPath) {
        const shortName = req.vaultPath.split('/').pop() || 'Secret';
        try {
          let payloadText = req.text ?? '';
          if (!payloadText) {
            const currentVault = dataSourceVaultRef.current;
            if (currentVault && currentVault.kind !== 'gopass' && window.vault?.getEntry) {
              const entryId = secretIdByPathRef.current[req.vaultPath] || req.vaultPath;
              const entry = await window.vault.getEntry(currentVault.id, entryId);
              payloadText = entry.body ? `${entry.secret}\n${entry.body}` : entry.secret || '';
            } else if (window.gopass?.getSecret) {
              const secret = await window.gopass.getSecret(req.vaultPath);
              payloadText = secret.rawBody
                ? `${secret.password}\n${secret.rawBody}`
                : secret.password || '';
            }
          }
          setVoidDropPrefill({
            id: Date.now(),
            text: payloadText,
            name: req.name || shortName,
            quickPreset: req.quickPreset ?? true,
            redactIntent: req.redactIntent,
          });
          setActiveTab('drop');
          return;
        } catch (err) {
          console.error('Failed to load secret for Void Drop prefill:', err);
          showToast('Opened Void Drop — select payload manually if decrypt was cancelled.');
          setVoidDropPrefill({
            id: Date.now(),
            text: '',
            name: req.name || shortName,
            quickPreset: req.quickPreset ?? true,
            redactIntent: req.redactIntent,
          });
          setActiveTab('drop');
          return;
        }
      }

      setVoidDropPrefill({
        id: Date.now(),
        text: req.text ?? '',
        name: req.name || req.file?.name || req.fileToken?.name || 'Void Drop',
        file: req.file,
        fileToken: req.fileToken,
        quickPreset: req.quickPreset ?? true,
        redactIntent: req.redactIntent,
      });
      setActiveTab('drop');
    },
    []
  );

  const handleImportBinaryFromFooter = React.useCallback(
    async (req: BinaryVaultImportRequest) => {
      const currentVault = dataSourceVaultRef.current;
      const sanitizedName = req.file.name.replace(/[/\\]+/g, '-').trim() || 'attachment';
      setActiveTab('vault');
      handleAddNewSecret();
      setNewSecretPath(`files/${sanitizedName}`);

      if (req.fileToken) {
        setPendingImportFile({
          path: '',
          name: req.fileToken.name,
          size: req.fileToken.size,
          type: req.file.type || 'application/octet-stream',
          fileToken: req.fileToken.token,
        });
        showToast(`Staged ${req.fileToken.name} — review path and click Save.`);
        return;
      }

      if (currentVault && currentVault.kind !== 'gopass') {
        if (window.fileTokens?.selectFile) {
          try {
            const tokenInfo = await window.fileTokens.selectFile();
            if (tokenInfo) {
              setNewSecretPath(`files/${tokenInfo.name.replace(/[/\\]+/g, '-').trim() || sanitizedName}`);
              setPendingImportFile({
                path: '',
                name: tokenInfo.name,
                size: tokenInfo.size,
                type: req.file.type || 'application/octet-stream',
                fileToken: tokenInfo.token,
              });
              showToast(`Attached ${tokenInfo.name} securely — review path and click Save.`);
              return;
            }
          } catch (err) {
            console.error('Failed to select file token for encrypted vault import:', err);
          }
        }
        showToast('Use the file picker to attach binaries to Void Native / Age Git vaults.');
        return;
      }

      if (req.filePath) {
        setPendingImportFile({
          path: req.filePath,
          name: req.file.name,
          size: req.file.size,
          type: req.file.type || 'application/octet-stream',
        });
        showToast(`Staged ${req.file.name} — review path and click Save.`);
      } else {
        showToast('Choose the file via the attachment button to finish importing.');
      }
    },
    [selectedStore, selectedFolder]
  );

  // Share via Void Drop from Vault
  const handleVoidDropSecret = async () => {
    if (!activeSecret || !selectedSecretPath) return;

    const payloadName = selectedSecretPath.split('/').pop() || 'Secret';
    if (!isFileSecret) {
      const textPayload = activeSecret.rawBody
        ? `${activeSecret.password}\n${activeSecret.rawBody}`
        : activeSecret.password;
      setVoidDropPrefill({
        id: Date.now(),
        text: textPayload,
        name: payloadName,
        quickPreset: true,
      });
      setActiveTab('drop');
      return;
    }

    try {
      const resolvedSignaling = resolveActiveSignalingConfig(config);
      const dbUrl = resolvedSignaling.databaseUrl;
      const apiKey = resolvedSignaling.apiKey;
      const sessionId = generateSecureId(16);
      const aesKeyHex = generateAesKeyHex();

      let dropName = payloadName;
      if (!binaryBase64) {
        showToast('File content is still loading. Please try again in a moment.');
        return;
      }
      const textPayload = binaryBase64;
      const size = getByteSize(binaryBase64);
      if (fileDetails && fileDetails.filename) {
        dropName = fileDetails.filename;
      }

      const expiresAt = Date.now() + 3600000; // Default: 1 hour for vault file shares

      const mimeType = detectFileMimeType({
        base64: binaryBase64,
        filename: dropName,
        declaredType: activeSecret.metadata['mimeType'] || fileDetails?.mimeType,
      });

      const newDrop = {
        sessionId,
        name: dropName,
        isFile: true,
        size,
        mimeType,
        created: Date.now(),
        expiresAt,
        url: buildVoidDropUrl(dbUrl, sessionId, aesKeyHex, apiKey),
        status: 'pending' as const,
        text: textPayload,
        aesKeyHex,
        maxAccess: 1,
        accessCount: 0,
      };

      if (window.voidDrop?.upsert) {
        await window.voidDrop.upsert(newDrop, binaryBase64);
      } else {
        throw new Error('Volatile RAM Void Drop store is unavailable.');
      }

      await window.clipboard.writeText(newDrop.url);
      showToast('Void Drop 1-time link copied to clipboard! (Expires in 1 hour)');
      setActiveTab('drop');
    } catch (err: any) {
      console.error('Failed to generate vault share link:', err);
      showToast('Failed to generate Void Drop link: ' + (err.message || String(err)));
    }
  };

  // Delete Secret
  const handleDeleteSecret = async (targetPath?: string) => {
    const pathToDelete = targetPath ?? selectedSecretPath;
    if (!pathToDelete) return;
    showAppConfirm(
      "Delete Secret",
      `Are you sure you want to delete secret ${pathToDelete}?`,
      async () => {
        try {
          setSyncStatus('syncing');
          if (dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault?.deleteEntry) {
            await window.vault.deleteEntry(
              dataSourceVault.id,
              secretIdByPath[pathToDelete] || pathToDelete
            );
          } else if (window.gopass) {
            await window.gopass.deleteSecret(pathToDelete);
          } else {
            return;
          }
          if (selectedSecretPath === pathToDelete) {
            cancelPendingSecretLoad({ clearSelection: true });
          }
          setSelectedSecretPaths((prev) => {
            if (!prev.has(pathToDelete)) return prev;
            const next = new Set(prev);
            next.delete(pathToDelete);
            return next;
          });
          await loadSecretsList();
          setSyncStatus('clean');
        } catch (err: any) {
          console.error('Failed to delete secret:', err);
          setSyncStatus('error');
          setSyncError(err.message || 'Failed to delete secret');
        }
      }
    );
  };

  // Folder drag-and-drop handlers (moving secrets from Pane 2 to Pane 1)
  const isSecretDragEvent = (e: React.DragEvent): boolean =>
    !isReadOnlyVault &&
    Array.from(e.dataTransfer?.types || []).some((t) => t.toLowerCase() === SECRET_DRAG_MIME);

  const handleFolderDragOver = (e: React.DragEvent, folderKey: string) => {
    if (!isSecretDragEvent(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    if (dropTargetFolder !== folderKey) {
      setDropTargetFolder(folderKey);
    }
    if (
      folderKey !== 'root' &&
      parentFolders.has(folderKey) &&
      collapsedFolders.has(folderKey) &&
      dragExpandFolderRef.current !== folderKey
    ) {
      clearDragExpandTimer();
      dragExpandFolderRef.current = folderKey;
      dragExpandTimerRef.current = setTimeout(() => {
        expandFolderKey(folderKey);
        dragExpandTimerRef.current = null;
        dragExpandFolderRef.current = null;
      }, 550);
    }
  };

  const handleFolderDragLeave = (folderKey: string) => {
    if (dropTargetFolder === folderKey) {
      setDropTargetFolder(null);
    }
    if (dragExpandFolderRef.current === folderKey) {
      clearDragExpandTimer();
    }
  };

  const handleFolderDrop = async (e: React.DragEvent, folderKey: string) => {
    e.preventDefault();
    clearDragExpandTimer();
    setDropTargetFolder(null);
    setDraggedSecrets([]);
    if (isReadOnlyVault) return;

    const raw = e.dataTransfer?.getData(SECRET_DRAG_MIME);
    if (!raw) return;

    let paths: string[] = [];
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        paths = parsed.filter((p): p is string => typeof p === 'string');
      }
    } catch {
      return;
    }
    if (paths.length === 0) return;

    const targetDir = resolveFullFolderPath(folderKey, selectedStore);
    const plan = planSecretsMoveToDirectory(paths, targetDir, secrets);
    if (!plan.valid) {
      if (plan.error && /already in that directory/i.test(plan.error)) {
        showToast(plan.error);
      } else {
        showAppAlert('Cannot Move', plan.error || 'Invalid move operation.', 'warning');
      }
      return;
    }

    if (plan.conflicts.length > 0) {
      showAppConfirm(
        'Overwrite Existing Secret?',
        `${plan.conflicts.length} existing secret(s) already exist in "${targetDir || 'Root'}":\n\n${plan.conflicts.join('\n')}\n\nDo you want to overwrite them?`,
        () => {
          executeMoves(plan.moves, true, { targetLabel: targetDir || 'Root' });
        }
      );
      return;
    }

    await executeMoves(plan.moves, false, { targetLabel: targetDir || 'Root' });
  };

  // Sync Secrets
  const handleSyncSecrets = async () => {
    try {
      setSyncStatus('syncing');
      if (dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault?.sync) {
        await window.vault.sync(dataSourceVault.id);
      } else if (window.gopass) {
        await window.gopass.syncSecrets();
      } else {
        return;
      }
      await loadSecretsList();
      setSyncStatus('clean');
    } catch (err: any) {
      console.error('Sync failed:', err);
      setSyncStatus('error');
      setSyncError(err.message || 'Git sync failed');
    }
  };

  // Password Generator Logic
  const handleGeneratePassword = () => {
    let result = '';
    if (passphraseGenerator) {
      // Generate phonetic passphrase
      const words = [
        'apple', 'banana', 'cherry', 'grape', 'orange', 'melon', 'berry',
        'alpha', 'bravo', 'charlie', 'delta', 'echo', 'foxtrot', 'golf',
        'happy', 'bright', 'sunset', 'forest', 'canyon', 'valley', 'river'
      ];
      const count = Math.max(3, Math.min(6, Math.floor(pwdLength / 4)));
      const chosen = [];
      for (let i = 0; i < count; i++) {
        chosen.push(words[Math.floor(Math.random() * words.length)]);
      }
      result = chosen.join('-');
    } else {
      let chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
      if (includeDigits) chars += '0123456789';
      if (includeSymbols) chars += '!@#$%^&*()_+-=[]{}|;:,.<>?';
      
      for (let i = 0; i < pwdLength; i++) {
        result += chars.charAt(Math.floor(Math.random() * chars.length));
      }
    }
    
    setActiveSecret((prev) => ({ ...prev, password: result }));
  };

  // Calculate local strength metrics (Entropy)
  const passwordStrength = useMemo(() => {
    const pwd = activeSecret.password;
    if (!pwd) return { label: 'Empty', color: '#999', entropy: 0 };
    
    let poolSize = 0;
    if (/[a-z]/.test(pwd)) poolSize += 26;
    if (/[A-Z]/.test(pwd)) poolSize += 26;
    if (/[0-9]/.test(pwd)) poolSize += 10;
    if (/[^a-zA-Z0-9]/.test(pwd)) poolSize += 32;

    const entropy = Math.round(pwd.length * Math.log2(poolSize || 1));
    
    if (entropy < 40) return { label: 'Weak', color: '#f44336', entropy };
    if (entropy < 65) return { label: 'Medium', color: '#ff9800', entropy };
    return { label: 'Strong', color: '#4caf50', entropy };
  }, [activeSecret.password]);

  // Recipient matrix loading
  const loadRecipients = async () => {
    // Mock or extract GPG recipients using gopass CLI config if necessary
    setRecipients(['GPG ID: David Rivera <d@duhruh.me> (Key: 60F4A2597C4CA693)']);
  };

  const handleSimulateUpdatesChange = (enabled: boolean) => {
    if (enabled) {
      handleCheckForUpdates(false);
    } else {
      setUpdateInfo({ updateAvailable: false });
    }
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    if (isEditing) {
      setDragOver(true);
    }
  };

  const handleDragLeave = () => {
    setDragOver(false);
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    if (!isEditing) return;

    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      const file = e.dataTransfer.files[0];
      const filePath = window.windowControl?.getPathForFile?.(file) || (file as any).path;
      if (filePath) {
        setPendingImportFile({
          path: filePath,
          name: file.name,
          size: file.size,
          type: file.type || 'application/octet-stream'
        });
        if (isCreatingNew && !newSecretPath) {
          let prefix = '';
          if (selectedStore !== 'all' && selectedStore !== 'root') {
            prefix = `${selectedStore}/`;
          }
          if (selectedFolder && selectedFolder !== 'root') {
            prefix += `${selectedFolder}/`;
          }
          setNewSecretPath(prefix + file.name);
        }
      }
    }
  };

  const handleInsertMarkdown = (syntax: 'bold' | 'italic' | 'h1' | 'h2' | 'link' | 'code' | 'list') => {
    const textarea = notesRef.current;
    if (!textarea) return;

    const start = textarea.selectionStart;
    const end = textarea.selectionEnd;
    const text = textarea.value;
    const selectedText = text.substring(start, end);

    let replacement = '';
    switch (syntax) {
      case 'bold':
        replacement = `**${selectedText || 'bold text'}**`;
        break;
      case 'italic':
        replacement = `*${selectedText || 'italic text'}*`;
        break;
      case 'h1':
        replacement = `# ${selectedText || 'Header 1'}`;
        break;
      case 'h2':
        replacement = `## ${selectedText || 'Header 2'}`;
        break;
      case 'link':
        replacement = `[${selectedText || 'Link Text'}](https://example.com)`;
        break;
      case 'code':
        replacement = `\`\`\`\n${selectedText || 'code block'}\n\`\`\``;
        break;
      case 'list':
        replacement = `- ${selectedText || 'list item'}`;
        break;
    }

    const newValue = text.substring(0, start) + replacement + text.substring(end);
    setActiveSecret(prev => ({ ...prev, rawBody: newValue }));

    setTimeout(() => {
      textarea.focus();
      textarea.setSelectionRange(start + replacement.length, start + replacement.length);
    }, 50);
  };

  const isDarkMode = theme.palette.mode === 'dark';

  // Helper to format center status bar text and action mode
  const getStatusInfo = () => {
    if (activeTab === 'briefing') {
      return { status: 'Briefing', pathText: 'Security Home' };
    }
    if (activeTab === 'integrations') {
      return { status: 'Integrations', pathText: 'AI Agents & Extensions' };
    }
    if (activeTab === 'audit') {
      return { status: 'Activity', pathText: 'Audit Log' };
    }
    if (activeTab === 'settings') {
      return { status: 'Settings', pathText: 'Preferences' };
    }
    if (activeTab === 'developer') {
      return { status: 'Developer', pathText: 'Developer Tools' };
    }
    if (isCreatingNew) {
      return { status: 'Creating', pathText: newSecretPath || 'New Secret' };
    }
    if (!selectedSecretPath) {
      return { status: 'Ready', pathText: 'Vault Locked' };
    }
    
    const status = isEditing ? 'Editing' : 'Viewing';
    if (selectedSecretPath.length > 35) {
      const parts = selectedSecretPath.split('/');
      if (parts.length > 2) {
        return { status, pathText: `${parts[0]}/.../${parts[parts.length - 1]}` };
      }
    }
    return { status, pathText: selectedSecretPath };
  };

  const statusInfo = getStatusInfo();
  const dashboardAmbientState = resolveAmbientState({});

  return (
    <Box
      data-ambient-state={dashboardAmbientState}
      sx={{
        display: 'flex',
        flexDirection: 'column',
        height: '100vh',
        width: '100vw',
        overflow: 'hidden',
        position: 'relative',
        backgroundColor: 'var(--color-canvas)',
      }}
    >
      <SeasonalOverlay
        surface="dashboard"
        config={config}
        isDarkMode={isDarkMode}
        forcedIdleLevel={config.developer?.enabled ? seasonalIdleOverride : null}
      />
      
      {/* Window custom title bar */}
      <Box
        className={`window-titlebar${(fileMenuAnchor || editMenuAnchor || helpMenuAnchor) ? ' window-titlebar--menu-open' : ''}`}
        sx={{
          position: 'relative',
        }}
      >
        <Box className="window-titlebar-left">
          <VoidLockup
            variant="horizontal"
            adaptive
            active={syncStatus === 'syncing' || isUpdating}
            animated={syncStatus === 'syncing' || isUpdating}
            height={22}
            isDarkMode={isDarkMode}
            label="Void"
            onClick={handleLogoClick}
            style={{ marginRight: 16 }}
          />
          
          {/* Custom Menu Bar Options */}
          <Box className="window-titlebar-menu" sx={{ display: 'flex', gap: 0.5, WebkitAppRegion: 'no-drag' }}>
            <Button
              size="small"
              onClick={(e) => setFileMenuAnchor(e.currentTarget)}
              sx={{
                px: 1.5,
                py: 0.25,
                minWidth: 'auto',
                fontSize: '12px',
                color: 'var(--color-on-surface-variant)',
                borderRadius: '6px',
                height: '26px',
                fontWeight: 500,
                textTransform: 'none',
                backgroundColor: 'transparent',
                '&:hover': {
                  backgroundColor: 'rgba(103, 80, 164, 0.08)',
                  color: 'var(--color-on-surface)',
                }
              }}
            >
              File
            </Button>
            <Button
              size="small"
              onClick={(e) => setEditMenuAnchor(e.currentTarget)}
              sx={{
                px: 1.5,
                py: 0.25,
                minWidth: 'auto',
                fontSize: '12px',
                color: 'var(--color-on-surface-variant)',
                borderRadius: '6px',
                height: '26px',
                fontWeight: 500,
                textTransform: 'none',
                backgroundColor: 'transparent',
                '&:hover': {
                  backgroundColor: 'rgba(103, 80, 164, 0.08)',
                  color: 'var(--color-on-surface)',
                }
              }}
            >
              Edit
            </Button>
            <Button
              size="small"
              onClick={(e) => setHelpMenuAnchor(e.currentTarget)}
              sx={{
                px: 1.5,
                py: 0.25,
                minWidth: 'auto',
                fontSize: '12px',
                color: 'var(--color-on-surface-variant)',
                borderRadius: '6px',
                height: '26px',
                fontWeight: 500,
                textTransform: 'none',
                backgroundColor: 'transparent',
                '&:hover': {
                  backgroundColor: 'rgba(103, 80, 164, 0.08)',
                  color: 'var(--color-on-surface)',
                }
              }}
            >
              Help
            </Button>
            {config.developer?.enabled &&
              config.developer?.preview_holiday &&
              config.developer.preview_holiday !== 'auto' &&
              (config.developer.preview_holiday === 'none' || isHolidayId(config.developer.preview_holiday)) && (
                <Button
                  size="small"
                  data-testid="holiday-preview-indicator"
                  onClick={() => {
                    setDeveloperCategory('holidays');
                    setActiveTab('developer');
                  }}
                  sx={{
                    ml: 0.5,
                    px: 1.25,
                    py: 0.25,
                    minWidth: 'auto',
                    fontSize: '11px',
                    fontWeight: 600,
                    color: 'var(--color-primary)',
                    backgroundColor: 'rgba(103, 80, 164, 0.12)',
                    border: '1px solid rgba(103, 80, 164, 0.28)',
                    borderRadius: '999px',
                    height: '22px',
                    textTransform: 'none',
                    '&:hover': {
                      backgroundColor: 'rgba(103, 80, 164, 0.2)',
                    }
                  }}
                >
                  {config.developer.preview_holiday === 'none'
                    ? 'Holiday: Forced Off'
                    : `Preview: ${SEASONAL_EVENTS_BY_ID[config.developer.preview_holiday].name}`}
                </Button>
              )}
          </Box>
        </Box>

        {/* Explicit flex drag region spanning empty titlebar space (including above Pane 2) */}
        <Box className="window-titlebar-drag-region" data-testid="window-titlebar-drag-region" />
        
        <Box className="window-titlebar-right">
          <Button
            size="small"
            data-testid="topbar-quick-access-btn"
            startIcon={<SearchIcon sx={{ fontSize: 15 }} />}
            onClick={() => void window.windowControl?.showQuickAccess?.()}
            sx={{
              px: 1.25,
              py: 0.25,
              minWidth: 'auto',
              fontSize: '11.5px',
              fontWeight: 500,
              color: 'var(--color-on-surface-variant)',
              backgroundColor: 'rgba(103, 80, 164, 0.08)',
              border: '1px solid var(--specular-edge)',
              borderRadius: '999px',
              height: '24px',
              textTransform: 'none',
              whiteSpace: 'nowrap',
              '&:hover': {
                backgroundColor: 'rgba(103, 80, 164, 0.16)',
                color: 'var(--color-on-surface)',
              },
            }}
          >
            Search / Commands
            <Box
              component="span"
              sx={{
                ml: 0.75,
                fontFamily: 'var(--font-mono)',
                fontSize: '10px',
                opacity: 0.75,
              }}
            >
              {(config.application?.global_hotkey || 'Ctrl+Shift+P')
                .replace(/CommandOrControl/g, 'Ctrl')
                .replace(/Control/g, 'Ctrl')}
            </Box>
          </Button>
          {updateInfo?.updateAvailable && (
            <Button
              className="pulse"
              onClick={() => setUpdateDialogOpen(true)}
              sx={{
                mr: 2,
                px: 1.5,
                py: 0.5,
                minWidth: 'auto',
                fontSize: '11px',
                fontWeight: 600,
                color: 'var(--color-on-success)',
                backgroundColor: 'var(--color-success)',
                borderRadius: '20px',
                height: '24px',
                textTransform: 'none',
                transition: 'background-color var(--transition-short)',
                '&:hover': {
                  backgroundColor: 'var(--color-success-container)',
                  color: 'var(--color-on-success-container)',
                }
              }}
            >
              {updatePhase === 'ready'
                ? 'Restart to Update'
                : updatePhase === 'downloading'
                ? `Downloading ${downloadProgress ?? 0}%`
                : 'Update Available'}
            </Button>
          )}
          <Box className="window-titlebar-controls">
            <Box className="window-titlebar-btn" onClick={() => window.windowControl.minimize()}>
              <svg width="10" height="1" viewBox="0 0 10 1"><line x1="0" y1="0.5" x2="10" y2="0.5" stroke="currentColor" strokeWidth="1.5"/></svg>
            </Box>
            <Box className="window-titlebar-btn" onClick={() => window.windowControl.maximize()}>
              <svg width="10" height="10" viewBox="0 0 10 10"><rect x="1" y="1" width="8" height="8" fill="none" stroke="currentColor" strokeWidth="1.5"/></svg>
            </Box>
            <Box className="window-titlebar-btn close" onClick={() => window.windowControl.close()}>
              <svg width="10" height="10" viewBox="0 0 10 10"><path d="M 1,1 L 9,9 M 9,1 L 1,9" fill="none" stroke="currentColor" strokeWidth="1.5"/></svg>
            </Box>
          </Box>
        </Box>

        {/* Center Section: Active Secret Status */}
        {statusInfo && (
          <Box
            className="window-titlebar-center"
            sx={{
              display: 'flex',
              alignItems: 'center',
              gap: 1.5,
              position: 'absolute',
              left: '50%',
              top: '50%',
              transform: 'translate(-50%, -50%)',
              pointerEvents: 'none',
              userSelect: 'none',
              zIndex: 5,
              whiteSpace: 'nowrap'
            }}
          >
            <Box
              sx={{
                fontSize: '10px',
                fontWeight: 700,
                textTransform: 'uppercase',
                letterSpacing: '0.08em',
                px: 1,
                py: 0.25,
                borderRadius: '4px',
                backgroundColor: statusInfo.status === 'Viewing'
                  ? 'rgba(103, 80, 164, 0.08)'
                  : statusInfo.status === 'Editing'
                    ? 'rgba(235, 143, 111, 0.15)'
                    : statusInfo.status === 'Creating'
                      ? 'rgba(56, 238, 154, 0.15)'
                      : 'rgba(103, 80, 164, 0.08)',
                color: statusInfo.status === 'Viewing'
                  ? 'var(--color-primary)'
                  : statusInfo.status === 'Editing'
                    ? '#eb8f6f'
                    : statusInfo.status === 'Creating'
                      ? '#38ee9a'
                      : 'var(--color-primary)',
                border: '1px solid currentColor',
                lineHeight: 1
              }}
            >
              {statusInfo.status}
            </Box>
            <Typography
              sx={{
                fontFamily: 'var(--font-heading)',
                fontSize: '12px',
                fontWeight: 600,
                color: 'var(--color-on-surface)',
                letterSpacing: '-0.01em'
              }}
            >
              {statusInfo.pathText}
            </Typography>
          </Box>
        )}
      </Box>

      {/* Crash-recovery banner if a previous migration downgraded YubiKey OpenPGP DEC touch */}
      {config?.pending_migration_touch_restore && !migrationWizardOpen && (
        <Alert
          severity="warning"
          data-testid="pending-touch-restore-banner"
          sx={{
            borderRadius: 0,
            py: 0.5,
            alignItems: 'center',
            flexShrink: 0,
          }}
          action={
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
              {config.pending_migration_touch_restore.method === 'ykman' && (
                <TextField
                  size="small"
                  type="password"
                  autoComplete="off"
                  placeholder="Admin PIN"
                  value={pendingRestoreAdminPin}
                  onChange={(e) => setPendingRestoreAdminPin(e.target.value)}
                  inputProps={{ 'aria-label': 'YubiKey OpenPGP Admin PIN' }}
                  sx={{ width: 130, backgroundColor: 'rgba(255,255,255,0.6)', borderRadius: '6px' }}
                />
              )}
              <Button
                size="small"
                color="warning"
                variant="contained"
                disabled={pendingRestoreBusy}
                onClick={async () => {
                  if (!window.vault?.restoreMigrationYubiKeyTouch) return;
                  setPendingRestoreBusy(true);
                  setPendingRestoreError('');
                  try {
                    const res = await window.vault.restoreMigrationYubiKeyTouch(
                      pendingRestoreAdminPin ? { adminPin: pendingRestoreAdminPin } : undefined
                    );
                    if (res.ok) {
                      setPendingRestoreAdminPin('');
                      setConfig((prev) =>
                        prev ? { ...prev, pending_migration_touch_restore: null } : prev
                      );
                    } else {
                      setPendingRestoreError(res.error || 'Failed to restore YubiKey touch policy.');
                    }
                  } catch (err: any) {
                    setPendingRestoreError(
                      err?.message || 'Failed to restore YubiKey touch policy.'
                    );
                  } finally {
                    setPendingRestoreBusy(false);
                  }
                }}
                sx={{ textTransform: 'none', borderRadius: '8px', whiteSpace: 'nowrap' }}
              >
                {pendingRestoreBusy ? 'Restoring…' : 'Restore YubiKey Touch (on)'}
              </Button>
            </Box>
          }
        >
          <Typography variant="caption" sx={{ fontWeight: 600 }}>
            A previous migration temporarily lowered your YubiKey OpenPGP decrypt touch policy from <code>on</code>. Restore it now to re-enable touch protection.
          </Typography>
          {pendingRestoreError && (
            <Typography variant="caption" color="error" sx={{ display: 'block' }}>
              {pendingRestoreError}
            </Typography>
          )}
        </Alert>
      )}

      {/* Rest of the Dashboard layout */}
      <Box className="window-content" sx={{ display: 'flex', flex: 1, overflow: 'hidden', backgroundColor: 'var(--color-surface-variant)' }}>
        
        {/* Navigation Rail (Sidebar) */}
        <Box
          sx={{
            width: '56px',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            py: 2,
            gap: 2,
            backgroundColor: 'var(--color-surface-variant)',
            flexShrink: 0,
          }}
        >
          <Tooltip title="Security Briefing" placement="right">
            <IconButton
              aria-label="Security Briefing"
              onClick={() => handleSelectHomeView('briefing')}
              sx={{
                borderRadius: '12px',
                width: '40px',
                height: '40px',
                backgroundColor: activeTab === 'briefing' ? 'var(--color-primary-container)' : 'transparent',
                color: activeTab === 'briefing' ? 'var(--color-on-primary-container)' : 'var(--color-on-surface-variant)',
                '&:hover': {
                  backgroundColor: activeTab === 'briefing' ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                },
              }}
            >
              <ShieldIcon sx={{ fontSize: '20px' }} />
            </IconButton>
          </Tooltip>

          <Tooltip title="Secrets Vault" placement="right">
            <IconButton
              aria-label="Secrets Vault"
              onClick={() => handleSelectHomeView('vault')}
              sx={{
                borderRadius: '12px',
                width: '40px',
                height: '40px',
                backgroundColor: activeTab === 'vault' ? 'var(--color-primary-container)' : 'transparent',
                color: activeTab === 'vault' ? 'var(--color-on-primary-container)' : 'var(--color-on-surface-variant)',
                '&:hover': {
                  backgroundColor: activeTab === 'vault' ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                },
              }}
            >
              <KeyIcon sx={{ fontSize: '20px' }} />
            </IconButton>
          </Tooltip>

          <Tooltip title="Void Drop" placement="right">
            <IconButton
              aria-label="Void Drop"
              onClick={() => setActiveTab('drop')}
              sx={{
                borderRadius: '12px',
                width: '40px',
                height: '40px',
                backgroundColor: activeTab === 'drop' ? 'var(--color-primary-container)' : 'transparent',
                color: activeTab === 'drop' ? 'var(--color-on-primary-container)' : 'var(--color-on-surface-variant)',
                '&:hover': {
                  backgroundColor: activeTab === 'drop' ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                },
              }}
            >
              <AttachFileIcon sx={{ fontSize: '20px' }} />
            </IconButton>
          </Tooltip>

          <Tooltip title="Integrations & AI Agents" placement="right">
            <IconButton
              aria-label="Integrations & AI Agents"
              data-testid="nav-integrations-btn"
              onClick={() => setActiveTab('integrations')}
              sx={{
                borderRadius: '12px',
                width: '40px',
                height: '40px',
                backgroundColor: activeTab === 'integrations' ? 'var(--color-primary-container)' : 'transparent',
                color: activeTab === 'integrations' ? 'var(--color-on-primary-container)' : 'var(--color-on-surface-variant)',
                '&:hover': {
                  backgroundColor: activeTab === 'integrations' ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                },
              }}
            >
              <HubIcon sx={{ fontSize: '20px' }} />
            </IconButton>
          </Tooltip>

          <Tooltip title="Activity Log" placement="right">
            <IconButton
              aria-label="Activity Log"
              onClick={() => setActiveTab('audit')}
              sx={{
                borderRadius: '12px',
                width: '40px',
                height: '40px',
                backgroundColor: activeTab === 'audit' ? 'var(--color-primary-container)' : 'transparent',
                color: activeTab === 'audit' ? 'var(--color-on-primary-container)' : 'var(--color-on-surface-variant)',
                '&:hover': {
                  backgroundColor: activeTab === 'audit' ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                },
              }}
            >
              <HistoryIcon sx={{ fontSize: '20px' }} />
            </IconButton>
          </Tooltip>

          {/* Bottom pinned nav controls */}
          <Box
            sx={{
              mt: 'auto',
              display: 'flex',
              flexDirection: 'column',
              alignItems: 'center',
              gap: 1.5,
            }}
          >
            {config.developer?.enabled && (
              <Tooltip title="Developer" placement="right">
                <IconButton
                  aria-label="Developer"
                  onClick={() => setActiveTab('developer')}
                  sx={{
                    borderRadius: '12px',
                    width: '40px',
                    height: '40px',
                    backgroundColor: activeTab === 'developer' ? 'var(--color-primary-container)' : 'transparent',
                    color: activeTab === 'developer' ? 'var(--color-on-primary-container)' : 'var(--color-primary)',
                    '&:hover': {
                      backgroundColor: activeTab === 'developer' ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                    },
                  }}
                >
                  <CodeIcon sx={{ fontSize: '20px' }} />
                </IconButton>
              </Tooltip>
            )}

            <Tooltip title="Settings" placement="right">
              <IconButton
                aria-label="Settings"
                onClick={() => setActiveTab('settings')}
                sx={{
                  borderRadius: '12px',
                  width: '40px',
                  height: '40px',
                  backgroundColor: activeTab === 'settings' ? 'var(--color-primary-container)' : 'transparent',
                  color: activeTab === 'settings' ? 'var(--color-on-primary-container)' : 'var(--color-on-surface-variant)',
                  '&:hover': {
                    backgroundColor: activeTab === 'settings' ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                  },
                }}
              >
                <SettingsIcon sx={{ fontSize: '20px' }} />
              </IconButton>
            </Tooltip>
          </Box>
        </Box>

        {/* Main Content Area Container */}
        <Box
          sx={{
            flex: 1,
            display: 'flex',
            flexDirection: 'column',
            position: 'relative',
            minHeight: 0,
            overflow: 'hidden',
            backgroundColor: 'var(--color-surface)',
            borderTopLeftRadius: '16px',
            borderLeft: '1px solid var(--glass-border)',
            borderTop: '1px solid var(--glass-border)',
          }}
        >
          {activeTab === 'briefing' && (
            <SecurityBriefingHome
              isDarkMode={isDarkMode}
              onOpenVaultInspector={(options) => handleSelectHomeView('vault', options)}
              onNavigateTab={(tab) => setActiveTab(tab)}
              onOpenDropAnything={() => singularityFooterRef.current?.focus({ expand: true })}
            />
          )}
          <Box sx={{ display: activeTab === 'vault' ? 'flex' : 'none', flex: 1, minHeight: 0, overflow: 'hidden' }}>
            {/* PANE 1: Navigation Tree (Left Pane) */}
      <Box
        sx={{
          width: '260px',
          borderRight: '1px solid var(--specular-edge)',
          display: 'flex',
          flexDirection: 'column',
          backgroundColor: 'var(--color-pane-folders)',
        }}
      >
        {/* Store Selector */}
        <Box sx={{ display: 'flex', gap: 1, px: 2, pt: 2, pb: 1.5, alignItems: 'center' }}>
          <TextField
            select
            fullWidth
            size="small"
            label="Store / Mount"
            value={selectedStore}
            onChange={(e) => {
              const nextStore = e.target.value;
              cancelPendingSecretLoad({ clearSelection: true });
              setSelectedStore(nextStore);
              setSelectedFolder(null);
              loadSecretsList(nextStore, vaultsRef.current, { allowLockedIndex: true });
            }}
            SelectProps={{
              native: true,
            }}
            sx={{
              '& .MuiInputBase-input': { fontSize: '13px', py: '6px' },
              '& .MuiInputLabel-root': { fontSize: '13px' }
            }}
          >
            <option value="all">All Stores</option>
            {mounts.map((m) => (
              <option key={m.alias} value={m.alias}>
                {m.alias === 'root' ? 'Root Store' : m.alias}
              </option>
            ))}
            {vaults
              .filter((v) => v.kind !== 'gopass')
              .map((v) => (
                <option key={`vault-${v.id}`} value={v.id}>
                  {`${v.alias} (${v.kind === 'void-native' ? 'Void Native' : 'Age Git'})`}
                </option>
              ))}
          </TextField>
          <Tooltip title="Google Authenticator Sync (Import / Export TOTP)">
            <IconButton
              size="small"
              aria-label="Google Authenticator Sync"
              onClick={() => setTotpMigrationOpen(true)}
              sx={{ border: '1px solid var(--color-surface-variant)', borderRadius: '8px', p: '6px' }}
            >
              <QrCodeIcon fontSize="small" />
            </IconButton>
          </Tooltip>
          <Tooltip title="Manage Mounts / Stores">
            <IconButton 
              size="small" 
              aria-label="Manage Mounts"
              onClick={() => {
                setVaultManagerInitialTab(0);
                setManageMountsOpen(true);
              }}
              sx={{ border: '1px solid var(--color-surface-variant)', borderRadius: '8px', p: '6px' }}
            >
              <TuneIcon fontSize="small" />
            </IconButton>
          </Tooltip>
        </Box>

        {/* Active vault badge — strictly reflects dataSourceVault whose rows are displayed */}
        {dataSourceVault && (
          <Box sx={{ px: 2, pb: 1.25, display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 0.75, flexWrap: 'wrap' }}>
            <Chip
              size="small"
              label={getVaultKindBadge(dataSourceVault.kind).label}
              color={getVaultKindBadge(dataSourceVault.kind).color}
              sx={{ height: 20, fontSize: '0.68rem', fontWeight: 600 }}
            />
            {dataSourceVault.kind === 'gopass' && (
              <Button
                size="small"
                variant="text"
                onClick={() => openMigrationWizard(dataSourceVault.id)}
                sx={{ fontSize: '11px', py: 0, px: 0.75, minWidth: 'auto', textTransform: 'none' }}
              >
                Upgrade to Age PQ
              </Button>
            )}
          </Box>
        )}

        {/* Locked encrypted-index vault notice inside sidebar */}
        {dataSourceVault &&
          (vaultIndexState === 'locked' ||
            vaultIndexState === 'unlocking' ||
            vaultIndexState === 'error') && (
            <Box
              data-testid="vault-locked-sidebar-card"
              sx={{
                mx: 2,
                mb: 1.25,
                p: 1.25,
                borderRadius: '10px',
                border: '1px solid var(--color-surface-variant)',
                backgroundColor: 'rgba(103, 80, 164, 0.06)',
                display: 'flex',
                flexDirection: 'column',
                gap: 0.75,
              }}
            >
              <Typography variant="caption" sx={{ fontWeight: 600 }}>
                {vaultIndexState === 'unlocking'
                  ? `Unlocking ${dataSourceVault.alias}…`
                  : `${dataSourceVault.alias} is locked`}
              </Typography>
              <Button
                size="small"
                variant="contained"
                disabled={vaultIndexState === 'unlocking'}
                onClick={() =>
                  void loadSecretsList(dataSourceVault.id, vaultsRef.current, {
                    allowLockedIndex: true,
                  })
                }
                sx={{ textTransform: 'none', borderRadius: '8px', py: 0.35 }}
              >
                {vaultIndexState === 'unlocking' ? 'Unlocking…' : 'Unlock'}
              </Button>
            </Box>
          )}

        <Box sx={{ padding: '0 16px 12px 16px', display: 'flex', gap: 0.75, alignItems: 'center' }}>
          <TextField
            size="small"
            fullWidth
            placeholder="Filter folders..."
            value={folderQuery}
            onChange={(e) => setFolderQuery(e.target.value)}
            InputProps={{
              startAdornment: (
                <InputAdornment position="start">
                  <SearchIcon fontSize="small" sx={{ color: 'var(--color-outline)' }} />
                </InputAdornment>
              ),
            }}
          />
          <Tooltip title={allParentsCollapsed ? 'Expand all folders' : 'Collapse all folders'}>
            <span>
              <IconButton
                size="small"
                aria-label={allParentsCollapsed ? 'Expand all folders' : 'Collapse all folders'}
                disabled={parentFolders.size === 0}
                onClick={handleToggleAllFolders}
                sx={{
                  border: '1px solid var(--color-surface-variant)',
                  borderRadius: '8px',
                  p: '6px',
                }}
              >
                {allParentsCollapsed ? (
                  <UnfoldMoreIcon fontSize="small" />
                ) : (
                  <UnfoldLessIcon fontSize="small" />
                )}
              </IconButton>
            </span>
          </Tooltip>
        </Box>

        <Box sx={{ px: 2, pb: 1.25, display: 'flex', flexDirection: 'column', gap: 0.75 }}>
          <Button
            size="small"
            fullWidth
            variant="outlined"
            startIcon={<CleaningServicesIcon fontSize="small" />}
            disabled={!dataSourceVault && vaults.length === 0}
            onClick={() => setVaultCleanupOpen(true)}
            sx={{
              textTransform: 'none',
              borderRadius: '8px',
              fontSize: '12px',
              py: '4px',
            }}
          >
            Vault Cleanup
          </Button>
          <Button
            size="small"
            fullWidth
            variant="outlined"
            startIcon={<HealthAndSafetyIcon fontSize="small" />}
            onClick={() => setSecurityWorkflowsOpen(true)}
            data-testid="open-security-workflows-btn"
            sx={{
              textTransform: 'none',
              borderRadius: '8px',
              fontSize: '12px',
              py: '4px',
            }}
          >
            Security Workflows
          </Button>
        </Box>

        <Divider />

        <List sx={{ flex: 1, overflowY: 'auto', padding: '8px' }}>
          {/* Static Navigation Items */}
          <ListItem
            className={`nav-tree-item ${selectedFolder === null ? 'selected' : ''}`}
            onClick={() => setSelectedFolder(null)}
            sx={{
              pl: '12px',
              backgroundColor: selectedFolder === null ? 'var(--color-primary-container)' : 'transparent',
              color: selectedFolder === null ? 'var(--color-on-primary-container)' : 'inherit',
              borderRadius: '100px',
              mb: '2px',
              cursor: 'pointer',
              '&:hover': {
                backgroundColor: selectedFolder === null ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
              },
            }}
          >
            <ListItemIcon sx={{ minWidth: '32px', color: selectedFolder === null ? 'var(--color-primary)' : 'var(--color-outline)' }}>
              <KeyIcon fontSize="small" />
            </ListItemIcon>
            <ListItemText
              primary="All Secrets"
              primaryTypographyProps={{ fontSize: '13px', fontWeight: selectedFolder === null ? 500 : 400 }}
            />
          </ListItem>

          <ListItem
            className={`nav-tree-item ${selectedFolder === 'root' ? 'selected' : ''}`}
            onClick={() => setSelectedFolder('root')}
            onDragOver={(e) => handleFolderDragOver(e, 'root')}
            onDragLeave={() => handleFolderDragLeave('root')}
            onDrop={(e) => handleFolderDrop(e, 'root')}
            sx={{
              pl: '12px',
              backgroundColor:
                dropTargetFolder === 'root'
                  ? 'var(--color-primary-container)'
                  : selectedFolder === 'root'
                    ? 'var(--color-primary-container)'
                    : 'transparent',
              outline: dropTargetFolder === 'root' ? '2px dashed var(--color-primary)' : 'none',
              color: selectedFolder === 'root' ? 'var(--color-on-primary-container)' : 'inherit',
              borderRadius: '100px',
              mb: '2px',
              cursor: 'pointer',
              '&:hover': {
                backgroundColor: selectedFolder === 'root' ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
              },
            }}
          >
            <ListItemIcon sx={{ minWidth: '32px', color: selectedFolder === 'root' ? 'var(--color-primary)' : 'var(--color-outline)' }}>
              <FolderIcon fontSize="small" />
            </ListItemIcon>
            <ListItemText
              primary="Uncategorized (Root)"
              primaryTypographyProps={{ fontSize: '13px', fontWeight: selectedFolder === 'root' ? 500 : 400 }}
            />
          </ListItem>

          <Divider sx={{ my: 1 }} />

          {/* Computed Folder Tree */}
          {folders.map((folder) => {
            const isSelected = selectedFolder === folder;
            const isDropTarget = dropTargetFolder === folder;
            const displayName = folder.split('/').pop();
            const depth = folder.split('/').length - 1;
            const hasChildren = parentFolders.has(folder);
            const isCollapsed = !folderQuery.trim() && collapsedFolders.has(folder);
            const fullFolderPath = resolveFullFolderPath(folder, selectedStore);
            const isGopassStore = !dataSourceVault || dataSourceVault.kind === 'gopass';
            const isMountRoot =
              isGopassStore && selectedStore === 'all' && subMountAliases.has(fullFolderPath);

            return (
              <ListItem
                key={folder}
                className={`nav-tree-item ${isSelected ? 'selected' : ''}`}
                onClick={() => setSelectedFolder(isSelected ? null : folder)}
                onDoubleClick={() => {
                  if (hasChildren) {
                    toggleFolderCollapsed(folder);
                  }
                }}
                onContextMenu={(e) => {
                  e.preventDefault();
                  setFolderContextMenu({
                    mouseX: e.clientX + 2,
                    mouseY: e.clientY - 6,
                    folderKey: folder,
                    fullFolderPath,
                  });
                }}
                onDragOver={(e) => handleFolderDragOver(e, folder)}
                onDragLeave={() => handleFolderDragLeave(folder)}
                onDrop={(e) => handleFolderDrop(e, folder)}
                sx={{
                  pl: `${depth * 14 + 8}px`,
                  pr: '6px',
                  backgroundColor: isDropTarget
                    ? 'var(--color-primary-container)'
                    : isSelected
                      ? 'var(--color-primary-container)'
                      : 'transparent',
                  outline: isDropTarget ? '2px dashed var(--color-primary)' : 'none',
                  color: isSelected ? 'var(--color-on-primary-container)' : 'inherit',
                  borderRadius: '100px',
                  mb: '2px',
                  cursor: 'pointer',
                  '& .move-row-action': {
                    opacity: 0,
                    transition: 'opacity 150ms',
                  },
                  '&:hover': {
                    backgroundColor: isSelected ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                  },
                  '&:hover .move-row-action, &:focus-within .move-row-action': {
                    opacity: 1,
                  },
                }}
              >
                {hasChildren ? (
                  <IconButton
                    size="small"
                    aria-label={isCollapsed ? `Expand ${displayName}` : `Collapse ${displayName}`}
                    aria-expanded={!isCollapsed}
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleFolderCollapsed(folder);
                    }}
                    sx={{
                      p: '2px',
                      mr: 0.25,
                      width: 20,
                      height: 20,
                      color: 'var(--color-outline)',
                      flexShrink: 0,
                    }}
                  >
                    <ChevronRightIcon
                      sx={{
                        fontSize: '16px',
                        transform: isCollapsed ? 'rotate(0deg)' : 'rotate(90deg)',
                        transition: 'transform 150ms ease',
                      }}
                    />
                  </IconButton>
                ) : (
                  <Box sx={{ width: 20, mr: 0.25, flexShrink: 0 }} />
                )}
                <ListItemIcon sx={{ minWidth: '28px', color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)' }}>
                  {isSelected || (hasChildren && !isCollapsed) ? (
                    <OpenFolderIcon fontSize="small" />
                  ) : (
                    <FolderIcon fontSize="small" />
                  )}
                </ListItemIcon>
                <ListItemText
                  primary={displayName}
                  primaryTypographyProps={{ fontSize: '13px', fontWeight: isSelected ? 500 : 400 }}
                />
                {!isMountRoot && !isReadOnlyVault && (
                  <Tooltip title="Rename or move folder" placement="right">
                    <IconButton
                      size="small"
                      aria-label="Rename or move folder"
                      className="move-row-action"
                      onClick={(e) => {
                        e.stopPropagation();
                        setMoveDialogMode({ kind: 'folder', folderPath: fullFolderPath });
                      }}
                      sx={{ p: '4px' }}
                    >
                      <DriveFileRenameOutlineIcon sx={{ fontSize: '15px' }} />
                    </IconButton>
                  </Tooltip>
                )}
              </ListItem>
            );
          })}
        </List>
      </Box>

      {/* PANE 2: Secrets List View (Middle Pane) */}
      <Box
        sx={{
          width: '280px',
          borderRight: '1px solid var(--specular-edge)',
          display: 'flex',
          flexDirection: 'column',
          backgroundColor: 'var(--color-pane-list)',
        }}
      >
        <Box sx={{ px: 2, pt: 2, display: 'flex', flexDirection: 'column', gap: 1 }}>
          {/* Breadcrumbs Row */}
          <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 0.5, minHeight: '20px' }}>
            <Typography 
              variant="caption" 
              onClick={() => setSelectedFolder(null)}
              sx={{ 
                cursor: 'pointer', 
                color: 'var(--color-primary)', 
                fontWeight: 600,
                fontSize: '11px',
                '&:hover': { textDecoration: 'underline' } 
              }}
            >
              {selectedStore === 'all' ? 'All Stores' : selectedStore === 'root' ? 'Root Store' : selectedStore}
            </Typography>
            {selectedFolder && selectedFolder !== 'root' && selectedFolder.split('/').map((part, index, arr) => {
              const folderPath = arr.slice(0, index + 1).join('/');
              return (
                <React.Fragment key={folderPath}>
                  <Typography variant="caption" color="text.secondary" sx={{ fontSize: '10px' }}>/</Typography>
                  <Typography 
                    variant="caption" 
                    onClick={() => {
                      expandAncestorsOf(folderPath);
                      setSelectedFolder(folderPath);
                    }}
                    sx={{ 
                      cursor: 'pointer', 
                      color: 'var(--color-primary)',
                      fontWeight: 500,
                      fontSize: '11px',
                      '&:hover': { textDecoration: 'underline' } 
                    }}
                  >
                    {part}
                  </Typography>
                </React.Fragment>
              );
            })}
            {selectedFolder === 'root' && (
              <>
                <Typography variant="caption" color="text.secondary" sx={{ fontSize: '10px' }}>/</Typography>
                <Typography variant="caption" color="text.secondary" sx={{ fontSize: '11px' }}>Root</Typography>
              </>
            )}
          </Box>

          <Box sx={{ display: 'flex', gap: 1, pb: 1 }}>
            <TextField
              size="small"
              fullWidth
              placeholder="Search secrets..."
              value={secretQuery}
              onChange={(e) => setSecretQuery(e.target.value)}
              InputProps={{
                startAdornment: (
                  <InputAdornment position="start">
                    <SearchIcon fontSize="small" sx={{ color: 'var(--color-outline)' }} />
                  </InputAdornment>
                ),
              }}
            />
            <IconButton color="primary" onClick={() => handleAddNewSecret()}>
              <AddIcon />
            </IconButton>
          </Box>
        </Box>

        <Divider />

        {/* Multi-select bulk action bar */}
        {!isReadOnlyVault && selectedSecretPaths.size > 1 && (
          <Box
            sx={{
              px: 1.5,
              py: 1,
              display: 'flex',
              alignItems: 'center',
              gap: 1,
              backgroundColor: 'var(--color-primary-container)',
              color: 'var(--color-on-primary-container)',
              borderBottom: '1px solid var(--color-surface-variant)',
            }}
          >
            <Typography variant="caption" sx={{ fontWeight: 600, flex: 1 }}>
              {selectedSecretPaths.size} selected
            </Typography>
            {selectedSecretPaths.size === 2 && (
              <Button
                size="small"
                variant="outlined"
                startIcon={<CallMergeIcon sx={{ fontSize: '15px !important' }} />}
                onClick={() => {
                  const [first, second] = Array.from(selectedSecretPaths);
                  setMergeDialogInitial({ dest: first, source: second });
                }}
                sx={{
                  borderRadius: '100px',
                  textTransform: 'none',
                  fontSize: '11px',
                  py: '2px',
                  px: 1.5,
                  minHeight: '24px',
                  color: 'inherit',
                  borderColor: 'currentColor',
                }}
              >
                Merge...
              </Button>
            )}
            <Button
              size="small"
              variant="contained"
              startIcon={<DriveFileMoveIcon sx={{ fontSize: '15px !important' }} />}
              onClick={() =>
                setMoveDialogMode({
                  kind: 'secrets',
                  secretPaths: Array.from(selectedSecretPaths),
                })
              }
              sx={{
                borderRadius: '100px',
                textTransform: 'none',
                fontSize: '11px',
                py: '2px',
                px: 1.5,
                minHeight: '24px',
              }}
            >
              Move...
            </Button>
            <IconButton
              size="small"
              aria-label="Clear selection"
              onClick={() => {
                setSelectedSecretPaths(new Set());
                setLastClickedSecret(null);
              }}
              sx={{ p: '2px', color: 'inherit' }}
            >
              <CloseIcon sx={{ fontSize: '16px' }} />
            </IconButton>
          </Box>
        )}

        <List sx={{ flex: 1, overflowY: 'auto', padding: '8px' }}>
          {secretsInFolder.length === 0 ? (
            <Box sx={{ padding: '24px', textAlign: 'center' }}>
              <Typography variant="body2" sx={{ color: 'var(--color-outline)' }}>
                No secrets here
              </Typography>
            </Box>
          ) : (
            secretsInFolder.map((s) => {
              const isMultiSelected = selectedSecretPaths.has(s);
              const isSelected = selectedSecretPath === s || isMultiSelected;
              const isDraggingThis = draggedSecrets.includes(s);
              const displayName = s.split('/').pop() || s;

              return (
                <ListItem
                  key={s}
                  draggable
                  onDragStart={(e) => {
                    const payload =
                      selectedSecretPaths.has(s) && selectedSecretPaths.size > 1
                        ? Array.from(selectedSecretPaths)
                        : [s];
                    if (!isReadOnlyVault) {
                      setDraggedSecrets(payload);
                    }
                    e.dataTransfer.setData(SECRET_DRAG_MIME, JSON.stringify(payload));
                    e.dataTransfer.effectAllowed = isReadOnlyVault ? 'copy' : 'copyMove';
                  }}
                  onDragEnd={() => {
                    clearDragExpandTimer();
                    setDraggedSecrets([]);
                    setDropTargetFolder(null);
                  }}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    setSecretContextMenu({
                      mouseX: e.clientX + 2,
                      mouseY: e.clientY - 6,
                      secretPath: s,
                    });
                  }}
                  onClick={(e) => {
                    if (e.ctrlKey || e.metaKey) {
                      setSelectedSecretPaths((prev) => {
                        const next = new Set(prev);
                        if (next.size === 0 && selectedSecretPath && selectedSecretPath !== s) {
                          next.add(selectedSecretPath);
                        }
                        if (next.has(s)) {
                          next.delete(s);
                        } else {
                          next.add(s);
                        }
                        return next;
                      });
                      setLastClickedSecret(s);
                      return;
                    }
                    if (e.shiftKey && lastClickedSecret) {
                      const anchorIdx = secretsInFolder.indexOf(lastClickedSecret);
                      const targetIdx = secretsInFolder.indexOf(s);
                      if (anchorIdx !== -1 && targetIdx !== -1) {
                        const [start, end] =
                          anchorIdx < targetIdx ? [anchorIdx, targetIdx] : [targetIdx, anchorIdx];
                        setSelectedSecretPaths(new Set(secretsInFolder.slice(start, end + 1)));
                        return;
                      }
                    }
                    setSelectedSecretPaths(new Set());
                    setLastClickedSecret(s);
                    if (selectedSecretPath === s) {
                      cancelPendingSecretLoad({ clearSelection: true });
                    } else {
                      selectSecret(s);
                    }
                  }}
                  sx={{
                    borderRadius: '12px',
                    mb: '4px',
                    pr: '6px',
                    cursor: 'pointer',
                    opacity: isDraggingThis ? 0.5 : 1,
                    backgroundColor: isSelected ? 'var(--color-primary-container)' : 'transparent',
                    color: isSelected ? 'var(--color-on-primary-container)' : 'inherit',
                    '& .move-row-action': {
                      opacity: 0,
                      transition: 'opacity 150ms',
                    },
                    '&:hover': {
                      backgroundColor: isSelected ? 'var(--color-primary-container)' : 'rgba(103, 80, 164, 0.08)',
                    },
                    '&:hover .move-row-action, &:focus-within .move-row-action': {
                      opacity: 1,
                    },
                  }}
                >
                  <ListItemIcon sx={{ minWidth: '32px', color: isSelected ? 'var(--color-primary)' : 'var(--color-outline)' }}>
                    <KeyIcon fontSize="small" />
                  </ListItemIcon>
                  <ListItemText
                    primary={displayName}
                    primaryTypographyProps={{ fontSize: '13px', fontWeight: isSelected ? 500 : 400 }}
                  />
                  {!isReadOnlyVault && (
                    <Tooltip title="Rename or move secret" placement="top">
                      <IconButton
                        size="small"
                        aria-label="Rename or move secret"
                        className="move-row-action"
                        onClick={(e) => {
                          e.stopPropagation();
                          setMoveDialogMode({ kind: 'secret', secretPath: s });
                        }}
                        sx={{ p: '4px' }}
                      >
                        <DriveFileMoveIcon sx={{ fontSize: '16px' }} />
                      </IconButton>
                    </Tooltip>
                  )}
                </ListItem>
              );
            })
          )}
        </List>
      </Box>

      {/* PANE 3: Detailed Editor (Right Pane) */}
      <Box sx={{ flex: 1, display: 'flex', flexDirection: 'column', backgroundColor: 'var(--color-pane-detail)', minWidth: 0 }}>
        
        {/* Editor Header */}
        <Box sx={{ padding: '14px 24px', display: 'flex', flexDirection: 'column', gap: 1.25, borderBottom: '1px solid var(--color-surface-variant)' }}>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, wordBreak: 'break-word', lineHeight: 1.35 }}>
            {isCreatingNew ? 'Create New Secret' : selectedSecretPath || 'Select a secret to view'}
          </Typography>
          
          {((!isEditing && selectedSecretPath && secretLoadState !== 'loading' && secretLoadState !== 'error') || isEditing) && (
            <Box
              data-testid="secret-header-actions"
              sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}
            >
              {!isEditing && selectedSecretPath && secretLoadState !== 'loading' && secretLoadState !== 'error' && (
                <>
                  {((isFileSecret && fileDetails?.mimeType === 'application/pdf') ||
                    (!isFileSecret && Boolean(activeSecret.rawBody?.trim()))) && (
                    <Tooltip title="Ask local AI in RAM about this note or PDF (Tier-1 local only)">
                      <Button
                        variant="outlined"
                        size="small"
                        startIcon={<AutoAwesomeIcon />}
                        onClick={() => {
                          setDocQaEntryId(activeDocQaEntryId);
                          setDocQaOpen(true);
                        }}
                        data-testid="ask-ai-doc-qa-btn"
                        sx={{ px: 1.5, py: 0.5, minHeight: 30, whiteSpace: 'nowrap', minWidth: 'max-content' }}
                      >
                        Ask AI (Local RAM)
                      </Button>
                    </Tooltip>
                  )}
                  <Tooltip title="Share via Void Drop (one-time encrypted link & QR)">
                    <Button
                      variant="outlined"
                      size="small"
                      startIcon={<AttachFileIcon />}
                      onClick={handleVoidDropSecret}
                      sx={{ px: 1.5, py: 0.5, minHeight: 30, whiteSpace: 'nowrap', minWidth: 'max-content' }}
                    >
                      Void Drop
                    </Button>
                  </Tooltip>
                  {!isReadOnlyVault && (
                    <Tooltip title="Rename or move secret (F2)">
                      <Button
                        variant="outlined"
                        size="small"
                        startIcon={<DriveFileMoveIcon />}
                        onClick={() => setMoveDialogMode({ kind: 'secret', secretPath: selectedSecretPath })}
                        sx={{ px: 1.5, py: 0.5, minHeight: 30, whiteSpace: 'nowrap', minWidth: 'max-content' }}
                      >
                        Move
                      </Button>
                    </Tooltip>
                  )}
                  {!isReadOnlyVault && !isFileSecret && (
                    <Tooltip title="Merge another secret into this entry">
                      <Button
                        variant="outlined"
                        size="small"
                        startIcon={<CallMergeIcon />}
                        onClick={() => setMergeDialogInitial({ dest: selectedSecretPath })}
                        sx={{ px: 1.5, py: 0.5, minHeight: 30, whiteSpace: 'nowrap', minWidth: 'max-content' }}
                      >
                        Merge
                      </Button>
                    </Tooltip>
                  )}
                  <Button
                    variant="outlined"
                    size="small"
                    onClick={handleStartEdit}
                    sx={{ px: 1.5, py: 0.5, minHeight: 30, whiteSpace: 'nowrap' }}
                  >
                    Edit
                  </Button>
                  <IconButton color="error" size="small" aria-label="Delete secret" onClick={() => handleDeleteSecret()}>
                    <DeleteIcon />
                  </IconButton>
                </>
              )}
              {isEditing && (
                <>
                  <Button
                    size="small"
                    onClick={() => { setIsEditing(false); setIsCreatingNew(false); if (selectedSecretPath) selectSecret(selectedSecretPath); }}
                    sx={{ px: 1.5, py: 0.5, minHeight: 30, whiteSpace: 'nowrap' }}
                  >
                    Cancel
                  </Button>
                  <Button
                    variant="contained"
                    size="small"
                    color="primary"
                    onClick={handleSaveSecret}
                    sx={{ px: 1.5, py: 0.5, minHeight: 30, whiteSpace: 'nowrap' }}
                  >
                    Save
                  </Button>
                </>
              )}
            </Box>
          )}
        </Box>

        {selectedSecretPath && !isCreatingNew && secretLoadState === 'loading' ? (
          <Box
            data-testid="secret-decrypting-state"
            sx={{
              flex: 1,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'center',
              alignItems: 'center',
              textAlign: 'center',
              gap: 2,
              padding: '32px',
            }}
          >
            <Box
              sx={{
                position: 'relative',
                width: 64,
                height: 64,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              {secretWaitingForTouch ? (
                <>
                  <VoidSingularity
                    variant="singularity-pulse"
                    size={64}
                    isDarkMode={isDarkMode}
                    label="Waiting for YubiKey touch"
                  />
                  <TouchAppIcon
                    sx={{
                      position: 'absolute',
                      fontSize: 26,
                      color: '#f59e0b',
                      pointerEvents: 'none',
                    }}
                  />
                </>
              ) : (
                <CircularProgress
                  size={44}
                  thickness={3}
                  sx={{ color: 'var(--color-primary)' }}
                />
              )}
            </Box>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5, maxWidth: 400 }}>
              <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
                {secretWaitingForTouch ? 'Touch your YubiKey to unlock' : 'Decrypting secret…'}
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {secretWaitingForTouch
                  ? 'Tap the metal contact on your YubiKey (or enter your PIN in Gatekeeper) to unlock this entry.'
                  : 'Unlocking encrypted entry in RAM…'}
              </Typography>
            </Box>
            <Button
              variant="outlined"
              size="small"
              data-testid="cancel-secret-decrypt-btn"
              onClick={() => cancelPendingSecretLoad({ clearSelection: true })}
              sx={{ textTransform: 'none', borderRadius: '8px', px: 2.5 }}
            >
              Cancel
            </Button>
          </Box>
        ) : selectedSecretPath && !isCreatingNew && secretLoadState === 'error' ? (
          <Box
            data-testid="secret-decrypt-error-state"
            sx={{
              flex: 1,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'center',
              alignItems: 'center',
              gap: 2,
              padding: '32px',
            }}
          >
            <Alert
              severity="warning"
              sx={{ maxWidth: 480, width: '100%', borderRadius: '12px' }}
            >
              <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.25 }}>
                Could not unlock entry
              </Typography>
              <Typography variant="caption" sx={{ wordBreak: 'break-word', display: 'block' }}>
                {secretLoadError || 'Decryption failed or was cancelled.'}
              </Typography>
            </Alert>
            <Button
              variant="contained"
              size="small"
              data-testid="retry-secret-decrypt-btn"
              onClick={() => {
                if (selectedSecretPath) {
                  void selectSecret(selectedSecretPath);
                }
              }}
              sx={{ textTransform: 'none', borderRadius: '8px', px: 2.5 }}
            >
              Retry Unlock
            </Button>
          </Box>
        ) : (selectedSecretPath || isCreatingNew) ? (
          <Box
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
            sx={{
              flex: 1,
              overflowY: (isFileSecret && !isEditing) ? 'hidden' : 'auto',
              padding: '24px',
              display: 'flex',
              flexDirection: 'column',
              gap: 3,
              border: dragOver ? '2px dashed var(--color-primary)' : 'none',
              backgroundColor: dragOver ? 'rgba(103, 80, 164, 0.04)' : 'transparent',
              minWidth: 0,
            }}
          >
            
            {/* Secret Path input (when creating new or editing existing) */}
            {isEditing && (isCreatingNew || !isReadOnlyVault) && (
              <TextField
                fullWidth
                label={isCreatingNew ? 'Secret Path (e.g. personal/social/twitter)' : 'Secret Path'}
                helperText={
                  !isCreatingNew
                    ? 'Edit path or folder prefix to rename or move this secret on Save'
                    : undefined
                }
                value={isCreatingNew ? newSecretPath : editedSecretPath}
                onChange={(e) =>
                  isCreatingNew
                    ? setNewSecretPath(e.target.value)
                    : setEditedSecretPath(e.target.value)
                }
                disabled={!isEditing}
              />
            )}

            {isFileSecret && !isEditing ? (
              <Box sx={{ border: '1px solid var(--color-surface-variant)', borderRadius: '16px', padding: '24px', display: 'flex', flexDirection: 'column', gap: 2, backgroundColor: 'rgba(103, 80, 164, 0.02)', flex: 1, minHeight: 0, minWidth: 0 }}>
                {/* File Metadata Header */}
                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 2, flexWrap: 'wrap', borderBottom: '1px solid var(--color-surface-variant)', pb: 2 }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                    <AttachFileIcon sx={{ fontSize: '28px', color: 'var(--color-primary)' }} />
                    <Box>
                      <Typography variant="subtitle1" sx={{ fontWeight: 600, wordBreak: 'break-all' }}>
                        {fileDetails?.filename}
                      </Typography>
                      <Typography variant="caption" color="text.secondary">
                        Size: <strong>{displayFileSize}</strong> | Type: <strong>{fileDetails?.mimeType}</strong>
                      </Typography>
                    </Box>
                  </Box>
                  <Button 
                    variant="contained" 
                    color="primary" 
                    onClick={() => {
                      if (selectedSecretPath && fileDetails) {
                        if (dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault?.exportBinary) {
                          window.vault.exportBinary(
                            dataSourceVault.id,
                            secretIdByPath[selectedSecretPath] || selectedSecretPath,
                            fileDetails.filename
                          );
                        } else {
                          window.gopass.exportBinarySecret(selectedSecretPath, fileDetails.filename);
                        }
                      }
                    }}
                    startIcon={<AttachFileIcon sx={{ transform: 'rotate(180deg)' }} />}
                    sx={{ borderRadius: '8px', textTransform: 'none' }}
                  >
                    Download File
                  </Button>
                </Box>
                
                {/* Preview Panel */}
                <Box sx={{ flex: 1, display: 'flex', flexDirection: 'column', minHeight: 0, minWidth: 0, width: '100%' }}>
                  {binaryLoading ? (
                    <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: 1, py: 6, width: '100%' }}>
                      <CircularProgress size={32} sx={{ color: 'var(--color-primary)' }} />
                      <Typography variant="caption" color="text.secondary">Loading preview...</Typography>
                    </Box>
                  ) : binaryError ? (
                    <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1.5, py: 4, width: '100%' }}>
                      <Alert
                        severity="warning"
                        data-testid="binary-preview-error"
                        sx={{ maxWidth: 480, width: '100%', borderRadius: '12px' }}
                      >
                        <Typography variant="caption" sx={{ wordBreak: 'break-word', display: 'block' }}>
                          {binaryError}
                        </Typography>
                      </Alert>
                      <Button
                        size="small"
                        variant="outlined"
                        data-testid="retry-binary-preview-btn"
                        onClick={() => {
                          binaryLoadedPathRef.current = null;
                          setBinaryError(null);
                          setBinaryRetryTick((t) => t + 1);
                        }}
                        sx={{ textTransform: 'none', borderRadius: '8px' }}
                      >
                        Retry Preview
                      </Button>
                    </Box>
                  ) : (
                    binaryBase64 && (
                      <Box sx={{ width: '100%', height: '100%', display: 'flex', flexDirection: 'column', minHeight: 0, minWidth: 0, mt: 1 }}>
                        {fileDetails?.mimeType.startsWith('image/') ? (
                          <Box sx={{ flex: 1, display: 'flex', justifyContent: 'center', alignItems: 'center', overflow: 'hidden', borderRadius: '12px', border: '1px solid var(--color-surface-variant)', p: 2, backgroundColor: 'rgba(0, 0, 0, 0.02)', minHeight: 0, height: '100%' }}>
                            <img 
                              src={`data:${fileDetails.mimeType};base64,${binaryBase64}`} 
                              style={{ maxWidth: '100%', maxHeight: '100%', objectFit: 'contain', borderRadius: '8px', boxShadow: 'var(--elevation-1)' }} 
                              alt="preview"
                            />
                          </Box>
                        ) : fileDetails?.mimeType === 'application/pdf' ? (
                          <PdfViewer base64Data={binaryBase64} />
                        ) : fileDetails?.mimeType.startsWith('video/') ? (
                          <BinaryMediaViewer
                            kind="video"
                            base64Data={binaryBase64}
                            mimeType={fileDetails.mimeType}
                            filename={fileDetails.filename}
                          />
                        ) : fileDetails?.mimeType.startsWith('audio/') ? (
                          <BinaryMediaViewer
                            kind="audio"
                            base64Data={binaryBase64}
                            mimeType={fileDetails.mimeType}
                            filename={fileDetails.filename}
                          />
                        ) : (fileDetails?.mimeType === 'text/markdown' || /\.(md|markdown)$/i.test(fileDetails?.filename || '')) && isTextFile(binaryBase64) ? (
                          <MarkdownFileViewer base64Data={binaryBase64} />
                        ) : isTextFile(binaryBase64) ? (
                          <FlatTextViewer base64Data={binaryBase64} />
                        ) : (
                          // Fallback for generic binary files
                          <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 2, py: 6, width: '100%' }}>
                            <AttachFileIcon sx={{ fontSize: '64px', color: 'var(--color-outline)' }} />
                            <Typography variant="body2" color="text.secondary">
                              No preview available for this file type.
                            </Typography>
                          </Box>
                        )}
                      </Box>
                    )
                  )}
                </Box>
              </Box>
            ) : (
              <>
                {/* File Attachment Status in Edit Mode */}
                {isEditing && pendingImportFile && (
                  <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', border: '1px solid var(--color-primary)', borderRadius: '12px', padding: '12px 16px', backgroundColor: 'var(--color-primary-container)', color: 'var(--color-on-primary-container)' }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                      <AttachFileIcon />
                      <Box>
                        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>{pendingImportFile.name}</Typography>
                        <Typography variant="caption">{(pendingImportFile.size / 1024).toFixed(1)} KB</Typography>
                      </Box>
                    </Box>
                    <IconButton size="small" onClick={() => setPendingImportFile(null)}>
                      <DeleteIcon fontSize="small" />
                    </IconButton>
                  </Box>
                )}

                {/* Password Block */}
                <Box>
                  <Typography variant="body2" sx={{ fontWeight: 500, mb: 1, color: 'var(--color-outline)' }}>
                    Password
                  </Typography>
                  <Box sx={{ display: 'flex', gap: 1 }}>
                    <TextField
                      fullWidth
                      type={showPassword ? 'text' : 'password'}
                      value={activeSecret.password}
                      onChange={(e) => setActiveSecret(prev => ({ ...prev, password: e.target.value }))}
                      disabled={!isEditing}
                      InputProps={{
                        endAdornment: (
                          <InputAdornment position="end">
                            <IconButton onClick={() => setShowPassword(!showPassword)} edge="end">
                              {showPassword ? <EyeOffIcon /> : <EyeIcon />}
                            </IconButton>
                            <IconButton
                              onClick={() => {
                                if (window.clipboard) {
                                  window.clipboard.writeText(activeSecret.password, true);
                                } else if (navigator.clipboard?.writeText) {
                                  navigator.clipboard.writeText(activeSecret.password);
                                }
                              }}
                              edge="end"
                              sx={{ ml: 1 }}
                            >
                              <CopyIcon />
                            </IconButton>
                          </InputAdornment>
                        ),
                      }}
                    />
                  </Box>

                  {/* Password strength and generator panel */}
                  {isEditing && (
                    <Box sx={{ mt: 2, padding: '16px', borderRadius: '16px', border: '1px dashed var(--color-outline)' }}>
                      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                        <Typography variant="caption" sx={{ fontWeight: 600 }}>
                          Strength: <span style={{ color: passwordStrength.color }}>{passwordStrength.label} ({passwordStrength.entropy} bits entropy)</span>
                        </Typography>
                        <Button variant="text" size="small" startIcon={<GenerateIcon />} onClick={handleGeneratePassword}>
                          Generate
                        </Button>
                      </Box>
                      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 2, mb: 1.5 }}>
                        <FormControlLabel
                          control={<Switch size="small" checked={includeSymbols} onChange={(e) => setIncludeSymbols(e.target.checked)} />}
                          label={<Typography variant="caption">Symbols</Typography>}
                        />
                        <FormControlLabel
                          control={<Switch size="small" checked={includeDigits} onChange={(e) => setIncludeDigits(e.target.checked)} />}
                          label={<Typography variant="caption">Digits</Typography>}
                        />
                        <FormControlLabel
                          control={<Switch size="small" checked={passphraseGenerator} onChange={(e) => setPassphraseGenerator(e.target.checked)} />}
                          label={<Typography variant="caption">Passphrase</Typography>}
                        />
                      </Box>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                        <Typography variant="caption" sx={{ minWidth: '40px' }}>Length: {pwdLength}</Typography>
                        <Slider
                          size="small"
                          value={pwdLength}
                          onChange={(_, val) => setPwdLength(val as number)}
                          min={8}
                          max={64}
                          sx={{ flex: 1 }}
                        />
                      </Box>
                    </Box>
                  )}
                </Box>

                {/* TOTP Block */}
                <TotpCard
                  totpUri={activeSecret.totpUri}
                  isEditing={isEditing}
                  defaultIssuer={
                    (isCreatingNew ? newSecretPath : selectedSecretPath || '').split('/').pop() || undefined
                  }
                  defaultAccount={
                    activeSecret.metadata['username'] ||
                    activeSecret.metadata['login'] ||
                    activeSecret.metadata['user'] ||
                    undefined
                  }
                  onChange={(newUri) => setActiveSecret((prev) => ({ ...prev, totpUri: newUri }))}
                  onCopyFeedback={(msg) => showToast(msg)}
                />

                {/* Metadata Fields */}
                <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <Typography variant="subtitle2" sx={{ fontWeight: 600, color: 'var(--color-primary)' }}>
                      Metadata Fields
                    </Typography>
                    {isEditing && (
                      <Button variant="text" size="small" onClick={handleAddMetaRow}>
                        + Add Field
                      </Button>
                    )}
                  </Box>

                  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                    {Object.entries(activeSecret.metadata).map(([key, value]) => (
                      <Box key={key} sx={{ display: 'flex', gap: 1, alignItems: 'center' }}>
                        <TextField
                          size="small"
                          placeholder="Key"
                          value={key}
                          disabled={!isEditing}
                          onChange={(e) => handleUpdateMetaKey(key, e.target.value)}
                          sx={{ width: '40%' }}
                        />
                        <TextField
                          size="small"
                          placeholder="Value"
                          value={value}
                          disabled={!isEditing}
                          onChange={(e) => handleUpdateMetaValue(key, e.target.value)}
                          sx={{ flex: 1 }}
                          InputProps={!isEditing ? {
                            endAdornment: (
                              <InputAdornment position="end">
                                <IconButton
                                  size="small"
                                  onClick={() => {
                                    const lowerKey = key.toLowerCase();
                                    const isSensitive = lowerKey === 'totp' || lowerKey === 'otp';
                                    if (window.clipboard) {
                                      window.clipboard.writeText(value, isSensitive);
                                    } else if (navigator.clipboard?.writeText) {
                                      navigator.clipboard.writeText(value);
                                    }
                                    showToast(`Copied ${key} to clipboard!`);
                                  }}
                                  edge="end"
                                >
                                  <CopyIcon fontSize="small" />
                                </IconButton>
                              </InputAdornment>
                            )
                          } : undefined}
                        />
                        {isEditing && (
                          <IconButton size="small" color="error" onClick={() => handleDeleteMetaKey(key)}>
                            <DeleteIcon fontSize="small" />
                          </IconButton>
                        )}
                      </Box>
                    ))}
                  </Box>
                </Box>
              </>
            )}

            {/* Notes Block */}
            {!isFileSecret && (
              isEditing ? (
                <Box sx={{ mt: 2 }}>
                  <Typography variant="body2" sx={{ fontWeight: 500, mb: 1, color: 'var(--color-outline)' }}>
                    Notes
                  </Typography>
                  <Box sx={{ display: 'flex', gap: 0.5, mb: 1, border: '1px solid var(--color-surface-variant)', borderRadius: '8px 8px 0 0', p: 0.5, backgroundColor: 'rgba(103, 80, 164, 0.04)', flexWrap: 'wrap' }}>
                    <Button size="small" variant="text" sx={{ minWidth: 'auto', px: 1, textTransform: 'none', fontWeight: 'bold' }} onClick={() => handleInsertMarkdown('bold')}>Bold</Button>
                    <Button size="small" variant="text" sx={{ minWidth: 'auto', px: 1, textTransform: 'none', fontStyle: 'italic' }} onClick={() => handleInsertMarkdown('italic')}>Italic</Button>
                    <Button size="small" variant="text" sx={{ minWidth: 'auto', px: 1, textTransform: 'none' }} onClick={() => handleInsertMarkdown('h1')}>H1</Button>
                    <Button size="small" variant="text" sx={{ minWidth: 'auto', px: 1, textTransform: 'none' }} onClick={() => handleInsertMarkdown('h2')}>H2</Button>
                    <Button size="small" variant="text" sx={{ minWidth: 'auto', px: 1, textTransform: 'none' }} onClick={() => handleInsertMarkdown('link')}>Link</Button>
                    <Button size="small" variant="text" sx={{ minWidth: 'auto', px: 1, textTransform: 'none' }} onClick={() => handleInsertMarkdown('code')}>Code</Button>
                    <Button size="small" variant="text" sx={{ minWidth: 'auto', px: 1, textTransform: 'none' }} onClick={() => handleInsertMarkdown('list')}>List</Button>
                  </Box>
                  <TextField
                    fullWidth
                    multiline
                    inputRef={notesRef}
                    rows={8}
                    placeholder="Write arbitrary Secure Notes / GPG formatted bodies here..."
                    value={activeSecret.rawBody}
                    onChange={(e) => setActiveSecret(prev => ({ ...prev, rawBody: e.target.value }))}
                    InputProps={{
                      sx: { borderRadius: '0 0 8px 8px' }
                    }}
                  />
                </Box>
              ) : (
                activeSecret.rawBody && (
                  <Box sx={{ mt: 2 }}>
                    <Typography variant="body2" sx={{ fontWeight: 500, mb: 1, color: 'var(--color-outline)' }}>
                      Notes (Markdown Rendered)
                    </Typography>
                    <Box
                      className="markdown-body"
                      onClick={(e) => {
                        const target = e.target as HTMLElement | null;
                        const anchor = target?.closest?.('a') as HTMLAnchorElement | null;
                        if (!anchor) return;
                        const href = anchor.getAttribute('href');
                        if (!href) return;
                        e.preventDefault();
                        if (isSafeExternalUrl(href)) {
                          window.windowControl.openExternal(href).catch((err) => {
                            console.error('Failed to open external URL:', err);
                          });
                        }
                      }}
                      sx={{
                        border: '1px solid var(--color-surface-variant)',
                        borderRadius: '12px',
                        padding: '16px',
                        backgroundColor: 'rgba(103, 80, 164, 0.02)',
                        minHeight: '100px',
                        fontSize: '14px',
                        lineHeight: '1.6'
                      }}
                      dangerouslySetInnerHTML={{
                        __html: renderSafeMarkdown(activeSecret.rawBody || '')
                      }}
                    />
                  </Box>
                )
              )
            )}
            {/* Agent Broker Policy Editor */}
            {!isCreatingNew && selectedBrokerHandle && (
              <BrokerPolicyEditor
                handle={selectedBrokerHandle}
                onNotify={(msg) => showToast(msg)}
              />
            )}
          </Box>
        ) : dataSourceVault &&
          (vaultIndexState === 'locked' ||
            vaultIndexState === 'unlocking' ||
            vaultIndexState === 'error') ? (
          <Box
            data-testid="vault-locked-panel"
            sx={{
              flex: 1,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'center',
              alignItems: 'center',
              textAlign: 'center',
              gap: 2,
              padding: '32px',
            }}
          >
            <Box
              sx={{
                position: 'relative',
                width: 64,
                height: 64,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              {vaultIndexState === 'unlocking' ? (
                <>
                  <VoidSingularity
                    variant="singularity-pulse"
                    size={64}
                    isDarkMode={isDarkMode}
                    label="Waiting for YubiKey touch"
                  />
                  <TouchAppIcon
                    sx={{
                      position: 'absolute',
                      fontSize: 26,
                      color: '#f59e0b',
                      pointerEvents: 'none',
                    }}
                  />
                </>
              ) : (
                <KeyIcon sx={{ fontSize: 40, color: 'var(--color-primary)' }} />
              )}
            </Box>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5, maxWidth: 420 }}>
              <Typography variant="h6" sx={{ fontWeight: 600 }}>
                {vaultIndexState === 'unlocking'
                  ? 'Unlocking vault…'
                  : `${dataSourceVault.alias} is locked`}
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {vaultIndexState === 'unlocking'
                  ? 'Enter your PIN in Gatekeeper and touch your YubiKey to load your folder index into RAM.'
                  : 'Your encrypted vault index stays locked until you unlock it once per session with your YubiKey PIN and touch.'}
              </Typography>
            </Box>
            {vaultIndexState === 'error' && vaultIndexError && (
              <Alert
                severity="warning"
                sx={{ maxWidth: 460, width: '100%', borderRadius: '12px', textAlign: 'left' }}
              >
                <Typography variant="caption" sx={{ wordBreak: 'break-word', display: 'block' }}>
                  {vaultIndexError}
                </Typography>
              </Alert>
            )}
            <Button
              variant="contained"
              color="primary"
              data-testid="unlock-vault-index-btn"
              disabled={vaultIndexState === 'unlocking'}
              onClick={() =>
                void loadSecretsList(dataSourceVault.id, vaultsRef.current, {
                  allowLockedIndex: true,
                })
              }
              sx={{ textTransform: 'none', borderRadius: '10px', px: 3 }}
            >
              {vaultIndexState === 'unlocking'
                ? 'Waiting for YubiKey…'
                : vaultIndexState === 'error'
                  ? 'Retry Unlock'
                  : `Unlock ${dataSourceVault.alias}`}
            </Button>
          </Box>
        ) : (
          <Box sx={{ flex: 1, display: 'flex', flexDirection: 'column', justifyContent: 'center', alignItems: 'center', padding: '32px' }}>
            <Typography variant="body1" sx={{ color: 'var(--color-outline)', mb: 2 }}>
              Choose a secret from the list to display details or create a new one.
            </Typography>
            <Button variant="contained" color="primary" startIcon={<AddIcon />} onClick={() => handleAddNewSecret()}>
              Create New Secret
            </Button>
          </Box>
        )}

        {/* Sync Status Footer Bar */}
        <Box
          sx={{
            padding: '12px 24px',
            borderTop: '1px solid var(--color-surface-variant)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            backgroundColor: 'var(--color-surface-variant)',
          }}
        >
          <Typography variant="caption" sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <SyncIcon fontSize="small" sx={{ animation: syncStatus === 'syncing' ? 'spin 2s linear infinite' : 'none' }} />
            <span>Sync Status: <strong>{syncStatus === 'clean' ? 'Clean (Synced)' : syncStatus === 'syncing' ? 'Syncing...' : 'Sync Error'}</strong></span>
          </Typography>
          {syncStatus === 'error' && (
            <Tooltip title={syncError}>
              <Typography variant="caption" color="error" sx={{ cursor: 'pointer' }}>
                Details
              </Typography>
            </Tooltip>
          )}
          <Button variant="text" size="small" onClick={handleSyncSecrets} disabled={syncStatus === 'syncing'}>
            Sync Now
          </Button>
        </Box>
      </Box>
        </Box>
        <Box
          sx={
            activeTab === 'drop'
              ? { display: 'flex', flex: 1, overflow: 'hidden' }
              : { position: 'absolute', left: '-9999px', top: '-9999px', width: '1px', height: '1px', overflow: 'hidden' }
          }
        >
          <VoidDrop
            config={config}
            setConfig={setConfig}
            prefillRequest={voidDropPrefill}
            onPrefillConsumed={() => setVoidDropPrefill(null)}
          />
        </Box>
        {activeTab === 'integrations' && (
          <IntegrationsView
            isDarkMode={isDarkMode}
            onOpenVault={(msg) => {
              handleSelectHomeView('vault', { persist: false });
              if (msg) showToast(msg);
            }}
          />
        )}

        {activeTab === 'audit' && (
          <Box sx={{ display: 'flex', flex: 1, overflow: 'hidden' }}>
            <AuditLogView />
          </Box>
        )}
        {activeTab === 'settings' && (
          <Box sx={{ display: 'flex', flex: 1, overflow: 'hidden' }}>
            <SettingsView
              config={config}
              onUpdateConfig={handleUpdateConfig}
              appVersion={appVersion}
              onCheckForUpdates={() => handleCheckForUpdates(true)}
              saveState={settingsSaveState}
              onUpgradeToAgePq={() => {
                const classical = vaults.find((v) => v.kind === 'gopass');
                openMigrationWizard(classical?.id);
              }}
              onOpenIdentityManager={() => {
                setVaultManagerInitialTab(3);
                setManageMountsOpen(true);
              }}
            />
          </Box>
        )}
        {activeTab === 'developer' && config.developer?.enabled && (
          <Box sx={{ display: 'flex', flex: 1, minHeight: 0, overflow: 'hidden' }}>
            <DeveloperView
              config={config}
              onUpdateConfig={handleUpdateConfig}
              onSimulateUpdatesChange={handleSimulateUpdatesChange}
              onDisableDeveloperMode={handleDisableDeveloperMode}
              seasonalIdleOverride={seasonalIdleOverride}
              onSeasonalIdleOverrideChange={setSeasonalIdleOverride}
              saveState={settingsSaveState}
              category={developerCategory}
              onCategoryChange={setDeveloperCategory}
            />
          </Box>
        )}

        {/* Persistent Dashboard Singularity Footer Bar (minimizable to Black Hole Orb) */}
        <DashboardSingularityFooter
          ref={singularityFooterRef}
          activeTab={activeTab}
          secrets={secrets}
          secretIdByPath={secretIdByPath}
          selectedSecretPath={selectedSecretPath}
          defaultVaultId={
            dataSourceVault?.id ??
            (selectedStore !== 'all' ? selectedStore : vaults.find((v) => v.isDefault)?.id ?? vaults[0]?.id)
          }
          activeVaultKind={dataSourceVault?.kind}
          isDarkMode={isDarkMode}
          docQaAvailableEntries={docQaAvailableEntries}
          onSelectSecret={(secretPath) => {
            setActiveTab('vault');
            void selectSecret(secretPath);
          }}
          onSecretSaved={async () => {
            await loadSecretsList(selectedStore);
          }}
          onStartVoidDrop={handleStartVoidDropFromFooter}
          onImportBinaryToVault={handleImportBinaryFromFooter}
          onOpenDocQaDrawer={(options) => {
            setDocQaVaultIdOverride(options?.vaultId ?? null);
            setDocQaEntryId(options?.entryId ?? null);
            setDocQaOpen(true);
          }}
          onOpenRepoOnboarding={(dirPath) => {
            setRepoOnboardingInitialDir(dirPath);
            setRepoOnboardingOpen(true);
          }}
          onOpenAuditLog={() => setActiveTab('audit')}
          onOpenVaultCleanup={() => setVaultCleanupOpen(true)}
          onOpenSecurityWorkflows={() => setSecurityWorkflowsOpen(true)}
          onOpenBrokerLease={(handle) => {
            if (configRef.current.developer?.enabled) {
              setActiveTab('developer');
            } else {
              setActiveTab('vault');
              if (handle) {
                void selectSecret(handle);
              }
            }
          }}
        />
      </Box>

      {/* File Menu */}
      <Menu
        anchorEl={fileMenuAnchor}
        open={Boolean(fileMenuAnchor)}
        onClose={() => setFileMenuAnchor(null)}
        sx={{
          '& .MuiPaper-root': {
            backgroundColor: 'var(--color-surface)',
            border: '1px solid var(--glass-border)',
            boxShadow: 'var(--elevation-2)',
            borderRadius: '8px',
            mt: 0.5,
          }
        }}
      >
        <MenuItem
          onClick={() => { setFileMenuAnchor(null); setActiveTab('vault'); handleAddNewSecret(); }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          New Secret
        </MenuItem>
        <MenuItem
          onClick={() => { setFileMenuAnchor(null); handleSyncSecrets(); }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Git Sync
        </MenuItem>
        <MenuItem
          onClick={() => { setFileMenuAnchor(null); setActiveTab('settings'); }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Settings
        </MenuItem>
        <MenuItem
          onClick={() => { setFileMenuAnchor(null); handleCheckForUpdates(true); }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Check for Updates
        </MenuItem>
        <Divider sx={{ my: 0.5 }} />
        <MenuItem
          onClick={() => { setFileMenuAnchor(null); window.windowControl.close(true); }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Exit
        </MenuItem>
      </Menu>

      {/* Edit Menu */}
      <Menu
        anchorEl={editMenuAnchor}
        open={Boolean(editMenuAnchor)}
        onClose={() => setEditMenuAnchor(null)}
        sx={{
          '& .MuiPaper-root': {
            backgroundColor: 'var(--color-surface)',
            border: '1px solid var(--glass-border)',
            boxShadow: 'var(--elevation-2)',
            borderRadius: '8px',
            mt: 0.5,
          }
        }}
      >
        <MenuItem
          disabled={!activeSecret.password}
          onClick={() => {
            setEditMenuAnchor(null);
            if (activeSecret.password) {
              if (window.clipboard) {
                void window.clipboard.writeText(activeSecret.password, true);
              } else if (navigator.clipboard?.writeText) {
                void navigator.clipboard.writeText(activeSecret.password);
              }
            }
          }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Copy Password
        </MenuItem>
        <MenuItem
          disabled={!selectedSecretPath || isReadOnlyVault}
          onClick={() => {
            setEditMenuAnchor(null);
            if (selectedSecretPath) {
              setMoveDialogMode({ kind: 'secret', secretPath: selectedSecretPath });
            }
          }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Rename / Move Secret...
        </MenuItem>
        <MenuItem
          disabled={!selectedSecretPath || isFileSecret || isReadOnlyVault}
          onClick={() => {
            setEditMenuAnchor(null);
            if (selectedSecretPath) {
              setMergeDialogInitial({ dest: selectedSecretPath });
            }
          }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Merge Secret...
        </MenuItem>
        <MenuItem
          disabled={!selectedSecretPath}
          onClick={() => { setEditMenuAnchor(null); handleDeleteSecret(); }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Delete Secret
        </MenuItem>
      </Menu>

      {/* Help Menu */}
      <Menu
        anchorEl={helpMenuAnchor}
        open={Boolean(helpMenuAnchor)}
        onClose={() => setHelpMenuAnchor(null)}
        sx={{
          '& .MuiPaper-root': {
            backgroundColor: 'var(--color-surface)',
            border: '1px solid var(--glass-border)',
            boxShadow: 'var(--elevation-2)',
            borderRadius: '8px',
            mt: 0.5,
          }
        }}
      >
        <MenuItem
          onClick={() => {
            setHelpMenuAnchor(null);
            showAppAlert(
              "Quick Access Info",
              `Quick Access Global Hotkey: ${config.application.global_hotkey}\n\nPress this global shortcut anywhere to summon the Quick Access search bar instantly.`,
              "info"
            );
          }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Quick Access Info
        </MenuItem>
        <MenuItem
          onClick={() => { setHelpMenuAnchor(null); handleCheckForUpdates(true); }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Check for Updates
        </MenuItem>
        <MenuItem
          onClick={() => { setHelpMenuAnchor(null); setAboutOpen(true); }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          About
        </MenuItem>
      </Menu>

      {/* GOOGLE AUTHENTICATOR TOTP TRANSFER DIALOG */}
      <TotpMigrationDialog
        open={totpMigrationOpen}
        onClose={() => setTotpMigrationOpen(false)}
        secrets={secrets}
        selectedSecretPath={selectedSecretPath}
        activeVault={dataSourceVault}
        secretIdByPath={secretIdByPath}
        onImported={() => loadSecretsList()}
      />

      {/* MULTI-VAULT MANAGER DIALOG */}
      <VaultManagerDialog
        open={manageMountsOpen}
        onClose={() => setManageMountsOpen(false)}
        initialTab={vaultManagerInitialTab}
        vaults={vaults.length > 0 ? vaults : mounts.map((m) => ({
          id: m.alias,
          alias: m.alias,
          kind: 'gopass' as const,
          supportsEncryptedIndex: false,
          supportsNativePQ: false,
          isDefault: m.isRoot,
          path: m.path,
        }))}
        onRefresh={async () => {
          const vList = await loadMountsList();
          await loadSecretsList(selectedStore, vList);
        }}
        onStartMigration={(sourceId) => {
          setManageMountsOpen(false);
          openMigrationWizard(sourceId);
        }}
        onNotify={(msg) => showToast(msg)}
      />

      {/* GUIDED GPG -> AGE PQ MIGRATION WIZARD */}
      <MigrationWizardModal
        open={migrationWizardOpen}
        onClose={() => setMigrationWizardOpen(false)}
        vaults={vaults.length > 0 ? vaults : mounts.map((m) => ({
          id: m.alias,
          alias: m.alias,
          kind: 'gopass' as const,
          supportsEncryptedIndex: false,
          supportsNativePQ: false,
          isDefault: m.isRoot,
          path: m.path,
        }))}
        initialSourceVaultId={migrationSourceVaultId}
        onComplete={async (targetId, switched) => {
          const vList = await loadMountsList();
          if (switched) {
            setSelectedStore('all');
            await loadSecretsList('all', vList);
          } else {
            await loadSecretsList(selectedStore, vList);
          }
          showToast(
            switched
              ? `Switched default vault to "${targetId}".`
              : 'Migration complete. Original GPG vault preserved read-only.'
          );
        }}
      />

      {/* REPO ONBOARDING WIZARD (launched from Singularity Footer Bar or /scan) */}
      <RepoOnboardingWizard
        open={repoOnboardingOpen}
        initialDirPath={repoOnboardingInitialDir}
        onClose={() => {
          setRepoOnboardingOpen(false);
          setRepoOnboardingInitialDir(undefined);
        }}
        onComplete={async () => {
          await loadSecretsList(selectedStore);
        }}
      />

      {/* VAULT CLEANUP & TAXONOMY REFACTORING MODAL */}
      <VaultCleanupModal
        open={vaultCleanupOpen}
        onClose={() => setVaultCleanupOpen(false)}
        vaultId={
          dataSourceVault?.id ??
          (selectedStore !== 'all' ? selectedStore : vaults.find((v) => v.isDefault)?.id ?? vaults[0]?.id)
        }
        vaultAlias={
          dataSourceVault?.alias ??
          vaults.find((v) => v.id === selectedStore || v.isDefault)?.alias
        }
        onApplied={async () => {
          await loadSecretsList(selectedStore);
        }}
        onNotify={(msg) => showToast(msg)}
      />

      {/* GUIDED SECURITY WORKFLOWS MODAL (M10 / #97) */}
      <SecurityWorkflowsModal
        open={securityWorkflowsOpen}
        onClose={() => setSecurityWorkflowsOpen(false)}
        vaultId={
          dataSourceVault?.id ??
          (selectedStore !== 'all' ? selectedStore : vaults.find((v) => v.isDefault)?.id ?? vaults[0]?.id)
        }
        vaultAlias={
          dataSourceVault?.alias ??
          vaults.find((v) => v.id === selectedStore || v.isDefault)?.alias
        }
        onNotify={(msg) => showToast(msg)}
      />

      {/* About Dialog */}
      <Dialog open={aboutOpen} onClose={() => setAboutOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600 }}>About Void</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 2, pt: 1 }}>
          <VoidLockup
            variant="integrated"
            animated
            height={52}
            isDarkMode={isDarkTheme}
            label="Void"
          />
          <Typography variant="body2" sx={{ color: 'var(--color-outline)' }}>Version {config.version}</Typography>
          <Typography variant="body2" align="center">
            A beautiful, secure, cross-platform GUI wrapper for the gopass CLI.
          </Typography>
        </DialogContent>
        <DialogActions sx={{ padding: '16px' }}>
          <Button onClick={() => setAboutOpen(false)} variant="contained">Close</Button>
        </DialogActions>
      </Dialog>

      {/* Update Available / Velopack Dialog */}
      <Dialog
        open={updateDialogOpen}
        onClose={updatePhase === 'installing' ? undefined : () => setUpdateDialogOpen(false)}
        maxWidth="xs"
        fullWidth
      >
        <DialogTitle sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, textAlign: 'center', pb: 0.5 }}>
          {updatePhase === 'installing'
            ? 'Applying Update'
            : updatePhase === 'ready'
            ? 'Ready to Restart'
            : updatePhase === 'downloading'
            ? isPatchingUpdate
              ? 'Preparing Update'
              : 'Downloading Update'
            : 'Update Available'}
        </DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 2, pt: 2, pb: 1.5 }}>
          <VoidSingularity
            variant={
              updatePhase === 'downloading' || updatePhase === 'ready'
                ? 'horizon-progress'
                : updatePhase === 'error'
                ? 'singularity-pulse'
                : 'dual-phase-plasma'
            }
            size={96}
            tone={updatePhase === 'error' ? 'alert' : 'spectral'}
            speed={updatePhase === 'error' ? 'calm' : 'crisp'}
            progress={updatePhase === 'ready' ? 1 : (downloadProgress ?? 0) / 100}
            isDarkMode={isDarkTheme}
            label={
              updatePhase === 'downloading'
                ? `Downloading update ${downloadProgress ?? 0}%`
                : updatePhase === 'ready'
                ? 'Update ready'
                : updatePhase === 'error'
                ? 'Update error'
                : 'Checking for updates'
            }
          />

          <Box
            sx={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 1,
              px: 1.5,
              py: 0.4,
              borderRadius: '100px',
              backgroundColor: 'var(--color-surface-variant)',
              fontFamily: 'var(--font-mono)',
              fontSize: '12px',
              fontWeight: 500,
              color: 'var(--color-on-surface-variant)',
            }}
          >
            <span>v{appVersion}</span>
            <span>→</span>
            <span style={{ color: updatePhase === 'ready' ? 'var(--color-success)' : 'var(--color-primary)' }}>
              v{updateInfo?.version || 'latest'}
            </span>
          </Box>

          <Typography variant="body1" align="center" sx={{ fontWeight: 500, fontFamily: 'var(--font-body)' }}>
            {updatePhase === 'installing'
              ? 'Applying update & restarting...'
              : updatePhase === 'ready'
              ? `Void v${updateInfo?.version} is staged and ready.`
              : updatePhase === 'downloading'
              ? `${(updateMessage || 'Downloading update...').replace(/\.+$/, '')}... ${downloadProgress ?? 0}%`
              : `A new version of Void is ready to download.`}
          </Typography>

          <Typography variant="body2" align="center" color="text.secondary" sx={{ fontSize: '12.5px' }}>
            {updatePhase === 'installing'
              ? 'Void will reopen automatically in a moment.'
              : updatePhase === 'ready'
              ? 'Restart now to swap immediately, or choose Apply on Quit to update the next time you close Void.'
              : updatePhase === 'downloading'
              ? isPatchingUpdate
                ? 'Applying delta patch and verifying integrity — almost ready.'
                : 'You can keep working — the download will finish in the background.'
              : updateError
              ? updateError
              : 'Delta updates download only what changed and swap atomically in place.'}
          </Typography>

          {(updatePhase === 'downloading' || isUpdating) && (
            <Box
              sx={{
                width: '100%',
                height: '5px',
                borderRadius: '100px',
                backgroundColor: 'var(--color-surface-variant)',
                overflow: 'hidden',
                mt: 0.5,
              }}
            >
              <Box
                className="void-progress-active-bar"
                sx={{
                  height: '100%',
                  width: `${Math.max(0, Math.min(100, downloadProgress ?? 0))}%`,
                  borderRadius: '100px',
                  background: isDarkTheme
                    ? 'linear-gradient(90deg, #B599FF 0%, #3CD3C1 100%)'
                    : 'linear-gradient(90deg, #6750A4 0%, #8F6FD8 100%)',
                  transition: 'width 200ms cubic-bezier(0.2, 0, 0, 1)',
                }}
              />
            </Box>
          )}
        </DialogContent>
        <DialogActions sx={{ padding: '12px 24px 20px', justifyContent: 'center', gap: 1 }}>
          {updatePhase === 'downloading' ? (
            <Button onClick={() => setUpdateDialogOpen(false)} variant="outlined">
              Hide in Background
            </Button>
          ) : updatePhase === 'ready' ? (
            <>
              <Button onClick={() => setUpdateDialogOpen(false)} variant="outlined">
                Apply on Quit
              </Button>
              <Button
                onClick={handleApplyUpdateNow}
                variant="contained"
                sx={{
                  backgroundColor: 'var(--color-success)',
                  color: 'var(--color-on-success)',
                  '&:hover': {
                    backgroundColor: 'var(--color-success-container)',
                    color: 'var(--color-on-success-container)',
                  },
                }}
              >
                Restart Now
              </Button>
            </>
          ) : updatePhase === 'installing' ? null : (
            <>
              <Button onClick={() => setUpdateDialogOpen(false)} variant="outlined">
                Later
              </Button>
              <Button
                onClick={handleStartDownloadUpdate}
                variant="contained"
                sx={{
                  backgroundColor: 'var(--color-success)',
                  color: 'var(--color-on-success)',
                  '&:hover': {
                    backgroundColor: 'var(--color-success-container)',
                    color: 'var(--color-on-success-container)',
                  },
                }}
              >
                Download & Update
              </Button>
            </>
          )}
        </DialogActions>
      </Dialog>

      {/* Custom Alert/Confirm Dialog */}
      <Dialog
        open={Boolean(appAlertDialog?.open)}
        onClose={() => {
          if (appAlertDialog?.showConfirm) {
            if (appAlertDialog.onCancel) appAlertDialog.onCancel();
          }
          setAppAlertDialog(null);
        }}
        maxWidth="xs"
        fullWidth
        PaperProps={{
          sx: {
            borderRadius: '24px',
            padding: '24px',
            backgroundColor: 'var(--color-surface)',
            border: '1px solid var(--glass-border)',
            boxShadow: 'var(--elevation-3)',
          }
        }}
      >
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, alignItems: 'center', textAlign: 'center' }}>
          {/* Severity Icon */}
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              width: 48,
              height: 48,
              borderRadius: '50%',
              backgroundColor:
                appAlertDialog?.severity === 'success'
                  ? 'var(--color-success-container)'
                  : appAlertDialog?.severity === 'error'
                  ? 'rgba(186, 26, 26, 0.1)'
                  : appAlertDialog?.severity === 'warning'
                  ? 'rgba(237, 108, 2, 0.1)'
                  : 'var(--color-primary-container)',
              color:
                appAlertDialog?.severity === 'success'
                  ? 'var(--color-on-success-container)'
                  : appAlertDialog?.severity === 'error'
                  ? '#ba1a1a'
                  : appAlertDialog?.severity === 'warning'
                  ? '#ed6c02'
                  : 'var(--color-on-primary-container)',
            }}
          >
            {appAlertDialog?.severity === 'success' && (
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
                <polyline points="22 4 12 14.01 9 11.01" />
              </svg>
            )}
            {appAlertDialog?.severity === 'error' && (
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10" />
                <line x1="15" y1="9" x2="9" y2="15" />
                <line x1="9" y1="9" x2="15" y2="15" />
              </svg>
            )}
            {appAlertDialog?.severity === 'warning' && (
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
                <line x1="12" y1="9" x2="12" y2="13" />
                <line x1="12" y1="17" x2="12.01" y2="17" />
              </svg>
            )}
            {(appAlertDialog?.severity === 'info' || !appAlertDialog?.severity) && (
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10" />
                <line x1="12" y1="16" x2="12" y2="12" />
                <line x1="12" y1="8" x2="12.01" y2="8" />
              </svg>
            )}
          </Box>

          <Typography variant="h6" sx={{ fontFamily: 'var(--font-heading)', fontWeight: 600, color: 'var(--color-on-surface)' }}>
            {appAlertDialog?.title}
          </Typography>

          <Typography variant="body2" sx={{ color: 'var(--color-on-surface-variant)', whiteSpace: 'pre-wrap', lineHeight: 1.6 }}>
            {appAlertDialog?.message}
          </Typography>
        </Box>

        <DialogActions sx={{ justifyContent: 'center', gap: 1.5, mt: 3, padding: 0 }}>
          {appAlertDialog?.showConfirm ? (
            <>
              <Button
                onClick={() => {
                  if (appAlertDialog.onCancel) appAlertDialog.onCancel();
                  setAppAlertDialog(null);
                }}
                variant="outlined"
                sx={{
                  borderRadius: '100px',
                  px: 3,
                  py: 1,
                  fontFamily: 'var(--font-heading)',
                  textTransform: 'none',
                }}
              >
                Cancel
              </Button>
              <Button
                onClick={() => {
                  if (appAlertDialog.onConfirm) appAlertDialog.onConfirm();
                  setAppAlertDialog(null);
                }}
                variant="contained"
                color="primary"
                autoFocus
                sx={{
                  borderRadius: '100px',
                  px: 3,
                  py: 1,
                  fontFamily: 'var(--font-heading)',
                  textTransform: 'none',
                }}
              >
                Confirm
              </Button>
            </>
          ) : (
            <Button
              onClick={() => setAppAlertDialog(null)}
              variant="contained"
              color="primary"
              autoFocus
              sx={{
                borderRadius: '100px',
                px: 4,
                py: 1,
                fontFamily: 'var(--font-heading)',
                textTransform: 'none',
              }}
            >
              OK
            </Button>
          )}
        </DialogActions>
      </Dialog>

      {/* Move / Rename Secret or Directory Dialog */}
      <MoveSecretDialog
        open={Boolean(moveDialogMode)}
        mode={moveDialogMode}
        allSecrets={secrets}
        existingDirectories={allDirectories}
        busy={isMoving}
        onClose={() => setMoveDialogMode(null)}
        onConfirm={(moves, force, meta) => {
          executeMoves(moves, force, meta);
        }}
      />

      {/* Merge Secrets Dialog */}
      <MergeSecretDialog
        open={Boolean(mergeDialogInitial)}
        onClose={() => setMergeDialogInitial(null)}
        secrets={secrets}
        initialDestinationPath={mergeDialogInitial?.dest ?? null}
        initialSourcePath={mergeDialogInitial?.source ?? null}
        loadSecret={loadSecretForMerge}
        executeMerge={executeSecretMerge}
        onMerged={async (result, mergedSecret) => {
          recordKnownTotpPath(result.destinationPath, Boolean(mergedSecret.totpUri));
          if (result.deletedSource) {
            recordKnownTotpPath(result.sourcePath, false);
          }
          setSelectedSecretPaths(new Set());
          setLastClickedSecret(null);
          await loadSecretsList();
          await selectSecret(result.destinationPath);
          if (result.deleteError) {
            showAppAlert(
              'Merged with Warning',
              `Saved merged secret to ${result.destinationPath}, but could not delete ${result.sourcePath}: ${result.deleteError}`,
              'warning'
            );
          } else {
            showToast(
              result.deletedSource
                ? `Merged ${result.sourcePath} into ${result.destinationPath}`
                : `Combined ${result.sourcePath} into ${result.destinationPath}`
            );
          }
        }}
      />

      {/* Opt-in RAM-only Document & Note Q&A Drawer */}
      <DocQaDrawer
        open={docQaOpen}
        vaultId={docQaVaultIdOverride ?? activeDocQaVaultId}
        initialEntryId={docQaEntryId ?? activeDocQaEntryId}
        availableEntries={docQaAvailableEntries}
        isDarkMode={theme.palette.mode === 'dark'}
        onClose={() => {
          setDocQaOpen(false);
          setDocQaVaultIdOverride(null);
        }}
      />

      {/* Secret Context Menu */}
      <Menu
        open={secretContextMenu !== null}
        onClose={() => setSecretContextMenu(null)}
        anchorReference="anchorPosition"
        anchorPosition={
          secretContextMenu !== null
            ? { top: secretContextMenu.mouseY, left: secretContextMenu.mouseX }
            : undefined
        }
        sx={{
          '& .MuiPaper-root': {
            backgroundColor: 'var(--color-surface)',
            border: '1px solid var(--glass-border)',
            boxShadow: 'var(--elevation-2)',
            borderRadius: '8px',
          },
        }}
      >
        <MenuItem
          disabled={isReadOnlyVault}
          onClick={() => {
            const target = secretContextMenu?.secretPath;
            setSecretContextMenu(null);
            if (target) {
              setMoveDialogMode({ kind: 'secret', secretPath: target });
            }
          }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Rename / Move...
        </MenuItem>
        <MenuItem
          disabled={isReadOnlyVault}
          onClick={() => {
            const target = secretContextMenu?.secretPath;
            setSecretContextMenu(null);
            if (target) {
              setMergeDialogInitial({ dest: target });
            }
          }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Merge...
        </MenuItem>
        <MenuItem
          onClick={async () => {
            const target = secretContextMenu?.secretPath;
            setSecretContextMenu(null);
            if (!target) return;
            try {
              let pwd = target === selectedSecretPath ? activeSecret.password : '';
              if (!pwd) {
                if (dataSourceVault && dataSourceVault.kind !== 'gopass' && window.vault?.getEntry) {
                  const entry = await window.vault.getEntry(
                    dataSourceVault.id,
                    secretIdByPath[target] || target
                  );
                  pwd = entry.secret;
                } else if (window.gopass) {
                  const details = await window.gopass.showSecret(target);
                  pwd = details.password;
                }
              }
              if (pwd) {
                if (window.clipboard) {
                  await window.clipboard.writeText(pwd, true);
                } else {
                  await navigator.clipboard.writeText(pwd);
                }
                showToast(`Copied password for ${target}`);
              }
            } catch (err: any) {
              showAppAlert('Copy Failed', err?.message || String(err), 'error');
            }
          }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Copy Password
        </MenuItem>
        <Divider sx={{ my: 0.5 }} />
        <MenuItem
          disabled={isReadOnlyVault}
          onClick={() => {
            const target = secretContextMenu?.secretPath;
            setSecretContextMenu(null);
            if (target) {
              handleDeleteSecret(target);
            }
          }}
          sx={{ fontSize: '13px', py: 1, px: 2, color: '#ba1a1a' }}
        >
          Delete Secret
        </MenuItem>
      </Menu>

      {/* Folder Context Menu */}
      <Menu
        open={folderContextMenu !== null}
        onClose={() => setFolderContextMenu(null)}
        anchorReference="anchorPosition"
        anchorPosition={
          folderContextMenu !== null
            ? { top: folderContextMenu.mouseY, left: folderContextMenu.mouseX }
            : undefined
        }
        sx={{
          '& .MuiPaper-root': {
            backgroundColor: 'var(--color-surface)',
            border: '1px solid var(--glass-border)',
            boxShadow: 'var(--elevation-2)',
            borderRadius: '8px',
          },
        }}
      >
        {folderContextMenu && parentFolders.has(folderContextMenu.folderKey) && (
          <MenuItem
            onClick={() => {
              const key = folderContextMenu.folderKey;
              setFolderContextMenu(null);
              toggleFolderCollapsed(key);
            }}
            sx={{ fontSize: '13px', py: 1, px: 2 }}
          >
            {collapsedFolders.has(folderContextMenu.folderKey) ? 'Expand Folder' : 'Collapse Folder'}
          </MenuItem>
        )}
        <MenuItem
          disabled={Boolean(
            isReadOnlyVault ||
              (folderContextMenu &&
                (!dataSourceVault || dataSourceVault.kind === 'gopass') &&
                selectedStore === 'all' &&
                subMountAliases.has(folderContextMenu.fullFolderPath))
          )}
          onClick={() => {
            const target = folderContextMenu?.fullFolderPath;
            setFolderContextMenu(null);
            if (target) {
              setMoveDialogMode({ kind: 'folder', folderPath: target });
            }
          }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          Rename / Move Folder...
        </MenuItem>
        <MenuItem
          disabled={isReadOnlyVault}
          onClick={() => {
            const target = folderContextMenu?.fullFolderPath;
            setFolderContextMenu(null);
            if (target !== undefined) {
              handleAddNewSecret(target);
            }
          }}
          sx={{ fontSize: '13px', py: 1, px: 2 }}
        >
          New Secret in Folder
        </MenuItem>
      </Menu>

      {/* Custom Sleek Toast Notification */}
      {toast?.open && (
        <Box
          sx={{
            position: 'fixed',
            bottom: 24,
            left: '50%',
            transform: 'translateX(-50%)',
            backgroundColor: 'var(--color-success-container)',
            color: 'var(--color-on-success-container)',
            border: '1px solid var(--color-success)',
            borderRadius: '12px',
            padding: '12px 24px',
            boxShadow: 'var(--elevation-3)',
            zIndex: 9999,
            display: 'flex',
            alignItems: 'center',
            gap: 1.5,
            animation: 'slideUp 0.3s cubic-bezier(0.2, 0, 0, 1)',
            backdropFilter: 'blur(10px)',
          }}
        >
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
            <polyline points="22 4 12 14.01 9 11.01" />
          </svg>
          <Typography variant="body2" sx={{ fontWeight: 600, fontFamily: 'var(--font-heading)' }}>
            {toast.message}
          </Typography>
        </Box>
      )}

      <style>{`
        @keyframes spin {
          0% { transform: rotate(0deg); }
          100% { transform: rotate(360deg); }
        }
        @keyframes slideUp {
          from { transform: translate(-50%, 24px); opacity: 0; }
          to { transform: translate(-50%, 0); opacity: 1; }
        }
      `}</style>
      </Box>
    </Box>
  );
}

// Check if a base64 string decodes to a valid printable text/log file content
function isTextFile(b64: string): boolean {
  try {
    const decoded = atob(b64);
    let nonPrintableCount = 0;
    for (let i = 0; i < Math.min(decoded.length, 1000); i++) {
      const code = decoded.charCodeAt(i);
      if (code === 0) return false; // Contains null bytes (binary)
      if (code < 32 && code !== 9 && code !== 10 && code !== 13) {
        nonPrintableCount++;
      }
    }
    return (nonPrintableCount / Math.min(decoded.length, 1000)) <= 0.3;
  } catch (e) {
    return false;
  }
}

// Component to render plain text / log files
function FlatTextViewer({ base64Data }: { base64Data: string }) {
  const textContent = useMemo(() => {
    try {
      return atob(base64Data);
    } catch (e) {
      return null;
    }
  }, [base64Data]);

  if (textContent === null) {
    return (
      <Box sx={{ p: 2, textAlign: 'center' }}>
        <Typography variant="body2" color="text.secondary">
          Failed to display file content.
        </Typography>
      </Box>
    );
  }

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', height: '100%', width: '100%', border: '1px solid var(--color-surface-variant)', borderRadius: '12px', overflow: 'hidden', minHeight: 0, minWidth: 0, flex: 1 }}>
      <Box sx={{ p: 1, backgroundColor: 'rgba(103, 80, 164, 0.05)', borderBottom: '1px solid var(--color-surface-variant)' }}>
        <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
          File Contents (Plain Text)
        </Typography>
      </Box>
      <Box 
        component="pre" 
        sx={{ 
          flex: 1, 
          m: 0, 
          p: 2, 
          overflow: 'auto', 
          fontFamily: 'var(--font-mono)', 
          fontSize: '13px', 
          lineHeight: '1.5', 
          backgroundColor: 'rgba(103, 80, 164, 0.01)', 
          userSelect: 'text', 
          whiteSpace: 'pre-wrap', 
          wordBreak: 'break-all' 
        }}
      >
        {textContent}
      </Box>
    </Box>
  );
}

// Custom page-flipping and scrolling PDF Viewer
interface PdfViewerProps {
  base64Data: string;
}

function PdfViewer({ base64Data }: PdfViewerProps) {
  const [numPages, setNumPages] = useState<number | null>(null);
  const [pageNumber, setPageNumber] = useState(1);
  const [scale, setScale] = useState(1.0);
  const [viewMode, setViewMode] = useState<'single' | 'scroll'>('single');
  const [error, setError] = useState<Error | null>(null);

  const pdfData = useMemo(() => {
    try {
      const binaryString = atob(base64Data);
      const len = binaryString.length;
      const bytes = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        bytes[i] = binaryString.charCodeAt(i);
      }
      return { data: bytes };
    } catch (e) {
      console.error('Failed to decode PDF base64:', e);
      return null;
    }
  }, [base64Data]);

  const onDocumentLoadSuccess = ({ numPages }: { numPages: number }) => {
    setNumPages(numPages);
    setPageNumber(1);
  };

  if (!pdfData) {
    return <Typography color="error">Failed to load PDF data</Typography>;
  }

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', height: '100%', width: '100%', border: '1px solid var(--color-surface-variant)', borderRadius: '12px', overflow: 'hidden', backgroundColor: 'var(--color-surface-container-lowest)', minHeight: 0, minWidth: 0, flex: 1 }}>
      {/* Toolbar */}
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', p: 1, backgroundColor: 'rgba(103, 80, 164, 0.05)', borderBottom: '1px solid var(--color-surface-variant)', flexWrap: 'wrap', gap: 1 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <IconButton 
            size="small" 
            disabled={pageNumber <= 1 || viewMode === 'scroll'} 
            onClick={() => setPageNumber(p => Math.max(p - 1, 1))}
          >
            <ChevronLeftIcon />
          </IconButton>
          <Typography variant="body2">
            {viewMode === 'scroll' 
              ? `Total Pages: ${numPages || '...'}`
              : `Page ${pageNumber} of ${numPages || '...'}`
            }
          </Typography>
          <IconButton 
            size="small" 
            disabled={!numPages || pageNumber >= numPages || viewMode === 'scroll'} 
            onClick={() => setPageNumber(p => Math.min(p + 1, numPages))}
          >
            <ChevronRightIcon />
          </IconButton>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Button 
            size="small" 
            variant="outlined" 
            onClick={() => setViewMode(m => m === 'single' ? 'scroll' : 'single')}
            sx={{ textTransform: 'none', height: '30px', fontSize: '12px' }}
          >
            {viewMode === 'single' ? 'Scroll View' : 'Single Page'}
          </Button>
          <Box sx={{ display: 'flex', alignItems: 'center' }}>
            <IconButton size="small" onClick={() => setScale(s => Math.max(s - 0.25, 0.5))}>
              <RemoveIcon fontSize="small" />
            </IconButton>
            <Typography variant="caption" sx={{ minWidth: '40px', textAlign: 'center' }}>
              {Math.round(scale * 100)}%
            </Typography>
            <IconButton size="small" onClick={() => setScale(s => Math.min(s + 0.25, 2.5))}>
              <AddIcon fontSize="small" />
            </IconButton>
          </Box>
        </Box>
      </Box>

      {/* Pages Container */}
      <Box sx={{ flex: 1, overflow: 'auto', p: 2, display: 'flex', flexDirection: 'column', alignItems: 'center', backgroundColor: '#525659', minHeight: 0 }}>
        <Document 
          file={pdfData} 
          onLoadSuccess={onDocumentLoadSuccess}
          onLoadError={(err) => setError(err)}
          loading={<CircularProgress size={24} sx={{ color: 'var(--color-primary)' }} />}
          error={
            <Box sx={{ p: 2, textAlign: 'center', color: '#ff8a80' }}>
              <Typography variant="body2" sx={{ fontWeight: 600 }}>Error loading PDF document.</Typography>
              {error && (
                <Typography variant="caption" sx={{ display: 'block', mt: 1, fontFamily: 'monospace', opacity: 0.85, wordBreak: 'break-all' }}>
                  {error.message || String(error)}
                </Typography>
              )}
            </Box>
          }
        >
          {viewMode === 'single' ? (
            <Box sx={{ boxShadow: 'var(--elevation-2)', backgroundColor: '#fff', borderRadius: '4px', overflow: 'hidden' }}>
              <Page 
                pageNumber={pageNumber} 
                scale={scale} 
                renderTextLayer={false} 
                renderAnnotationLayer={false} 
              />
            </Box>
          ) : (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              {Array.from(new Array(numPages || 0), (_, index) => (
                <Box key={index} sx={{ boxShadow: 'var(--elevation-2)', backgroundColor: '#fff', borderRadius: '4px', overflow: 'hidden' }}>
                  <Page 
                    pageNumber={index + 1} 
                    scale={scale} 
                    renderTextLayer={false} 
                    renderAnnotationLayer={false} 
                  />
                </Box>
              ))}
            </Box>
          )}
        </Document>
      </Box>
    </Box>
  );
}

function decodeBase64ToBytes(base64Data: string): Uint8Array {
  const cleaned = base64Data.replace(/\s+/g, '');
  const binaryString = atob(cleaned);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

interface BinaryMediaViewerProps {
  kind: 'audio' | 'video';
  base64Data: string;
  mimeType: string;
  filename: string;
}

function BinaryMediaViewer({ kind, base64Data, mimeType, filename }: BinaryMediaViewerProps) {
  const [mediaUrl, setMediaUrl] = useState<string | null>(null);
  const [decodeError, setDecodeError] = useState<string | null>(null);

  useEffect(() => {
    let revoked = false;
    let objectUrl: string | null = null;
    try {
      const bytes = decodeBase64ToBytes(base64Data);
      if (typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
        const blob = new Blob([bytes], { type: mimeType || (kind === 'video' ? 'video/mp4' : 'audio/mpeg') });
        objectUrl = URL.createObjectURL(blob);
        setMediaUrl(objectUrl);
      } else {
        setMediaUrl(`data:${mimeType};base64,${base64Data}`);
      }
      setDecodeError(null);
    } catch (e: any) {
      if (!revoked) {
        setMediaUrl(null);
        setDecodeError(e?.message || 'Failed to decode media payload.');
      }
    }
    return () => {
      revoked = true;
      if (objectUrl && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
        URL.revokeObjectURL(objectUrl);
      }
    };
  }, [base64Data, mimeType, kind]);

  if (decodeError) {
    return (
      <Box sx={{ p: 3, textAlign: 'center' }}>
        <Typography variant="body2" color="error">
          {decodeError}
        </Typography>
      </Box>
    );
  }

  if (!mediaUrl) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}>
        <CircularProgress size={28} sx={{ color: 'var(--color-primary)' }} />
      </Box>
    );
  }

  return (
    <Box
      sx={{
        flex: 1,
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 2,
        borderRadius: '12px',
        border: '1px solid var(--color-surface-variant)',
        p: 3,
        backgroundColor: kind === 'video' ? 'rgba(8, 7, 13, 0.9)' : 'rgba(103, 80, 164, 0.04)',
        minHeight: 0,
        width: '100%',
      }}
    >
      {kind === 'video' ? (
        <video
          controls
          preload="metadata"
          src={mediaUrl}
          style={{
            maxWidth: '100%',
            maxHeight: '100%',
            borderRadius: '8px',
            backgroundColor: '#000',
          }}
        />
      ) : (
        <Box sx={{ width: '100%', maxWidth: 560, display: 'flex', flexDirection: 'column', gap: 1.5, alignItems: 'center' }}>
          <Typography variant="subtitle2" sx={{ fontWeight: 600, wordBreak: 'break-word', textAlign: 'center' }}>
            {filename}
          </Typography>
          <audio
            controls
            preload="metadata"
            src={mediaUrl}
            style={{ width: '100%' }}
          />
        </Box>
      )}
      <Typography variant="caption" color="text.secondary">
        {mimeType} (decrypted in RAM)
      </Typography>
    </Box>
  );
}

function MarkdownFileViewer({ base64Data }: { base64Data: string }) {
  const [mode, setMode] = useState<'rendered' | 'raw'>('rendered');
  const textContent = useMemo(() => {
    try {
      const bytes = decodeBase64ToBytes(base64Data);
      return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    } catch {
      return null;
    }
  }, [base64Data]);

  if (textContent === null) {
    return (
      <Box sx={{ p: 2, textAlign: 'center' }}>
        <Typography variant="body2" color="text.secondary">
          Failed to display Markdown file content.
        </Typography>
      </Box>
    );
  }

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', height: '100%', width: '100%', border: '1px solid var(--color-surface-variant)', borderRadius: '12px', overflow: 'hidden', minHeight: 0, minWidth: 0, flex: 1 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', px: 1.5, py: 0.75, backgroundColor: 'rgba(103, 80, 164, 0.05)', borderBottom: '1px solid var(--color-surface-variant)' }}>
        <Typography variant="caption" sx={{ fontWeight: 600, color: 'var(--color-outline)' }}>
          Markdown Document
        </Typography>
        <Box sx={{ display: 'flex', gap: 0.5 }}>
          <Button
            size="small"
            variant={mode === 'rendered' ? 'contained' : 'text'}
            onClick={() => setMode('rendered')}
            sx={{ textTransform: 'none', minWidth: 'auto', px: 1.25, py: 0.25, fontSize: '11px' }}
          >
            Rendered
          </Button>
          <Button
            size="small"
            variant={mode === 'raw' ? 'contained' : 'text'}
            onClick={() => setMode('raw')}
            sx={{ textTransform: 'none', minWidth: 'auto', px: 1.25, py: 0.25, fontSize: '11px' }}
          >
            Raw
          </Button>
        </Box>
      </Box>
      {mode === 'rendered' ? (
        <Box
          className="markdown-body"
          onClick={(e) => {
            const target = e.target as HTMLElement | null;
            const anchor = target?.closest?.('a') as HTMLAnchorElement | null;
            if (!anchor) return;
            const href = anchor.getAttribute('href');
            if (!href) return;
            e.preventDefault();
            if (isSafeExternalUrl(href)) {
              window.windowControl?.openExternal(href).catch((err) => {
                console.error('Failed to open external URL:', err);
              });
            }
          }}
          sx={{
            flex: 1,
            p: 2,
            overflow: 'auto',
            fontSize: '14px',
            lineHeight: '1.6',
            userSelect: 'text',
          }}
          dangerouslySetInnerHTML={{ __html: renderSafeMarkdown(textContent) }}
        />
      ) : (
        <Box
          component="pre"
          sx={{
            flex: 1,
            m: 0,
            p: 2,
            overflow: 'auto',
            fontFamily: 'var(--font-mono)',
            fontSize: '13px',
            lineHeight: '1.5',
            userSelect: 'text',
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-word',
          }}
        >
          {textContent}
        </Box>
      )}
    </Box>
  );
}
