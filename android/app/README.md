# `:app`

Application module for **Void for Android** (`com.voidsecurity.app`). Hosts the Jetpack Compose Material 3 UI, Obsidian Singularity theme, runtime security hardening, Quick Settings Tiles, Home Screen Widget, Void Drop client, and Autofill bridge wiring.

See [`../README.md`](../README.md) for workspace setup and build commands.

## Key Files

### Entrypoints
- `VoidApplication.kt`: registers the live `AutofillBridgeProvider` into `AutofillBridgeRegistry`.
- `MainActivity.kt`: `singleTask` Compose host enforcing `FLAG_SECURE` by default, dark edge-to-edge `SystemBarStyle`, `EXTRA_LAUNCH_ACTION` routing (Tiles/shortcuts), and `EXTRA_DEMO_SCREEN` preview routing.

### UI & Theme
- `ui/theme/Color.kt`, `Type.kt`, `Theme.kt`: Obsidian Dark (`#08070D`), Light (`#FAF9FD`), AMOLED, and Material You tokens.
- `ui/components/VoidAnimatedLogo.kt`: Silver Core Mist `[◉]` emblem with pulse animation.
- `ui/components/TotpRingCard.kt`: live RFC 6238 countdown ring.
- `ui/components/NfcGatekeeperSheet.kt`: glassmorphic YubiKey tap sheet with PIN lockout guard UI.
- `ui/components/MarkdownText.kt`: native Compose Markdown renderer (no WebView).
- `ui/screens/VaultHomeScreen.kt`: multi-vault switcher, search & `/new domain user` instant create bar.
- `ui/screens/SecretDetailScreen.kt`: decrypted secret inspector, live TOTP, metadata copy, Markdown notes.
- `ui/screens/QuickCreateAndPwgenSheets.kt`: zero-tap Quick Create and CSPRNG password generator sheets.
- `ui/screens/OnboardingScreen.kt`: GitHub Device Flow Deploy Key, hardware SSH key copy, and YubiKey discovery.
- `ui/screens/AutofillPreviewAndDropScreens.kt`: Autofill inline chip preview, Void Drop mobile screen, and Settings.
- `ui/seasonal/SeasonalEffectsOverlay.kt`: optional subtle seasonal overlays.

### Security, Media & System Integrations
- `security/VoidClipboardManager.kt`: marks Android 13+ clipboard copies with `ClipDescription.EXTRA_IS_SENSITIVE` and schedules automatic purge.
- `security/ScreenLockReceiver.kt`: registers `ACTION_SCREEN_OFF` with `ContextCompat.RECEIVER_NOT_EXPORTED` (Android 14+ safe) to wipe `VolatileSecretCache`, lock keystore, and clear clipboard immediately.
- `media/RamAttachmentViewer.kt`: in-memory image/PDF rendering without writing temp files to disk.
- `system/VoidTilesAndWidget.kt`: `VoidSearchTileService`, `VoidPwgenTileService`, and `VoidSearchWidgetProvider`.
- `system/AutofillAuthActivity.kt`: authentication trampoline for Autofill requests.
- `drop/VoidDropClient.kt`: mobile client for ephemeral E2EE Void Drop transfers.
- `res/values-v31/themes.xml`: `#08070D` dark splash screen matching Obsidian Singularity.

## Tests

```bash
# Run unit tests for :app (AppLogicTest, VoidDropAndSeasonalTest)
./gradlew :app:testDebugUnitTest
```
