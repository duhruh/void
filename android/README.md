<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../src/assets/products/void-android-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="../src/assets/products/void-android-lockup-light.svg">
    <img src="../src/assets/products/void-android-lockup-light.svg" alt="Void Android" height="64">
  </picture>
</p>

<p align="center">
  <strong>Native Kotlin + Jetpack Compose Material 3 companion for Void, powered by the shared Rust <code>void-core</code> engine.</strong>
</p>

<p align="center">
  <a href="#"><img src="https://img.shields.io/badge/Android-9%2B%20(API%2028)-4ADE80?style=flat-square&logo=android&logoColor=white" alt="Android 9+"></a>
  <a href="https://kotlinlang.org/"><img src="https://img.shields.io/badge/Kotlin-2.1-7F52FF?style=flat-square&logo=kotlin&logoColor=white" alt="Kotlin 2.1"></a>
  <a href="../core/README.md"><img src="https://img.shields.io/badge/core-void--core-FB923C?style=flat-square" alt="void-core"></a>
  <a href="../README.md"><img src="https://img.shields.io/badge/part%20of-Void-8F6FD8?style=flat-square" alt="Part of Void"></a>
</p>

---

Native Kotlin + Jetpack Compose Material 3 companion for **Void** (`com.voidsecurity.app`), backed by the shared Rust [`void-core`](../core/README.md) library via Mozilla UniFFI.

- `minSdk`: 28 (Android 9)
- `compileSdk` / `targetSdk`: 35 (Android 15)
- Kotlin `2.1.0`, AGP `8.7.3`, Compose BOM `2024.12.01`, Gradle `8.11.1`

For user-facing setup and release info, see [docs/android-docs.html](../docs/android-docs.html), [docs/android.html](../docs/android.html), and [RFC 0003](../rfcs/0003-void-android.md).

## Modules

| Module | Purpose |
| --- | --- |
| [`:app`](./app/README.md) | Compose UI, Obsidian Singularity theme, Gatekeeper sheet, Quick Settings Tiles, Widget, Void Drop, security hardening |
| [`:core-hardware`](./core-hardware/README.md) | YubiKit NFC/USB-C transport (PIV, FIDO2, OpenPGP), UniFFI bridge to `libvoid_core.so`, 4-layer `BIOMETRIC_STRONG` + `StrongBox` keystore |
| [`:core-sync`](./core-sync/README.md) | `AndroidKeyStore` ECDSA P-256 SSH keys, GitHub Device Flow Deploy Key client, JGit 7.1 SSH sync, `WorkManager` offline push queue |
| [`:feature-autofill`](./feature-autofill/README.md) | Android `AutofillService` with `AssistStructure` parsing, domain/package matching, and Android 11+ inline chips |
| [`../core`](../core/README.md) | Shared Rust crate (`void-core`) providing `age`, OpenPGP APDUs, `void-native` v1, TOTP, pwgen, and UniFFI bindings |

## Prerequisites

- **JDK 17 or 21** (CI uses Temurin JDK 21)
- **Android SDK 35** and **Build Tools 35.0.0**
- **Android NDK `27.2.12479018`** (only needed when rebuilding `core/`)
- **Rust + `cargo-ndk`** with `aarch64-linux-android` and `x86_64-linux-android` targets (only needed when changing `core/`)

## Build & Test

```bash
# Rebuild native libvoid_core.so libraries and regenerate UniFFI Kotlin bindings
../scripts/build-android-core.sh    # POSIX
..\scripts\build-android-core.ps1   # Windows PowerShell

# Run all unit tests and build the debug APK
./gradlew testDebugUnitTest assembleDebug

# Build signed/split release APKs (matches GitHub Releases & Obtainium)
./gradlew assembleRelease \
  -PVOID_ENABLE_ABI_SPLITS=true \
  -PVOID_VERSION_NAME=1.0.0 \
  -PVOID_VERSION_CODE=1
```

## Optional Environment Variables

Release builds run cleanly without secrets (falling back to debug signing when unset). Configure these in CI or locally for production releases:

| Variable | Purpose |
| --- | --- |
| `ANDROID_KEYSTORE_BASE64` | Base64-encoded release `.jks` keystore (required for in-place Obtainium upgrades) |
| `ANDROID_KEYSTORE_PASSWORD` | Keystore password |
| `ANDROID_KEY_ALIAS` | Signing key alias |
| `ANDROID_KEY_PASSWORD` | Signing key password |
| `VOID_GITHUB_CLIENT_ID` | GitHub OAuth App Client ID (Device Flow enabled) for one-tap Deploy Key setup |

## Demo Screen Launch Helper

For local UI inspection and screenshot capture, the debug build accepts `com.voidsecurity.app.EXTRA_DEMO_SCREEN` (`MainActivity` keeps `FLAG_SECURE` enabled on all normal launches and clears it only when this extra is provided):

```bash
adb shell am force-stop com.voidsecurity.app.debug
adb shell am start -W -n com.voidsecurity.app.debug/com.voidsecurity.app.MainActivity \
  --es com.voidsecurity.app.EXTRA_DEMO_SCREEN vault-home
```

Supported values: `vault-home`, `secret-detail`, `nfc-gatekeeper`, `quick-create`, `autofill-inline`, `git-onboarding`, `void-drop`, `settings`.
