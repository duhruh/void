# `:core-hardware`

Android hardware security module bridging **YubiKey NFC / USB-C**, **AndroidKeyStore (`BIOMETRIC_STRONG` + `StrongBox`)**, and the native Rust [`void-core`](../../core/README.md) library via UniFFI.

See [`../README.md`](../README.md) for workspace setup.

## Key Files

- `YubiKeyTransportManager.kt`: manages YubiKit `2.6.0` NFC and USB-C discovery and sessions across all three applets (PIV, FIDO2, OpenPGP).
- `AndroidHardwareTransport.kt`: implements the UniFFI `HardwareTransport` callback interface used by Rust `void-core`, enforcing the triple-applet PIN lockout guard (blocks verification when `<= 1` retry remains).
- `BiometricCapability.kt`: classifies device auth strictly (Class 3 `BIOMETRIC_STRONG` vs Class 2 `BIOMETRIC_WEAK`).
- `BiometricVaultKeystore.kt`: 4-layer biometric keystore with automatic `StrongBox` to TEE fallback and graceful handling of `KeyPermanentlyInvalidatedException`.
- `HardwareModels.kt`: shared applet enums, discovery state, and transport metadata.
- `src/main/java/uniffi/void_core/void_core.kt`: generated UniFFI Kotlin bindings (**do not edit by hand**).
- `src/main/jniLibs/{arm64-v8a,x86_64}/libvoid_core.so`: cross-compiled native Rust libraries.

## Regenerating Native Bindings

After modifying Rust code under `core/`, rebuild both `.so` libraries and regenerate `void_core.kt`:

```bash
# From android/core-hardware/
../../scripts/build-android-core.sh    # POSIX
..\..\scripts\build-android-core.ps1   # Windows PowerShell
```

## Tests

```bash
# Run unit tests for :core-hardware (HardwarePolicyTest)
./gradlew :core-hardware:testDebugUnitTest
```
