<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../src/assets/products/void-core-lockup-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="../src/assets/products/void-core-lockup-light.svg">
    <img src="../src/assets/products/void-core-lockup-light.svg" alt="Void Core" height="64">
  </picture>
</p>

<p align="center">
  <strong>Shared Rust cryptographic, vault-backend, and secret-model engine powering Void Android and Void Desktop.</strong>
</p>

<p align="center">
  <a href="#"><img src="https://img.shields.io/badge/crate-void--core-FB923C?style=flat-square" alt="void-core"></a>
  <a href="https://mozilla.github.io/uniffi-rs/"><img src="https://img.shields.io/badge/FFI-UniFFI-B599FF?style=flat-square" alt="UniFFI"></a>
  <a href="../README.md"><img src="https://img.shields.io/badge/part%20of-Void-8F6FD8?style=flat-square" alt="Part of Void"></a>
</p>

---

Shared Rust cryptographic, vault-backend, and secret-model library for **Void Android** (via [Mozilla UniFFI](https://mozilla.github.io/uniffi-rs/)) and **Void Desktop** (future N-API / CLI reuse per [RFC 0001](../rfcs/0001-post-ai-security-evolution.md) and [RFC 0003](../rfcs/0003-void-android.md)).

## Modules

- `src/crypto/age_engine.rs` — Hybrid post-quantum `age1pq1...` (`mlkem768x25519` via `age v0.13`), classic `age1...` / `ssh-*` / `scrypt`, custom **`piv-p256` / `p256tagv2`** (`age-plugin-yubikey`, zero-tap local encrypt + hardware ECDH decrypt), and custom **`fido2-hmac`** (`age-plugin-fido2-hmac`, CTAP2 `hmac-secret` with immediate `Zeroizing` RAM wipe).
- `src/crypto/openpgp_engine.rs` — ISO 7816-4 OpenPGP smartcard APDU layer (`SELECT`, `0xC4` retry counter, `0x5F50` URL, `VERIFY PW1 P2=0x82`, `PSO: DECIPHER` with `0x61 XX` chaining) guarded by the PIN lockout guard.
- `src/crypto/hardware.rs` — Unified `HardwareTransport` UniFFI callback interface and triple-applet PIN lockout guard (aborts at `<= 1` remaining attempt).
- `src/vault/` — `VoidNativeBackend` (exact [`void-native` v1](../docs/void-native-format.md) schema + deterministic 3-way `index.age` merge + tombstones + opaque commit messages), `AgeGitBackend` (reads both Void JSON and `gopass` text `.age` payloads), and `GopassGpgBackend` (nested `.gpg-id` + `.public-keys/`).
- `src/model/` — `gopass` secret parser/serializer, canonical SHA-256 `payloadHash`, `QuickCreate` & `/new domain user` parser, RFC 6238 TOTP (`SHA1`/`SHA256`/`SHA512`), and CSPRNG password/passphrase/PIN generator (2,271-word desktop wordlist).
- `src/ffi/` — UniFFI exports (`uniffi-bindgen` generates Kotlin bindings).

## Build & Test

```bash
# Run host unit tests
cargo test --lib

# Cross-compile for Android & regenerate Kotlin bindings (Windows / POSIX)
../scripts/build-android-core.ps1
../scripts/build-android-core.sh
```
