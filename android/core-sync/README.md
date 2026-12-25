# `:core-sync`

Hardware-backed Git synchronization and GitHub Deploy Key onboarding module. Uses non-extractable ECDSA P-256 keys inside `AndroidKeyStore` so no plaintext SSH private key or persistent GitHub OAuth token is ever stored on disk.

See [`../README.md`](../README.md) for workspace setup.

## Key Files

- `OpenSshKeyEncoder.kt`: encodes `java.security.PublicKey` (ECDSA P-256) into OpenSSH `ecdsa-sha2-nistp256` format and builds GitHub Deploy Keys deep links.
- `AndroidKeyStoreSshSessionFactory.kt`: JGit `7.1` / Apache MINA SSHD session factory that signs SSH authentication challenges directly using the hardware-backed `AndroidKeyStore` keypair.
- `GitHubDeviceFlowClient.kt`: executes GitHub OAuth Device Flow (`github.com/login/device`), installs the public key as a single-repo Deploy Key (`POST /repos/{owner}/{repo}/keys`), and immediately zeroizes the OAuth token from memory.
- `VaultGitRepository.kt`: local clone, commit, pull, and push wrapper handling empty remotes and offline state cleanly.
- `VaultSyncWorker.kt`: `WorkManager` worker for resilient background pushes.

## Tests

`SyncModuleTest.kt` covers OpenSSH encoding, GitHub Device Flow with OkHttp `MockWebServer`, and JGit clone/commit/pull/push against a local bare repository.

```bash
# Run unit tests for :core-sync
./gradlew :core-sync:testDebugUnitTest
```
