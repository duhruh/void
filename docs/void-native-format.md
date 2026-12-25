<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../src/assets/lockup-integrated-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="../src/assets/lockup-integrated-light.svg">
    <img src="../src/assets/lockup-integrated-light.svg" alt="Void" width="180">
  </picture>
</p>

<h1 align="center">Void Native Vault Format (<code>void-native</code> v1)</h1>

The `void-native` format (specified in [RFC 0001 §4.2](../rfcs/0001-post-ai-security-evolution.md)) is **Void**'s default post-quantum storage backend alongside **Age+Git** and optional legacy **`gopass`** compatibility mounts. It eliminates plaintext filename, directory tree, and tag leakage while remaining 100% VCS-friendly and decryptable without Void installed.

## Directory Layout

```text
<vault-root>/
├── vault.json              # Public format header (NO paths, tags, labels, or secrets)
├── index.age               # Encrypted JSON VoidNativeIndex (entries + tombstones)
├── entries/
│   └── <uuid>.age          # Encrypted JSON typed entry payload (opaque UUIDv4 name)
└── blobs/
    └── <uuid>.age          # Encrypted binary attachment (opaque UUIDv4 name)
```

All filenames inside `entries/` and `blobs/` are strictly validated UUIDs (`/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i`). Original entry paths, service names, tags, and attachment filenames are never written to disk in plaintext.

Newly initialized vaults default to **Jujutsu (`jj`)** via `jj git init` when available, with automatic fallback to `fallbackVcsAdapter` (typically `git`) when `jj` is unavailable or returns `ENOENT`/`UNSUPPORTED_OPERATION`, plus explicit override via `preferredVcs`.

## JSON Schemas

### 1. `vault.json` (Public Header)

Contains only non-sensitive format metadata and public recipient identifiers:

```json
{
  "format": "void-native",
  "version": 1,
  "cryptoSuite": "age-mlkem768-x25519",
  "recipients": [
    {
      "id": "age1pq1...",
      "kind": "age-pq",
      "isPostQuantum": true,
      "isHardwareBacked": false
    }
  ],
  "createdAt": 1766448000000
}
```

### 2. `index.age` (Encrypted JSON Index)

Encrypted with standard `age` (hybrid post-quantum `ML-KEM-768 + X25519` recommended). Decrypted only in RAM while unlocked and purged on lock/suspend/quit (`purgeVolatileState()`).

```json
{
  "version": 1,
  "updatedAt": 1766448000000,
  "entries": {
    "0f3a9c12-4b5e-4c1a-9f8e-1234567890ab": {
      "uuid": "0f3a9c12-4b5e-4c1a-9f8e-1234567890ab",
      "path": "work/openai-api-key",
      "type": "api_credential",
      "tags": ["work", "ai"],
      "updatedAt": 1766448000000,
      "brokerable": true,
      "policy": {
        "brokerable": true,
        "allow_raw_read": false,
        "allowed_hosts": ["api.openai.com"],
        "inject_mode": "http_header",
        "header_template": "Authorization: Bearer {{secret}}",
        "require_touch": true,
        "max_lease_seconds": 600
      },
      "blobUuid": "c2e84a91-8a11-4d22-b91c-abcdef012345",
      "payloadHash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "deviceId": "laptop-1"
    }
  },
  "tombstones": {
    "84b1d70e-1111-4222-8333-444455556666": {
      "uuid": "84b1d70e-1111-4222-8333-444455556666",
      "deletedAt": 1766447900000,
      "deviceId": "desktop-1"
    }
  }
}
```

Optional conflict-copy fields on an index entry:

- `payloadHash`: Deterministic SHA-256 hex digest of canonically sorted payload fields (`secret`, `metadata`, `body`, `attachmentRef`, `blobUuid`) so concurrent password/body rotations are detected during index merge without decrypting every entry.
- `payloadUnavailable`: Set to `true` when a `concurrent_edit` conflict copy's losing ciphertext could not be retrieved during sync; Void never duplicates the winning side's secret as if it were the loser.
- `conflictOf` / `conflictReason`: Links a conflict copy back to its original entry UUID and cause (`concurrent_edit`).

### 3. `entries/<uuid>.age` (Encrypted Entry Payload)

```json
{
  "version": 1,
  "uuid": "0f3a9c12-4b5e-4c1a-9f8e-1234567890ab",
  "path": "work/openai-api-key",
  "type": "api_credential",
  "tags": ["work", "ai"],
  "updatedAt": 1766448000000,
  "secret": "sk-...",
  "metadata": {
    "org": "example"
  },
  "body": "Production API key notes",
  "blobUuid": "c2e84a91-8a11-4d22-b91c-abcdef012345",
  "policy": {
    "brokerable": true,
    "allow_raw_read": false,
    "allowed_hosts": ["api.openai.com"],
    "inject_mode": "http_header",
    "header_template": "Authorization: Bearer {{secret}}",
    "require_touch": true,
    "max_lease_seconds": 600
  }
}
```

### 4. `blobs/<uuid>.age` (Encrypted Binary Attachment)

Raw binary bytes encrypted directly as a standard `age` ciphertext. Streamed strictly in RAM (50 MiB cap by default), never written to OS temp directories, and zeroized in memory after use. Before reading or decrypting a blob, `readBinaryStream()` checks ciphertext size via `stat()` against `maxBinarySizeBytes + 128 KiB`. Calling `purgeVolatileState()` aborts and destroys all active read/write streams before zeroizing buffers, clearing `cachedIndex`, and clearing `lastMergeConflicts`, preventing zero-filled reads or writes.

## Opaque Commit Messages

To prevent VCS history from leaking which accounts or secrets exist, every `VoidNativeBackend` commit uses fixed opaque messages:

| Operation | Commit Message |
| :--- | :--- |
| Initialize vault | `void: init vault` |
| Create / update entry | `void: update entry` |
| Delete entry | `void: remove entry` |
| Update binary blob | `void: update binary` |
| Sync & merge index | `void: sync index` |
| Approve policy change | `void: update policy` |

All ciphertext writes are performed atomically via `<file>.<uuid>.tmp`, `fsync`, and `rename` (with brief retry/backoff on Windows `EPERM`/`EBUSY`/`EACCES`) before committing.

## Three-Way `index.age` Merge Semantics

Because `index.age` is an encrypted JSON blob, raw Git/JJ text merges cannot resolve concurrent offline edits. `mergeVoidNativeIndices(base, local, remote)` performs a deterministic three-way merge keyed by entry UUID, `updatedAt`, and delete tombstones:

1. **Disjoint additions:** Entries added only on local or only on remote are preserved.
2. **Uncontested deletes:** If one side deleted an entry (tombstone) without a concurrent edit on the other side, the tombstone is retained, the entry is removed, and orphaned `entries/<uuid>.age` and unreferenced `blobs/<blobUuid>.age` files are unlinked from disk.
3. **Tombstone retention:** When both sides deleted the same UUID, the newer `deletedAt` tombstone wins (with symmetric `deviceId` tie-breaking on equal timestamps).
4. **Edit vs. delete conflict:** If one side edited the entry (including `payloadHash` changes) while the other deleted it, the **edited entry is preserved** (zero data loss) and an `edit_vs_delete` conflict record is emitted.
5. **Identical concurrent edits:** If both sides changed to identical logical content (including `payloadHash` when present), they deduplicate cleanly with zero conflict.
6. **Concurrent divergence (same UUID):** The winner is chosen deterministically and symmetrically (`updatedAt`, then `deviceId`, `payloadHash`, `path`) and stays at the original UUID. The losing side is saved as a **conflict copy** under a fresh UUID with logical path suffix ` (conflict)`, `conflictOf: <originalUuid>`, and `conflictReason: 'concurrent_edit'`. Void retrieves the losing side's ciphertext (via `readRevisionEntry` / `vcsAdapter.readFileAtRevision` or pre-sync local snapshot), decrypts it in RAM, rewrites `uuid`, `path`, `conflictOf`, `conflictReason`, and anchored `policy`, and re-encrypts it to live recipients. If the losing ciphertext cannot be retrieved, `payloadUnavailable: true` is set on the conflict index entry with a warning in `lastMergeConflicts` instead of duplicating the winner's secret.

By default, `sync()` loads `base`/`local`/`remote` revisions of `index.age` and entry ciphertexts through `vcsAdapter.readFileAtRevision()` (with optional `readRevisionIndex` / `readRevisionEntry` overrides). Non-`ENOENT` read/decrypt errors on the pre-sync local index are propagated rather than silently replaced with an empty index. If `sync()` reports VCS conflicts, Void resolves from revision snapshots instead of attempting to decrypt conflict markers on disk.

## Remote `BrokerPolicy` Trust Anchoring

Every secret defaults to deny-all for AI agents (`brokerable: false`, `allow_raw_read: false`, `allowed_hosts: []`, `require_touch: true`, `max_lease_seconds: 0`).

`VoidNativeBackend` accepts optional `loadTrustedPolicies` and `saveTrustedPolicies` persistence hooks. Authoritative local trust anchors take strict precedence over `index.age` on disk, and both `list()` and `get()` derive `brokerable` from `resolveActivePolicy()`. During sync, Void validates the decrypted index schema strictly (rejecting arrays, non-UUID keys, malformed `BrokerPolicy` fields, invalid `allowed_hosts` containing schemes/ports/paths/`@`/whitespace/control chars, and non-finite or negative `max_lease_seconds`) and compares each entry's effective trusted local policy against the incoming remote policy using `isPolicyEscalation()`. Any privilege expansion is flagged:

- `brokerable`: `false`/absent → `true`
- `allow_raw_read`: `false`/absent → `true`
- `allowed_hosts`: any new host added (plus `wildcard_host_introduced` if `*` is introduced)
- `require_touch`: `true`/absent → `false`
- `max_lease_seconds`: increased above previous value, or any `NaN`/`Infinity`/negative/non-number value
- `inject_mode`: any upward move in the strict lattice `undefined` (0) < `'http_header'` (1) < `'env'` (2) < `'raw'` (3)
- `header_template`: modified unconditionally (even when `brokerable: false`) to prevent pre-planting

When an escalation is detected, Void **does not activate it automatically**. The previous trusted policy (or default-deny if none existed) remains active in the merged index, and a `PolicyEscalation` record (keyed by `conflictUuid` when a local-winning conflict places the remote entry on a conflict copy, and including `previousPath` when paths diverge) is queued for explicit user review via `approvePolicyEscalation(uuid)` or `rejectPolicyEscalation(uuid)`. Both approve and reject persist updated trust anchors via `saveTrustedPolicies`.

Policy **narrowing** (e.g., setting `brokerable: false`, removing hosts, enabling `require_touch: true`, shortening leases, or moving down the `inject_mode` lattice without modifying `header_template`) applies immediately without friction.

## Independent Recovery (Zero Vendor Lock-In)

Every encrypted file is a standard `age` ciphertext containing plain JSON or raw bytes. You can inspect and recover any vault with the standard `age` (or `rage`) CLI—no Void installation required:

```bash
# 1. Inspect public header (no secrets)
cat vault.json

# 2. Decrypt the encrypted index to find entry UUIDs and logical paths
age --decrypt -i ~/.config/age/key.txt index.age | jq .

# 3. Decrypt a specific entry by UUID
age --decrypt -i ~/.config/age/key.txt entries/0f3a9c12-4b5e-4c1a-9f8e-1234567890ab.age | jq .

# 4. Decrypt a binary attachment by blobUuid
age --decrypt -i ~/.config/age/key.txt -o recovered-file.bin blobs/c2e84a91-8a11-4d22-b91c-abcdef012345.age
```

With `rage`, substitute `rage --decrypt` for `age --decrypt`.
