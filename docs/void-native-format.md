# Void Native Vault Format (`void-native` v1)

The `void-native` format (specified in [RFC 0001 §4.2](../rfcs/0001-post-ai-security-evolution.md)) eliminates plaintext filename, directory tree, and tag leakage while remaining 100% VCS-friendly and decryptable without Void installed.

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

Newly initialized vaults default to **Jujutsu (`jj`)** via `jj git init` when available, with automatic fallback to `git` (and explicit override via `preferredVcs`).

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

Raw binary bytes encrypted directly as a standard `age` ciphertext. Streamed strictly in RAM (50 MiB cap by default), never written to OS temp directories, and zeroized in memory after use.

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

All ciphertext writes are performed atomically via `<file>.tmp` followed by `rename` before committing.

## Three-Way `index.age` Merge Semantics

Because `index.age` is an encrypted JSON blob, raw Git/JJ text merges cannot resolve concurrent offline edits. `mergeVoidNativeIndices(base, local, remote)` performs a deterministic three-way merge keyed by entry UUID, `updatedAt`, and delete tombstones:

1. **Disjoint additions:** Entries added only on local or only on remote are preserved.
2. **Uncontested deletes:** If one side deleted an entry (tombstone) without a concurrent edit on the other side, the tombstone is retained and the entry is removed.
3. **Tombstone retention:** When both sides deleted the same UUID, the newer `deletedAt` tombstone wins.
4. **Edit vs. delete conflict:** If one side edited the entry while the other deleted it, the **edited entry is preserved** (zero data loss) and an `edit_vs_delete` conflict record is emitted.
5. **Identical concurrent edits:** If both sides changed to identical logical content, they deduplicate cleanly with zero conflict.
6. **Concurrent divergence (same UUID):** The newer entry (`updatedAt`) stays at the original UUID, and the losing side is saved as a **conflict copy** under a fresh UUID with logical path suffix ` (conflict)` and `conflictOf: <originalUuid>`.

## Remote `BrokerPolicy` Trust Anchoring

Every secret defaults to deny-all for AI agents (`brokerable: false`, `allow_raw_read: false`, `allowed_hosts: []`, `require_touch: true`, `max_lease_seconds: 0`).

During sync, Void compares each entry's effective trusted local policy against the incoming remote policy using `isPolicyEscalation()`. Any privilege expansion is flagged:

- `brokerable`: `false`/absent → `true`
- `allow_raw_read`: `false`/absent → `true`
- `allowed_hosts`: any new host added (plus `wildcard_host_introduced` if `*` is introduced)
- `require_touch`: `true`/absent → `false`
- `max_lease_seconds`: increased above previous value (or `> 0` when previously absent/`0`)
- `inject_mode`: widened to `'raw'` from `'http_header'`, `'env'`, or absent
- `header_template`: modified while `brokerable: true`

When an escalation is detected, Void **does not activate it automatically**. The previous trusted policy (or default-deny if none existed) remains active in the merged index, and a `PolicyEscalation` record is queued for explicit user review via `approvePolicyEscalation(uuid)` or `rejectPolicyEscalation(uuid)`.

Policy **narrowing** (e.g., setting `brokerable: false`, removing hosts, enabling `require_touch: true`, shortening leases) applies immediately without friction.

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
