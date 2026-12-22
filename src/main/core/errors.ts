export class VaultError extends Error {
  readonly code: string;
  readonly cause?: unknown;

  constructor(message: string, code = 'VAULT_ERROR', cause?: unknown) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    if (cause !== undefined) {
      this.cause = cause;
    }
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class VaultNotFoundError extends VaultError {
  constructor(vaultId: string, cause?: unknown) {
    super(`Vault not found: ${vaultId}`, 'VAULT_NOT_FOUND', cause);
  }
}

export class EntryNotFoundError extends VaultError {
  constructor(entryId: string, vaultId?: string, cause?: unknown) {
    const target = vaultId ? `${vaultId}/${entryId}` : entryId;
    super(`Entry not found: ${target}`, 'ENTRY_NOT_FOUND', cause);
  }
}

export class CryptoProviderError extends VaultError {
  constructor(message: string, cause?: unknown) {
    super(message, 'CRYPTO_PROVIDER_ERROR', cause);
  }
}

export class VcsSyncError extends VaultError {
  constructor(message: string, cause?: unknown) {
    super(message, 'VCS_SYNC_ERROR', cause);
  }
}

export class UnsupportedOperationError extends VaultError {
  constructor(operation: string, cause?: unknown) {
    super(`Unsupported operation: ${operation}`, 'UNSUPPORTED_OPERATION', cause);
  }
}

export class PolicyViolationError extends VaultError {
  constructor(message: string, cause?: unknown) {
    super(message, 'POLICY_VIOLATION', cause);
  }
}
