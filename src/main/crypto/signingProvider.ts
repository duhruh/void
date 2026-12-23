import { CryptoProviderError } from '../core/errors';
import type {
  AccessContext,
  DetachedSignature,
  IdentityRef,
  SigningProvider,
  SigningProviderKind,
} from '../core/types';
import type { VoidDropSenderSignatureLayer } from '../voidDropEnvelope';
import { Ed25519SigningProvider } from './ed25519SigningProvider';
import { OpenPgpSigningProvider } from './openpgpSigningProvider';

export const ML_DSA_UNAVAILABLE_REASON =
  'ML-DSA (FIPS 204) post-quantum signing is reserved as an upgrade slot and is not yet available until hardware key and browser WebCrypto support mature.';

export interface SigningAlgorithmStatus {
  algorithm: SigningProviderKind;
  label: string;
  available: boolean;
  browserVerifiable: boolean;
  isPostQuantum: boolean;
  note: string;
}

export interface SigningProviderRegistryOptions {
  ed25519Provider?: Ed25519SigningProvider;
  openPgpProvider?: OpenPgpSigningProvider;
}

/**
 * Explicit typed upgrade slot for FIPS 204 ML-DSA post-quantum detached signatures.
 */
export class MlDsaSigningProviderSlot implements SigningProvider {
  readonly kind = 'ml-dsa' as const;

  async signDetached(
    _payload: Uint8Array,
    _identity: IdentityRef,
    _ctx: AccessContext
  ): Promise<DetachedSignature> {
    throw new CryptoProviderError(ML_DSA_UNAVAILABLE_REASON);
  }

  async verifyDetached(
    _payload: Uint8Array,
    _sig: DetachedSignature,
    _pubKey: string
  ): Promise<boolean> {
    throw new CryptoProviderError(ML_DSA_UNAVAILABLE_REASON);
  }
}

/**
 * Algorithm-tagged registry routing Void Drop and Vault signing requests across:
 * - `'ed25519-ssh'`: pure Node.js Ed25519 / OpenSSH SSHSIG provider (default, browser-verifiable)
 * - `'openpgp'`: `OpenPgpSigningProvider` (legacy CLI GPG wrapper)
 * - `'ml-dsa'`: typed FIPS 204 post-quantum upgrade slot
 */
export class SigningProviderRegistry {
  readonly ed25519Provider: Ed25519SigningProvider;
  readonly openPgpProvider: OpenPgpSigningProvider;
  readonly mlDsaSlot: MlDsaSigningProviderSlot;

  private readonly providers: Map<SigningProviderKind, SigningProvider>;

  constructor(options: SigningProviderRegistryOptions = {}) {
    this.ed25519Provider = options.ed25519Provider ?? new Ed25519SigningProvider();
    this.openPgpProvider = options.openPgpProvider ?? new OpenPgpSigningProvider();
    this.mlDsaSlot = new MlDsaSigningProviderSlot();

    this.providers = new Map<SigningProviderKind, SigningProvider>([
      ['ed25519-ssh', this.ed25519Provider],
      ['openpgp', this.openPgpProvider],
      ['ml-dsa', this.mlDsaSlot],
    ]);
  }

  getProvider(algorithm: SigningProviderKind): SigningProvider {
    const provider = this.providers.get(algorithm);
    if (!provider) {
      throw new CryptoProviderError(`Unsupported signing algorithm: ${String(algorithm)}`);
    }
    return provider;
  }

  getAlgorithmStatuses(): SigningAlgorithmStatus[] {
    return [
      {
        algorithm: 'ed25519-ssh',
        label: 'Ed25519 / SSH-Sig',
        available: true,
        browserVerifiable: true,
        isPostQuantum: false,
        note: 'Default. Verifies natively in modern browsers via WebCrypto and exports canonical OpenSSH SSHSIG armor.',
      },
      {
        algorithm: 'openpgp',
        label: 'OpenPGP (Legacy)',
        available: true,
        browserVerifiable: false,
        isPostQuantum: false,
        note: 'Legacy GPG detached signatures. Verified locally via gpg --verify (OpenPGP.js is not bundled in drop.html).',
      },
      {
        algorithm: 'ml-dsa',
        label: 'ML-DSA (FIPS 204)',
        available: false,
        browserVerifiable: false,
        isPostQuantum: true,
        note: ML_DSA_UNAVAILABLE_REASON,
      },
    ];
  }

  async signDetached(
    algorithm: SigningProviderKind,
    payload: Uint8Array,
    identity: IdentityRef,
    ctx: AccessContext = { userInitiated: true }
  ): Promise<DetachedSignature> {
    const provider = this.getProvider(algorithm);
    return provider.signDetached(payload, identity, ctx);
  }

  async verifyDetached(
    algorithm: SigningProviderKind,
    payload: Uint8Array,
    sig: DetachedSignature,
    pubKey: string
  ): Promise<boolean> {
    const provider = this.getProvider(algorithm);
    return provider.verifyDetached(payload, sig, pubKey);
  }

  /**
   * Sign a payload using the selected algorithm and return a `VoidDropSenderSignatureLayer`.
   */
  async signForEnvelope(
    algorithm: SigningProviderKind,
    payload: Uint8Array,
    identity?: IdentityRef,
    ctx: AccessContext = { userInitiated: true }
  ): Promise<VoidDropSenderSignatureLayer> {
    if (algorithm === 'ed25519-ssh') {
      return this.ed25519Provider.signForEnvelope(payload, identity, ctx);
    }

    if (algorithm === 'openpgp') {
      const effectiveIdentity: IdentityRef = identity ?? {
        id: '',
        label: 'Default OpenPGP key',
        provider: 'openpgp',
      };
      const targetIdentity: IdentityRef = effectiveIdentity.id
        ? effectiveIdentity
        : {
            ...effectiveIdentity,
            id: undefined as unknown as string,
          };
      const detached = await this.openPgpProvider.signDetached(payload, targetIdentity, ctx);
      return {
        algorithm: 'openpgp',
        signature: detached.signature,
        ...(detached.keyId ? { keyFingerprint: detached.keyId } : {}),
        ...(identity?.label ? { keyLabel: identity.label } : {}),
        hardwareBacked: Boolean(identity?.isHardwareBacked),
        signedAt: detached.createdAt,
      };
    }

    if (algorithm === 'ml-dsa') {
      throw new CryptoProviderError(ML_DSA_UNAVAILABLE_REASON);
    }

    throw new CryptoProviderError(`Unsupported signing algorithm: ${String(algorithm)}`);
  }
}
