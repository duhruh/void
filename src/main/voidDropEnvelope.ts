export const VOID_DROP_ENVELOPE_VERSION = 3 as const;

export type VoidDropIntegrityAlgorithm = 'sha256' | 'blake3';
export type VoidDropRecipientEncryptionMode = 'none' | 'age' | 'age-pq' | 'openpgp';
export type VoidDropSignatureAlgorithm = 'none' | 'ed25519-ssh' | 'ml-dsa' | 'openpgp';

export interface VoidDropIntegrityLayer {
  algorithm: VoidDropIntegrityAlgorithm;
  ciphertextDigest: string;
  plaintextDigest?: string;
  aead: 'aes-256-gcm';
  ephemeralKex?: 'url-fragment-aes256' | 'ml-kem-768-x25519';
}

export interface VoidDropRecipientEncryptionLayer {
  mode: VoidDropRecipientEncryptionMode;
  recipient?: string;
  isPostQuantum?: boolean;
  extension?: string;
}

export interface VoidDropSenderSignatureLayer {
  algorithm: VoidDropSignatureAlgorithm;
  signature?: string;
  sshsigArmor?: string;
  publicKeyBase64?: string;
  publicKeyOpenSsh?: string;
  keyFingerprint?: string;
  keyLabel?: string;
  hardwareBacked?: boolean;
  signedAt?: number;
}

export interface VoidDropEnvelopeV3Header {
  type: 'header';
  envelopeVersion: 3;
  name: string;
  size: number;
  isFile: boolean;
  mimeType?: string;
  totalEncryptedBytes: number;
  sha256: string;
  isAesEncrypted: true;
  memorySafety: {
    ramOnlySender: true;
    zeroizedAfterSend: true;
  };
  integrity: VoidDropIntegrityLayer;
  recipientEncryption: VoidDropRecipientEncryptionLayer;
  senderSignature: VoidDropSenderSignatureLayer;
  isGpgEncrypted?: boolean;
  isGpgSigned?: boolean;
  signature?: string;
}
