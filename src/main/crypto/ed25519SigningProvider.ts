import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFile } from 'child_process';
import { CryptoProviderError } from '../core/errors';
import type {
  AccessContext,
  DetachedSignature,
  IdentityRef,
  SigningProvider,
} from '../core/types';
import { zeroizeBuffer, type SafeStorageLike } from '../voidDropStore';
import type { VoidDropSenderSignatureLayer } from '../voidDropEnvelope';

export const VOID_DROP_SSHSIG_NAMESPACE = 'void-drop';
export const DEFAULT_LOCAL_IDENTITY_FILENAME = 'void-drop-ed25519.key.enc';
export const DEFAULT_LOCAL_IDENTITY_LABEL = 'void-local-ed25519';

const ED25519_SSH_KEY_TYPE = 'ssh-ed25519';
const SK_ED25519_SSH_KEY_TYPE = 'sk-ssh-ed25519@openssh.com';
const SSHSIG_MAGIC = Buffer.from('SSHSIG', 'ascii');
const SSHSIG_VERSION = 1;
const SSHSIG_BEGIN = '-----BEGIN SSH SIGNATURE-----';
const SSHSIG_END = '-----END SSH SIGNATURE-----';
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const DEFAULT_SSH_KEYGEN_TIMEOUT_MS = 45_000;

export interface SshKeygenExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export interface SshKeygenRunner {
  exec(args: string[], timeoutMs: number): Promise<SshKeygenExecResult>;
}

export interface Ed25519SigningProviderOptions {
  /** Directory where the local Void Ed25519 signing identity is stored (typically Electron `userData`). */
  userDataDir?: string;
  /** Explicit path overriding `path.join(userDataDir, DEFAULT_LOCAL_IDENTITY_FILENAME)`. */
  identityFilePath?: string;
  /** Electron `safeStorage` adapter for encrypting the local private key at rest. */
  safeStorage?: SafeStorageLike;
  /** Directory scanned for OpenSSH Ed25519 / FIDO2 `sk-ssh-ed25519` keys (defaults to `~/.ssh`). */
  sshDir?: string;
  /** Injectable runner for `ssh-keygen -Y sign`. */
  sshKeygenRunner?: SshKeygenRunner;
  /** Default label when creating the local Void Ed25519 identity. */
  defaultLabel?: string;
}

export interface LocalEd25519IdentityRecord {
  v: 1;
  id: string;
  label: string;
  createdAt: number;
  publicKeyBase64: string;
  privateKeyPkcs8DerBase64: string;
}

interface StoredIdentityEnvelope {
  v: 1;
  protected: 'safeStorage' | 'file-mode-600';
  data: string;
}

function createDefaultSshKeygenRunner(): SshKeygenRunner {
  return {
    exec(args: string[], timeoutMs: number): Promise<SshKeygenExecResult> {
      return new Promise((resolve, reject) => {
        execFile(
          'ssh-keygen',
          args,
          { timeout: timeoutMs, windowsHide: true, encoding: 'utf8' },
          (err, stdout, stderr) => {
            if (!err) {
              resolve({ stdout: stdout ?? '', stderr: stderr ?? '', exitCode: 0 });
              return;
            }
            const code = (err as NodeJS.ErrnoException).code;
            if (code === 'ENOENT') {
              reject(
                new CryptoProviderError(
                  'ssh-keygen binary not found on PATH; cannot sign with external SSH key.',
                  err
                )
              );
              return;
            }
            const exitCode = typeof code === 'number' ? code : 1;
            resolve({
              stdout: stdout ?? '',
              stderr: stderr ?? err.message ?? '',
              exitCode,
            });
          }
        );
      });
    },
  };
}

function encodeSshUint32(value: number): Buffer {
  const buf = Buffer.allocUnsafe(4);
  buf.writeUInt32BE(value >>> 0, 0);
  return buf;
}

function encodeSshString(data: Buffer | string): Buffer {
  const payload = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  return Buffer.concat([encodeSshUint32(payload.length), payload]);
}

function readSshUint32(buf: Buffer, offset: number): { value: number; next: number } {
  if (offset + 4 > buf.length) {
    throw new Error('Truncated SSH uint32');
  }
  return { value: buf.readUInt32BE(offset), next: offset + 4 };
}

function readSshString(buf: Buffer, offset: number): { value: Buffer; next: number } {
  const len = readSshUint32(buf, offset);
  const end = len.next + len.value;
  if (end > buf.length) {
    throw new Error('Truncated SSH string');
  }
  return { value: buf.subarray(len.next, end), next: end };
}

export function encodeEd25519SshPublicKeyBlob(rawPublicKey: Uint8Array): Buffer {
  if (rawPublicKey.byteLength !== 32) {
    throw new CryptoProviderError(
      `Expected 32-byte raw Ed25519 public key, received ${rawPublicKey.byteLength} bytes.`
    );
  }
  return Buffer.concat([encodeSshString(ED25519_SSH_KEY_TYPE), encodeSshString(Buffer.from(rawPublicKey))]);
}

export function computeSshKeyFingerprint(publicKeyWireBlob: Buffer): string {
  const digest = crypto.createHash('sha256').update(publicKeyWireBlob).digest('base64');
  return `SHA256:${digest.replace(/=+$/, '')}`;
}

export function computeEd25519FingerprintFromRaw(rawPublicKey: Uint8Array): string {
  return computeSshKeyFingerprint(encodeEd25519SshPublicKeyBlob(rawPublicKey));
}

export function formatOpenSshEd25519PublicKey(rawPublicKey: Uint8Array, label = DEFAULT_LOCAL_IDENTITY_LABEL): string {
  const blob = encodeEd25519SshPublicKeyBlob(rawPublicKey);
  const safeLabel = label.replace(/[\r\n]+/g, ' ').trim() || DEFAULT_LOCAL_IDENTITY_LABEL;
  return `${ED25519_SSH_KEY_TYPE} ${blob.toString('base64')} ${safeLabel}`;
}

export function parseOpenSshPublicKeyLine(line: string): {
  keyType: string;
  wireBlob: Buffer;
  rawEd25519Key?: Buffer;
  label: string;
  fingerprint: string;
} | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) {
    return null;
  }
  const parts = trimmed.split(/\s+/);
  if (parts.length < 2) {
    return null;
  }
  const [keyType, base64Blob, ...rest] = parts;
  if (keyType !== ED25519_SSH_KEY_TYPE && keyType !== SK_ED25519_SSH_KEY_TYPE) {
    return null;
  }
  let wireBlob: Buffer;
  try {
    wireBlob = Buffer.from(base64Blob, 'base64');
  } catch {
    return null;
  }
  if (wireBlob.length === 0) {
    return null;
  }

  try {
    const parsedType = readSshString(wireBlob, 0);
    if (parsedType.value.toString('utf8') !== keyType) {
      return null;
    }
    const parsedKey = readSshString(wireBlob, parsedType.next);
    if (parsedKey.value.length !== 32) {
      return null;
    }
    return {
      keyType,
      wireBlob,
      rawEd25519Key: Buffer.from(parsedKey.value),
      label: rest.join(' ') || keyType,
      fingerprint: computeSshKeyFingerprint(wireBlob),
    };
  } catch {
    return null;
  }
}

export function createEd25519PublicKeyObjectFromRaw(rawPublicKey: Uint8Array): crypto.KeyObject {
  if (rawPublicKey.byteLength !== 32) {
    throw new CryptoProviderError(
      `Expected 32-byte raw Ed25519 public key, received ${rawPublicKey.byteLength} bytes.`
    );
  }
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(rawPublicKey)]);
  return crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

function extractRawPublicKeyFromKeyObject(publicKey: crypto.KeyObject): Buffer {
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  if (spkiDer.length !== ED25519_SPKI_PREFIX.length + 32) {
    throw new CryptoProviderError('Unexpected Ed25519 SPKI public key length.');
  }
  return Buffer.from(spkiDer.subarray(ED25519_SPKI_PREFIX.length));
}

function buildSshSigSignedMessage(
  payload: Uint8Array,
  namespace: string,
  hashAlgorithm: 'sha256' | 'sha512'
): Buffer {
  const digest = crypto.createHash(hashAlgorithm).update(payload).digest();
  return Buffer.concat([
    SSHSIG_MAGIC,
    encodeSshString(namespace),
    encodeSshString(Buffer.alloc(0)),
    encodeSshString(hashAlgorithm),
    encodeSshString(digest),
  ]);
}

function wrapBase64(b64: string, lineLength = 70): string {
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += lineLength) {
    lines.push(b64.slice(i, i + lineLength));
  }
  return lines.join('\n');
}

export function formatSshSigArmor(
  rawPublicKey: Uint8Array,
  payload: Uint8Array,
  privateKey: crypto.KeyObject,
  namespace = VOID_DROP_SSHSIG_NAMESPACE,
  hashAlgorithm: 'sha256' | 'sha512' = 'sha512'
): string {
  const publicKeyWireBlob = encodeEd25519SshPublicKeyBlob(rawPublicKey);
  const signedMessage = buildSshSigSignedMessage(payload, namespace, hashAlgorithm);
  const rawSig = crypto.sign(null, signedMessage, privateKey);
  const sigBlob = Buffer.concat([encodeSshString(ED25519_SSH_KEY_TYPE), encodeSshString(rawSig)]);
  const sshsigBinary = Buffer.concat([
    SSHSIG_MAGIC,
    encodeSshUint32(SSHSIG_VERSION),
    encodeSshString(publicKeyWireBlob),
    encodeSshString(namespace),
    encodeSshString(Buffer.alloc(0)),
    encodeSshString(hashAlgorithm),
    encodeSshString(sigBlob),
  ]);
  return `${SSHSIG_BEGIN}\n${wrapBase64(sshsigBinary.toString('base64'), 70)}\n${SSHSIG_END}`;
}

export interface ParsedSshSig {
  version: number;
  publicKeyWireBlob: Buffer;
  keyType: string;
  rawEd25519PublicKey?: Buffer;
  namespace: string;
  reserved: Buffer;
  hashAlgorithm: 'sha256' | 'sha512';
  signatureAlgorithm: string;
  rawSignature: Buffer;
}

export function parseSshSigArmor(armor: string): ParsedSshSig | null {
  const trimmed = armor.trim();
  const beginIdx = trimmed.indexOf(SSHSIG_BEGIN);
  const endIdx = trimmed.indexOf(SSHSIG_END);
  if (beginIdx === -1 || endIdx === -1 || endIdx <= beginIdx) {
    return null;
  }
  const body = trimmed
    .slice(beginIdx + SSHSIG_BEGIN.length, endIdx)
    .replace(/\s+/g, '');
  if (!body) {
    return null;
  }

  let data: Buffer;
  try {
    data = Buffer.from(body, 'base64');
  } catch {
    return null;
  }

  if (data.length < SSHSIG_MAGIC.length + 4 || !data.subarray(0, 6).equals(SSHSIG_MAGIC)) {
    return null;
  }

  try {
    let offset = 6;
    const version = readSshUint32(data, offset);
    offset = version.next;
    if (version.value !== SSHSIG_VERSION) {
      return null;
    }

    const pubKeyField = readSshString(data, offset);
    offset = pubKeyField.next;

    const namespaceField = readSshString(data, offset);
    offset = namespaceField.next;

    const reservedField = readSshString(data, offset);
    offset = reservedField.next;

    const hashAlgField = readSshString(data, offset);
    offset = hashAlgField.next;
    const hashAlgorithm = hashAlgField.value.toString('utf8');
    if (hashAlgorithm !== 'sha256' && hashAlgorithm !== 'sha512') {
      return null;
    }

    const sigBlobField = readSshString(data, offset);
    const parsedKeyType = readSshString(pubKeyField.value, 0);
    const keyType = parsedKeyType.value.toString('utf8');
    let rawEd25519PublicKey: Buffer | undefined;
    if (keyType === ED25519_SSH_KEY_TYPE) {
      const rawKey = readSshString(pubKeyField.value, parsedKeyType.next);
      if (rawKey.value.length === 32) {
        rawEd25519PublicKey = Buffer.from(rawKey.value);
      }
    }

    const parsedSigAlg = readSshString(sigBlobField.value, 0);
    const parsedRawSig = readSshString(sigBlobField.value, parsedSigAlg.next);

    return {
      version: version.value,
      publicKeyWireBlob: pubKeyField.value,
      keyType,
      rawEd25519PublicKey,
      namespace: namespaceField.value.toString('utf8'),
      reserved: reservedField.value,
      hashAlgorithm,
      signatureAlgorithm: parsedSigAlg.value.toString('utf8'),
      rawSignature: parsedRawSig.value,
    };
  } catch {
    return null;
  }
}

function parseRawPublicKeyInput(pubKey: string): {
  rawKey?: Buffer;
  wireBlob?: Buffer;
  keyType?: string;
} {
  const trimmed = pubKey.trim();
  if (!trimmed) {
    return {};
  }
  const openSsh = parseOpenSshPublicKeyLine(trimmed);
  if (openSsh) {
    return {
      rawKey: openSsh.rawEd25519Key,
      wireBlob: openSsh.wireBlob,
      keyType: openSsh.keyType,
    };
  }
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(trimmed)) {
    const decoded = Buffer.from(trimmed, 'base64');
    if (decoded.length === 32) {
      return {
        rawKey: decoded,
        wireBlob: encodeEd25519SshPublicKeyBlob(decoded),
        keyType: ED25519_SSH_KEY_TYPE,
      };
    }
  }
  return {};
}

/**
 * Pure Node.js Ed25519 / OpenSSH `SSHSIG` SigningProvider.
 *
 * Zero GPG dependency and zero external npm packages.
 * - Stores a local Void Ed25519 identity in `userData` encrypted via Electron `safeStorage`
 *   when available (always `0o600` file mode, private key buffers zeroized in `finally`).
 * - Detects OpenSSH `ssh-ed25519` and FIDO2/PIV hardware-backed `sk-ssh-ed25519@openssh.com`
 *   keys in `~/.ssh` and signs via `ssh-keygen -Y sign` when requested.
 */
export class Ed25519SigningProvider implements SigningProvider {
  readonly kind = 'ed25519-ssh' as const;

  private readonly identityFilePath?: string;
  private readonly safeStorage?: SafeStorageLike;
  private readonly sshDir: string;
  private readonly sshKeygenRunner: SshKeygenRunner;
  private readonly defaultLabel: string;

  constructor(options: Ed25519SigningProviderOptions = {}) {
    if (options.identityFilePath) {
      this.identityFilePath = options.identityFilePath;
    } else if (options.userDataDir) {
      this.identityFilePath = path.join(options.userDataDir, DEFAULT_LOCAL_IDENTITY_FILENAME);
    }
    this.safeStorage = options.safeStorage;
    this.sshDir = options.sshDir ?? path.join(os.homedir(), '.ssh');
    this.sshKeygenRunner = options.sshKeygenRunner ?? createDefaultSshKeygenRunner();
    this.defaultLabel = options.defaultLabel ?? DEFAULT_LOCAL_IDENTITY_LABEL;
  }

  getIdentityFilePath(): string | undefined {
    return this.identityFilePath;
  }

  private requireIdentityFilePath(): string {
    if (!this.identityFilePath) {
      throw new CryptoProviderError(
        'Ed25519 local signing identity path is not configured (provide userDataDir or identityFilePath).'
      );
    }
    return this.identityFilePath;
  }

  private saveLocalIdentityRecord(record: LocalEd25519IdentityRecord): void {
    const filePath = this.requireIdentityFilePath();
    const dir = path.dirname(filePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

    const serializedBuf = Buffer.from(JSON.stringify(record), 'utf8');
    try {
      let envelope: StoredIdentityEnvelope;
      if (this.safeStorage && this.safeStorage.isEncryptionAvailable()) {
        const encrypted = this.safeStorage.encryptString(serializedBuf.toString('utf8'));
        envelope = {
          v: 1,
          protected: 'safeStorage',
          data: encrypted.toString('base64'),
        };
        zeroizeBuffer(encrypted);
      } else {
        envelope = {
          v: 1,
          protected: 'file-mode-600',
          data: serializedBuf.toString('utf8'),
        };
      }

      fs.writeFileSync(filePath, JSON.stringify(envelope), { encoding: 'utf8', mode: 0o600 });
      try {
        fs.chmodSync(filePath, 0o600);
      } catch {
        // best-effort chmod on Windows
      }
    } finally {
      zeroizeBuffer(serializedBuf);
    }
  }

  private loadLocalIdentityRecord(): LocalEd25519IdentityRecord | null {
    if (!this.identityFilePath || !fs.existsSync(this.identityFilePath)) {
      return null;
    }

    const rawFile = fs.readFileSync(this.identityFilePath, 'utf8');
    let envelope: StoredIdentityEnvelope;
    try {
      envelope = JSON.parse(rawFile) as StoredIdentityEnvelope;
    } catch (err) {
      throw new CryptoProviderError('Corrupted Void Ed25519 signing identity file.', err);
    }

    if (!envelope || envelope.v !== 1 || typeof envelope.data !== 'string') {
      throw new CryptoProviderError('Unsupported Void Ed25519 signing identity format.');
    }

    let decryptedBuf: Buffer | undefined;
    let encryptedBuf: Buffer | undefined;
    try {
      if (envelope.protected === 'safeStorage') {
        if (!this.safeStorage || !this.safeStorage.isEncryptionAvailable()) {
          throw new CryptoProviderError(
            'Void Ed25519 signing identity requires Electron safeStorage, which is currently unavailable.'
          );
        }
        encryptedBuf = Buffer.from(envelope.data, 'base64');
        const decrypted = this.safeStorage.decryptString(encryptedBuf);
        decryptedBuf = Buffer.from(decrypted, 'utf8');
      } else {
        decryptedBuf = Buffer.from(envelope.data, 'utf8');
      }

      const parsed = JSON.parse(decryptedBuf.toString('utf8')) as LocalEd25519IdentityRecord;
      if (
        !parsed ||
        parsed.v !== 1 ||
        typeof parsed.id !== 'string' ||
        typeof parsed.publicKeyBase64 !== 'string' ||
        typeof parsed.privateKeyPkcs8DerBase64 !== 'string'
      ) {
        throw new CryptoProviderError('Invalid Void Ed25519 signing identity payload.');
      }
      return parsed;
    } catch (err) {
      if (err instanceof CryptoProviderError) {
        throw err;
      }
      throw new CryptoProviderError('Failed to load Void Ed25519 signing identity.', err);
    } finally {
      zeroizeBuffer(encryptedBuf);
      zeroizeBuffer(decryptedBuf);
    }
  }

  /**
   * Ensure a local Void Ed25519 signing identity exists in `userData` and return its public `IdentityRef`.
   */
  async ensureLocalIdentity(label?: string): Promise<IdentityRef> {
    const existing = this.loadLocalIdentityRecord();
    if (existing) {
      const rawPub = Buffer.from(existing.publicKeyBase64, 'base64');
      const openSsh = formatOpenSshEd25519PublicKey(rawPub, existing.label);
      const fingerprint = computeEd25519FingerprintFromRaw(rawPub);
      return {
        id: existing.id,
        label: existing.label,
        provider: 'ed25519-ssh',
        publicKey: openSsh,
        isHardwareBacked: false,
        isPostQuantum: false,
        metadata: {
          source: 'void-local',
          publicKeyBase64: existing.publicKeyBase64,
          publicKeyOpenSsh: openSsh,
          fingerprint,
          createdAt: String(existing.createdAt),
        },
      };
    }

    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const rawPub = extractRawPublicKeyFromKeyObject(publicKey);
    const pkcs8Der = Buffer.from(privateKey.export({ format: 'der', type: 'pkcs8' }));
    const effectiveLabel = (label ?? this.defaultLabel).trim() || DEFAULT_LOCAL_IDENTITY_LABEL;
    const fingerprint = computeEd25519FingerprintFromRaw(rawPub);
    const id = `void-local:${fingerprint}`;
    const publicKeyBase64 = rawPub.toString('base64');
    const openSsh = formatOpenSshEd25519PublicKey(rawPub, effectiveLabel);
    const createdAt = Date.now();

    try {
      this.saveLocalIdentityRecord({
        v: 1,
        id,
        label: effectiveLabel,
        createdAt,
        publicKeyBase64,
        privateKeyPkcs8DerBase64: pkcs8Der.toString('base64'),
      });
    } finally {
      zeroizeBuffer(pkcs8Der);
    }

    return {
      id,
      label: effectiveLabel,
      provider: 'ed25519-ssh',
      publicKey: openSsh,
      isHardwareBacked: false,
      isPostQuantum: false,
      metadata: {
        source: 'void-local',
        publicKeyBase64,
        publicKeyOpenSsh: openSsh,
        fingerprint,
        createdAt: String(createdAt),
      },
    };
  }

  /**
   * Detect OpenSSH Ed25519 and FIDO2/PIV hardware-backed `sk-ssh-ed25519@openssh.com` public keys in `sshDir`.
   */
  detectSshIdentities(): IdentityRef[] {
    if (!this.sshDir || !fs.existsSync(this.sshDir)) {
      return [];
    }

    let entries: string[];
    try {
      entries = fs.readdirSync(this.sshDir);
    } catch {
      return [];
    }

    const identities: IdentityRef[] = [];
    for (const entry of entries) {
      if (!entry.endsWith('.pub')) {
        continue;
      }
      const pubKeyPath = path.join(this.sshDir, entry);
      const privKeyPath = pubKeyPath.slice(0, -4);
      if (!fs.existsSync(privKeyPath)) {
        continue;
      }
      let content: string;
      try {
        content = fs.readFileSync(pubKeyPath, 'utf8');
      } catch {
        continue;
      }
      const firstLine = content.split(/\r?\n/).find((l) => l.trim() && !l.trim().startsWith('#'));
      if (!firstLine) {
        continue;
      }
      const parsed = parseOpenSshPublicKeyLine(firstLine);
      if (!parsed) {
        continue;
      }
      const isHardwareBacked = parsed.keyType === SK_ED25519_SSH_KEY_TYPE;
      const openSsh = firstLine.trim();
      identities.push({
        id: `ssh:${parsed.fingerprint}`,
        label: parsed.label || entry.slice(0, -4),
        provider: 'ed25519-ssh',
        publicKey: openSsh,
        isHardwareBacked,
        isPostQuantum: false,
        metadata: {
          source: 'ssh',
          keyPath: privKeyPath,
          pubKeyPath,
          keyType: parsed.keyType,
          fingerprint: parsed.fingerprint,
          publicKeyOpenSsh: openSsh,
          ...(parsed.rawEd25519Key
            ? { publicKeyBase64: parsed.rawEd25519Key.toString('base64') }
            : {}),
        },
      });
    }

    return identities;
  }

  async listIdentities(options?: { ensureLocal?: boolean }): Promise<IdentityRef[]> {
    const result: IdentityRef[] = [];
    if (this.identityFilePath) {
      if (options?.ensureLocal !== false || fs.existsSync(this.identityFilePath)) {
        result.push(await this.ensureLocalIdentity());
      }
    }
    result.push(...this.detectSshIdentities());
    return result;
  }

  private async signWithSshKeygen(
    payload: Uint8Array,
    identity: IdentityRef
  ): Promise<VoidDropSenderSignatureLayer> {
    const keyPath = identity.metadata?.keyPath;
    if (!keyPath || typeof keyPath !== 'string' || !fs.existsSync(keyPath)) {
      throw new CryptoProviderError(`SSH signing key file not found for identity ${identity.id}.`);
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-sshsig-'));
    const payloadPath = path.join(tmpDir, 'payload.bin');
    const sigPath = `${payloadPath}.sig`;
    const payloadBuf = Buffer.from(payload);
    try {
      try {
        fs.chmodSync(tmpDir, 0o700);
      } catch {
        // best-effort chmod on Windows
      }
      fs.writeFileSync(payloadPath, payloadBuf, { flag: 'wx', mode: 0o600 });

      const result = await this.sshKeygenRunner.exec(
        ['-Y', 'sign', '-f', keyPath, '-n', VOID_DROP_SSHSIG_NAMESPACE, payloadPath],
        DEFAULT_SSH_KEYGEN_TIMEOUT_MS
      );
      if (result.exitCode !== 0) {
        throw new CryptoProviderError(
          `ssh-keygen -Y sign failed (exit code ${result.exitCode}): ${result.stderr.trim()}`
        );
      }

      const sshsigArmor = fs.existsSync(sigPath)
        ? fs.readFileSync(sigPath, 'utf8').trim()
        : result.stdout.trim();
      if (!sshsigArmor.includes(SSHSIG_BEGIN)) {
        throw new CryptoProviderError('ssh-keygen -Y sign did not produce a valid SSHSIG block.');
      }

      const openSsh = identity.metadata?.publicKeyOpenSsh ?? identity.publicKey;
      const parsedPub = openSsh ? parseOpenSshPublicKeyLine(openSsh) : null;

      return {
        algorithm: 'ed25519-ssh',
        sshsigArmor,
        ...(parsedPub?.rawEd25519Key
          ? { publicKeyBase64: parsedPub.rawEd25519Key.toString('base64') }
          : identity.metadata?.publicKeyBase64
            ? { publicKeyBase64: identity.metadata.publicKeyBase64 }
            : {}),
        ...(openSsh ? { publicKeyOpenSsh: openSsh } : {}),
        ...(parsedPub?.fingerprint
          ? { keyFingerprint: parsedPub.fingerprint }
          : identity.metadata?.fingerprint
            ? { keyFingerprint: identity.metadata.fingerprint }
            : {}),
        keyLabel: identity.label,
        hardwareBacked: Boolean(identity.isHardwareBacked),
        signedAt: Date.now(),
      };
    } finally {
      zeroizeBuffer(payloadBuf);
      try {
        if (fs.existsSync(payloadPath)) {
          const stat = fs.statSync(payloadPath);
          if (stat.size > 0) {
            fs.writeFileSync(payloadPath, Buffer.alloc(stat.size), { mode: 0o600 });
          }
        }
      } catch {
        // best-effort overwrite
      }
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
    }
  }

  private async signWithLocalIdentity(
    payload: Uint8Array,
    identity?: IdentityRef
  ): Promise<VoidDropSenderSignatureLayer> {
    let record = this.loadLocalIdentityRecord();
    if (!record) {
      await this.ensureLocalIdentity(identity?.label);
      record = this.loadLocalIdentityRecord();
    }
    if (!record) {
      throw new CryptoProviderError('Failed to initialize local Void Ed25519 signing identity.');
    }

    const privateKeyDer = Buffer.from(record.privateKeyPkcs8DerBase64, 'base64');
    const rawPub = Buffer.from(record.publicKeyBase64, 'base64');
    const payloadBuf = Buffer.from(payload);

    try {
      const privateKey = crypto.createPrivateKey({
        key: privateKeyDer,
        format: 'der',
        type: 'pkcs8',
      });
      const rawSignature = crypto.sign(null, payloadBuf, privateKey);
      const sshsigArmor = formatSshSigArmor(rawPub, payloadBuf, privateKey, VOID_DROP_SSHSIG_NAMESPACE, 'sha512');
      const publicKeyOpenSsh = formatOpenSshEd25519PublicKey(rawPub, record.label);
      const keyFingerprint = computeEd25519FingerprintFromRaw(rawPub);

      return {
        algorithm: 'ed25519-ssh',
        signature: rawSignature.toString('base64'),
        sshsigArmor,
        publicKeyBase64: record.publicKeyBase64,
        publicKeyOpenSsh,
        keyFingerprint,
        keyLabel: record.label,
        hardwareBacked: false,
        signedAt: Date.now(),
      };
    } finally {
      zeroizeBuffer(privateKeyDer);
      zeroizeBuffer(payloadBuf);
    }
  }

  /**
   * Sign a payload and return a complete `VoidDropSenderSignatureLayer` for envelope v3 headers.
   * For local Ed25519 identities, both raw 64-byte base64 `signature` (WebCrypto-verifiable)
   * and canonical OpenSSH `sshsigArmor` are produced.
   */
  async signForEnvelope(
    payload: Uint8Array,
    identity: IdentityRef | undefined,
    _ctx: AccessContext
  ): Promise<VoidDropSenderSignatureLayer> {
    if (identity?.metadata?.source === 'ssh') {
      return this.signWithSshKeygen(payload, identity);
    }

    if (identity && identity.id && !identity.id.startsWith('void-local:')) {
      const detected = this.detectSshIdentities().find(
        (candidate) => candidate.id === identity.id || candidate.metadata?.fingerprint === identity.id
      );
      if (detected) {
        return this.signWithSshKeygen(payload, detected);
      }
      throw new CryptoProviderError(`Unknown Ed25519/SSH signing identity: ${identity.id}`);
    }

    return this.signWithLocalIdentity(payload, identity);
  }

  async signDetached(
    payload: Uint8Array,
    identity: IdentityRef,
    ctx: AccessContext
  ): Promise<DetachedSignature> {
    const layer = await this.signForEnvelope(payload, identity, ctx);
    const sigValue = layer.signature ?? layer.sshsigArmor ?? '';
    return {
      algorithm: 'ed25519-ssh',
      signature: sigValue,
      ...(layer.keyFingerprint ? { keyId: layer.keyFingerprint } : {}),
      ...(layer.publicKeyOpenSsh ? { publicKey: layer.publicKeyOpenSsh } : {}),
      armored: !layer.signature && Boolean(layer.sshsigArmor),
      createdAt: layer.signedAt ?? Date.now(),
    };
  }

  /**
   * Verify either a raw base64 64-byte Ed25519 detached signature or an armored OpenSSH `SSHSIG` v1 block.
   */
  async verifyDetached(
    payload: Uint8Array,
    sig: DetachedSignature,
    pubKey: string
  ): Promise<boolean> {
    if (!sig?.signature || !sig.signature.trim()) {
      return false;
    }
    const parsedPub = parseRawPublicKeyInput(pubKey);
    if (!parsedPub.rawKey) {
      return false;
    }

    const sigText = sig.signature.trim();
    if (sigText.includes(SSHSIG_BEGIN)) {
      const parsedSig = parseSshSigArmor(sigText);
      if (!parsedSig || !parsedSig.rawEd25519PublicKey) {
        return false;
      }
      if (parsedSig.keyType !== ED25519_SSH_KEY_TYPE || parsedSig.signatureAlgorithm !== ED25519_SSH_KEY_TYPE) {
        return false;
      }
      if (!parsedSig.rawEd25519PublicKey.equals(parsedPub.rawKey)) {
        return false;
      }
      if (parsedSig.rawSignature.length !== 64) {
        return false;
      }
      try {
        const keyObj = createEd25519PublicKeyObjectFromRaw(parsedPub.rawKey);
        const signedMsg = buildSshSigSignedMessage(
          payload,
          parsedSig.namespace,
          parsedSig.hashAlgorithm
        );
        return crypto.verify(null, signedMsg, keyObj, parsedSig.rawSignature);
      } catch {
        return false;
      }
    }

    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(sigText)) {
      return false;
    }
    let sigBytes: Buffer;
    try {
      sigBytes = Buffer.from(sigText, 'base64');
    } catch {
      return false;
    }
    if (sigBytes.length !== 64) {
      return false;
    }

    try {
      const keyObj = createEd25519PublicKeyObjectFromRaw(parsedPub.rawKey);
      return crypto.verify(null, Buffer.from(payload), keyObj, sigBytes);
    } catch {
      return false;
    }
  }
}
