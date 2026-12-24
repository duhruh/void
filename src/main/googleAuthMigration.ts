import * as crypto from 'crypto';
import {
  TotpAlgorithm,
  TotpConfig,
  base32Decode,
  base32Encode,
  buildTotpUri,
  parseTotpInput,
} from './totp';

export interface DecodedMigrationEntry {
  uri: string;
  config: TotpConfig;
}

export interface DecodedMigrationBatch {
  version: number;
  batchSize: number;
  batchIndex: number;
  batchId: number;
  entries: DecodedMigrationEntry[];
  skippedHotp: Array<{ name: string; issuer: string }>;
}

export interface EncodedMigrationResult {
  migrationUris: string[];
  skippedIncompatible: Array<{ uri: string; reason: string }>;
}

// --- Minimal Protobuf Wire Format Codec ---

function readVarint(buf: Buffer, offset: number): { value: bigint; offset: number } {
  let result = 0n;
  let shift = 0n;
  let pos = offset;

  while (pos < buf.length) {
    const byte = buf[pos++];
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, offset: pos };
    }
    shift += 7n;
    if (shift > 70n) {
      throw new Error('Protobuf varint overflow.');
    }
  }

  throw new Error('Truncated protobuf varint.');
}

function writeVarint(value: number | bigint): Buffer {
  let v = BigInt(value);
  if (v < 0n) {
    // Two's complement 64-bit encoding for negative int32/int64
    v = BigInt.asUintN(64, v);
  }
  const bytes: number[] = [];
  do {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v > 0n) {
      byte |= 0x80;
    }
    bytes.push(byte);
  } while (v > 0n);
  return Buffer.from(bytes);
}

function writeTag(fieldNumber: number, wireType: number): Buffer {
  return writeVarint((fieldNumber << 3) | wireType);
}

function writeVarintField(fieldNumber: number, value: number | bigint): Buffer {
  return Buffer.concat([writeTag(fieldNumber, 0), writeVarint(value)]);
}

function writeBytesField(fieldNumber: number, data: Buffer): Buffer {
  return Buffer.concat([writeTag(fieldNumber, 2), writeVarint(data.length), data]);
}

function writeStringField(fieldNumber: number, str: string): Buffer {
  return writeBytesField(fieldNumber, Buffer.from(str, 'utf8'));
}

function skipField(buf: Buffer, offset: number, wireType: number): number {
  switch (wireType) {
    case 0: // Varint
      return readVarint(buf, offset).offset;
    case 1: // 64-bit
      if (offset + 8 > buf.length) throw new Error('Truncated protobuf 64-bit field.');
      return offset + 8;
    case 2: { // Length-delimited
      const lenInfo = readVarint(buf, offset);
      const end = lenInfo.offset + Number(lenInfo.value);
      if (end > buf.length) throw new Error('Truncated protobuf length-delimited field.');
      return end;
    }
    case 5: // 32-bit
      if (offset + 4 > buf.length) throw new Error('Truncated protobuf 32-bit field.');
      return offset + 4;
    default:
      throw new Error(`Unsupported protobuf wire type: ${wireType}`);
  }
}

// --- Google Authenticator Schema Mapping ---

const PROTO_ALGO_TO_TOTP: Record<number, TotpAlgorithm> = {
  0: 'SHA1',   // ALGORITHM_UNSPECIFIED
  1: 'SHA1',   // ALGORITHM_SHA1
  2: 'SHA256', // ALGORITHM_SHA256
  3: 'SHA512', // ALGORITHM_SHA512
  4: 'MD5',    // ALGORITHM_MD5
};

const TOTP_ALGO_TO_PROTO: Record<TotpAlgorithm, number> = {
  SHA1: 1,
  SHA256: 2,
  SHA512: 3,
  MD5: 4,
};

function decodeOtpParameters(buf: Buffer): {
  secret: Buffer;
  name: string;
  issuer: string;
  algorithm: number;
  digits: number;
  type: number;
} {
  let secret: Buffer = Buffer.alloc(0);
  let name = '';
  let issuer = '';
  let algorithm = 0;
  let digits = 0;
  let type = 0;

  let offset = 0;
  while (offset < buf.length) {
    const tagInfo = readVarint(buf, offset);
    offset = tagInfo.offset;
    const fieldNumber = Number(tagInfo.value >> 3n);
    const wireType = Number(tagInfo.value & 0x07n);

    if (fieldNumber === 1 && wireType === 2) {
      const lenInfo = readVarint(buf, offset);
      const end = lenInfo.offset + Number(lenInfo.value);
      if (end > buf.length) throw new Error('Truncated OtpParameters.secret');
      secret = buf.subarray(lenInfo.offset, end);
      offset = end;
    } else if (fieldNumber === 2 && wireType === 2) {
      const lenInfo = readVarint(buf, offset);
      const end = lenInfo.offset + Number(lenInfo.value);
      if (end > buf.length) throw new Error('Truncated OtpParameters.name');
      name = buf.subarray(lenInfo.offset, end).toString('utf8');
      offset = end;
    } else if (fieldNumber === 3 && wireType === 2) {
      const lenInfo = readVarint(buf, offset);
      const end = lenInfo.offset + Number(lenInfo.value);
      if (end > buf.length) throw new Error('Truncated OtpParameters.issuer');
      issuer = buf.subarray(lenInfo.offset, end).toString('utf8');
      offset = end;
    } else if (fieldNumber === 4 && wireType === 0) {
      const v = readVarint(buf, offset);
      algorithm = Number(v.value);
      offset = v.offset;
    } else if (fieldNumber === 5 && wireType === 0) {
      const v = readVarint(buf, offset);
      digits = Number(v.value);
      offset = v.offset;
    } else if (fieldNumber === 6 && wireType === 0) {
      const v = readVarint(buf, offset);
      type = Number(v.value);
      offset = v.offset;
    } else {
      // Field 7 (counter) or unknown fields
      offset = skipField(buf, offset, wireType);
    }
  }

  return { secret, name, issuer, algorithm, digits, type };
}

function encodeOtpParameters(config: TotpConfig): Buffer {
  const parts: Buffer[] = [];
  const secretBuf = base32Decode(config.secret);
  parts.push(writeBytesField(1, secretBuf));

  const name = config.account?.trim() || config.issuer?.trim() || 'Account';
  const fullName =
    config.issuer?.trim() && config.account?.trim() && !config.account.includes(':')
      ? `${config.issuer.trim()}:${config.account.trim()}`
      : name;
  parts.push(writeStringField(2, fullName));

  if (config.issuer?.trim()) {
    parts.push(writeStringField(3, config.issuer.trim()));
  }

  const protoAlgo = TOTP_ALGO_TO_PROTO[config.algorithm] ?? 1;
  parts.push(writeVarintField(4, protoAlgo));

  const protoDigits = config.digits === 8 ? 2 : 1; // 1 = SIX, 2 = EIGHT
  parts.push(writeVarintField(5, protoDigits));

  parts.push(writeVarintField(6, 2)); // 2 = OTP_TYPE_TOTP

  return Buffer.concat(parts);
}

/**
 * Decodes a Google Authenticator `otpauth-migration://offline?data=...` URI.
 * Counter-based HOTP entries (type === 1) are skipped and returned in `skippedHotp`.
 */
export function decodeGoogleAuthMigrationUri(uri: string): DecodedMigrationBatch {
  const trimmed = (uri || '').trim();
  if (!trimmed.toLowerCase().startsWith('otpauth-migration://')) {
    throw new Error('Expected an otpauth-migration:// URI.');
  }

  let dataParam: string | null = null;
  try {
    const url = new URL(trimmed);
    dataParam = url.searchParams.get('data');
  } catch {
    throw new Error('Invalid otpauth-migration:// URI format.');
  }

  if (!dataParam) {
    throw new Error('Migration URI is missing the "data" parameter.');
  }

  // URLSearchParams turns literal '+' into space ' '
  const normalizedBase64 = dataParam.replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/');
  const payload = Buffer.from(normalizedBase64, 'base64');
  if (payload.length === 0) {
    throw new Error('Migration payload is empty or invalid base64.');
  }

  let version = 1;
  let batchSize = 1;
  let batchIndex = 0;
  let batchId = 0;
  const entries: DecodedMigrationEntry[] = [];
  const skippedHotp: Array<{ name: string; issuer: string }> = [];

  let offset = 0;
  while (offset < payload.length) {
    const tagInfo = readVarint(payload, offset);
    offset = tagInfo.offset;
    const fieldNumber = Number(tagInfo.value >> 3n);
    const wireType = Number(tagInfo.value & 0x07n);

    if (fieldNumber === 1 && wireType === 2) {
      const lenInfo = readVarint(payload, offset);
      const end = lenInfo.offset + Number(lenInfo.value);
      if (end > payload.length) throw new Error('Truncated MigrationPayload.otp_parameters');
      const paramBuf = payload.subarray(lenInfo.offset, end);
      offset = end;

      const param = decodeOtpParameters(paramBuf);
      // Skip legacy HOTP entries (type === 1)
      if (param.type === 1) {
        skippedHotp.push({ name: param.name, issuer: param.issuer });
        continue;
      }

      if (param.secret.length === 0) {
        continue;
      }

      // Split "Issuer:Account" if Google Auth encoded issuer inside name
      let issuer = param.issuer.trim() || undefined;
      let account = param.name.trim() || undefined;
      if (account && account.includes(':')) {
        const colonIdx = account.indexOf(':');
        const labelIssuer = account.slice(0, colonIdx).trim();
        const labelAccount = account.slice(colonIdx + 1).trim();
        if (!issuer && labelIssuer) {
          issuer = labelIssuer;
        }
        account = labelAccount || account;
      }

      const algorithm = PROTO_ALGO_TO_TOTP[param.algorithm] ?? 'SHA1';
      const digits = param.digits === 2 ? 8 : 6;
      const config: TotpConfig = {
        secret: base32Encode(param.secret),
        issuer,
        account,
        algorithm,
        digits,
        period: 30,
        encoder: 'default',
      };

      entries.push({
        uri: buildTotpUri(config),
        config,
      });
    } else if (fieldNumber === 2 && wireType === 0) {
      const v = readVarint(payload, offset);
      version = Number(v.value);
      offset = v.offset;
    } else if (fieldNumber === 3 && wireType === 0) {
      const v = readVarint(payload, offset);
      batchSize = Number(v.value);
      offset = v.offset;
    } else if (fieldNumber === 4 && wireType === 0) {
      const v = readVarint(payload, offset);
      batchIndex = Number(v.value);
      offset = v.offset;
    } else if (fieldNumber === 5 && wireType === 0) {
      const v = readVarint(payload, offset);
      batchId = Number(BigInt.asIntN(32, v.value));
      offset = v.offset;
    } else {
      offset = skipField(payload, offset, wireType);
    }
  }

  return {
    version,
    batchSize: batchSize > 0 ? batchSize : 1,
    batchIndex,
    batchId,
    entries,
    skippedHotp,
  };
}

/**
 * Encodes one or more `otpauth://totp/...` URIs into chunked Google Authenticator
 * `otpauth-migration://offline?data=...` URIs.
 * Incompatible entries (Steam Guard, non-6/8 digits, non-30s period) are returned in `skippedIncompatible`.
 */
export function encodeGoogleAuthMigrationUris(
  uris: string[],
  chunkSize = 10
): EncodedMigrationResult {
  const compatible: TotpConfig[] = [];
  const skippedIncompatible: Array<{ uri: string; reason: string }> = [];

  for (const rawUri of uris) {
    try {
      const config = parseTotpInput(rawUri);
      if (config.encoder === 'steam') {
        skippedIncompatible.push({
          uri: rawUri,
          reason: 'Steam Guard uses a custom 5-character alphabet not supported by Google Authenticator.',
        });
        continue;
      }
      if (config.digits !== 6 && config.digits !== 8) {
        skippedIncompatible.push({
          uri: rawUri,
          reason: `Google Authenticator transfer only supports 6 or 8 digits (entry uses ${config.digits}).`,
        });
        continue;
      }
      if (config.period !== 30) {
        skippedIncompatible.push({
          uri: rawUri,
          reason: `Google Authenticator transfer only supports 30-second periods (entry uses ${config.period}s).`,
        });
        continue;
      }
      compatible.push(config);
    } catch (err: any) {
      skippedIncompatible.push({
        uri: rawUri,
        reason: err?.message || 'Invalid TOTP URI.',
      });
    }
  }

  if (compatible.length === 0) {
    return { migrationUris: [], skippedIncompatible };
  }

  const effectiveChunkSize = Math.max(1, chunkSize);
  const chunks: TotpConfig[][] = [];
  for (let i = 0; i < compatible.length; i += effectiveChunkSize) {
    chunks.push(compatible.slice(i, i + effectiveChunkSize));
  }

  const batchId = crypto.randomBytes(4).readInt32BE(0);
  const batchSize = chunks.length;

  const migrationUris = chunks.map((chunk, batchIndex) => {
    const parts: Buffer[] = chunk.map((cfg) => writeBytesField(1, encodeOtpParameters(cfg)));
    parts.push(writeVarintField(2, 1)); // version = 1
    parts.push(writeVarintField(3, batchSize));
    parts.push(writeVarintField(4, batchIndex));
    parts.push(writeVarintField(5, batchId));

    const payloadBase64 = Buffer.concat(parts).toString('base64');
    return `otpauth-migration://offline?data=${encodeURIComponent(payloadBase64)}`;
  });

  return { migrationUris, skippedIncompatible };
}
