import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { VoidDropManager } from './voidDropManager';
import { SignalingError } from './voidDropSignaling';
import { decryptAesGcm, generateAesKeyHex, generateSecureId, sha256Hex } from './voidDropCrypto';
import type { VoidDropRecord } from '../../main/config';

class MockDataChannel {
  binaryType = 'arraybuffer';
  bufferedAmount = 0;
  bufferedAmountLowThreshold = 0;
  readyState: RTCDataChannelState = 'open';
  sent: Array<string | Uint8Array> = [];
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((ev: { data: any }) => void) | null = null;
  closed = false;

  send(data: any) {
    this.sent.push(data);
  }
  close() {
    this.closed = true;
    this.readyState = 'closed';
    this.onclose?.();
  }
  addEventListener() {}
  removeEventListener() {}
}

class MockRTCPeerConnection {
  static instances: MockRTCPeerConnection[] = [];
  remoteDescription: any = null;
  localDescription: any = null;
  iceConnectionState: RTCIceConnectionState = 'new';
  connectionState: RTCPeerConnectionState = 'new';
  onicecandidate: ((ev: { candidate: any }) => void) | null = null;
  oniceconnectionstatechange: (() => void) | null = null;
  onconnectionstatechange: (() => void) | null = null;
  ondatachannel: ((ev: { channel: MockDataChannel }) => void) | null = null;
  addedCandidates: any[] = [];
  closed = false;
  createdChannel: MockDataChannel | null = null;

  constructor(_cfg?: any) {
    MockRTCPeerConnection.instances.push(this);
  }

  async setRemoteDescription(desc: any) {
    this.remoteDescription = desc;
  }
  async createAnswer() {
    return { type: 'answer', sdp: 'mock-answer-sdp' };
  }
  async createOffer() {
    return { type: 'offer', sdp: 'mock-offer-sdp' };
  }
  async setLocalDescription(desc: any) {
    this.localDescription = desc;
  }
  async addIceCandidate(cand: any) {
    if (!this.remoteDescription) {
      throw new Error('Cannot add ICE candidate before remoteDescription is set!');
    }
    this.addedCandidates.push(cand);
  }
  createDataChannel(_label: string) {
    this.createdChannel = new MockDataChannel();
    return this.createdChannel;
  }
  close() {
    this.closed = true;
    this.iceConnectionState = 'closed';
    this.connectionState = 'closed';
  }
}

function makeMockSignaling() {
  let peersCb: ((peers: Record<string, any> | null) => void) | null = null;
  const client: any = {
    host: 'test-rtdb.firebaseio.com',
    authMode: 'open',
    publishSession: vi.fn().mockResolvedValue({}),
    patchMetadata: vi.fn().mockResolvedValue({}),
    deleteSession: vi.fn().mockResolvedValue(null),
    deletePeer: vi.fn().mockResolvedValue(null),
    putPeerAnswer: vi.fn().mockResolvedValue({}),
    postPeerCandidate: vi.fn().mockResolvedValue({}),
    subscribeSessionPeers: vi.fn((_sessionId: string, handlers: any) => {
      peersCb = handlers.onPeersSnapshot;
      return vi.fn();
    }),
    emitPeers: (peers: Record<string, any> | null) => {
      peersCb?.(peers);
    },
  };
  return client;
}

function makeDrop(overrides: Partial<VoidDropRecord> = {}): VoidDropRecord {
  const sessionId = generateSecureId(16);
  const aesKeyHex = generateAesKeyHex();
  return {
    sessionId,
    name: 'Note',
    isFile: false,
    size: 16,
    created: Date.now(),
    expiresAt: Date.now() + 3600000,
    url: `https://duhruh.me/void/drop.html#test-rtdb.firebaseio.com.${sessionId}.${aesKeyHex}`,
    status: 'pending',
    text: 'Hello Void Drop!',
    aesKeyHex,
    maxAccess: 1,
    accessCount: 0,
    ...overrides,
  };
}

describe('VoidDropManager', () => {
  const origRTC = globalThis.RTCPeerConnection;
  const origDesc = globalThis.RTCSessionDescription;
  const origCand = globalThis.RTCIceCandidate;

  beforeEach(() => {
    MockRTCPeerConnection.instances = [];
    (globalThis as any).RTCPeerConnection = MockRTCPeerConnection;
    (globalThis as any).RTCSessionDescription = class {
      constructor(public init: any) {
        Object.assign(this, init);
      }
    };
    (globalThis as any).RTCIceCandidate = class {
      constructor(public init: any) {
        Object.assign(this, init);
      }
    };
  });

  afterEach(() => {
    (globalThis as any).RTCPeerConnection = origRTC;
    (globalThis as any).RTCSessionDescription = origDesc;
    (globalThis as any).RTCIceCandidate = origCand;
  });

  it('queues early ICE candidates, streams encrypted payload with SHA-256, waits for ACK, and consumes drop', async () => {
    const signaling = makeMockSignaling();
    let accessCount = 0;
    const onDropUpdate = vi.fn();
    const onDropDelivered = vi.fn(() => {
      accessCount += 1;
      return { accessCount, maxAccess: 1, consumed: true };
    });

    const manager = new VoidDropManager({
      signaling,
      callbacks: { onDropUpdate, onDropDelivered },
      ackTimeoutMs: 200,
      heartbeatIntervalMs: 60000,
    });

    const drop = makeDrop();
    await manager.hostDrop(drop);

    expect(signaling.publishSession).toHaveBeenCalledWith(
      drop.sessionId,
      expect.objectContaining({ protocolVersion: 2 })
    );

    // Emit candidate + offer together so candidate arrives BEFORE setRemoteDescription completes
    signaling.emitPeers({
      peerA: {
        offer: { type: 'offer', sdp: 'v=0' },
        candidates: {
          receiver: {
            c1: { candidate: 'candidate:1 1 udp 2122260223 192.168.1.5 5000 typ host', sdpMid: '0', sdpMLineIndex: 0 },
          },
        },
      },
    });

    await vi.waitFor(() => {
      expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(1);
    });

    const pc = MockRTCPeerConnection.instances[0];
    expect(pc.addedCandidates).toHaveLength(1);

    const dc = new MockDataChannel();
    pc.ondatachannel?.({ channel: dc });
    dc.onopen?.();

    await vi.waitFor(() => {
      expect(dc.sent.length).toBeGreaterThanOrEqual(3);
    });

    const header = JSON.parse(dc.sent[0] as string);
    expect(header.type).toBe('header');
    expect(header.envelopeVersion).toBe(3);
    expect(header.isAesEncrypted).toBe(true);
    expect(header.memorySafety).toEqual({
      ramOnlySender: true,
      zeroizedAfterSend: true,
    });
    expect(header.integrity).toMatchObject({
      algorithm: 'sha256',
      ciphertextDigest: header.sha256,
      plaintextDigest: await sha256Hex(new TextEncoder().encode('Hello Void Drop!')),
      aead: 'aes-256-gcm',
    });
    expect(header.recipientEncryption).toEqual({ mode: 'none', isPostQuantum: false });
    expect(header.senderSignature).toEqual({ algorithm: 'none' });
    const eof = JSON.parse(dc.sent[dc.sent.length - 1] as string);
    expect(eof.type).toBe('eof');
    expect(eof.sha256).toBe(header.sha256);

    // Before ACK, drop is NOT consumed
    expect(onDropDelivered).not.toHaveBeenCalled();

    // Combine binary chunks and decrypt like drop.html
    const chunks = dc.sent.slice(1, -1) as Uint8Array[];
    const combined = new Uint8Array(chunks.reduce((acc, c) => acc + c.byteLength, 0));
    let off = 0;
    for (const c of chunks) {
      combined.set(c, off);
      off += c.byteLength;
    }
    expect(await sha256Hex(combined)).toBe(header.sha256);
    const decrypted = await decryptAesGcm(combined, drop.aesKeyHex!);
    expect(new TextDecoder().decode(decrypted)).toBe('Hello Void Drop!');

    // Send receiver ACK
    dc.onmessage?.({ data: JSON.stringify({ type: 'ack' }) });

    await vi.waitFor(() => {
      expect(onDropDelivered).toHaveBeenCalledTimes(1);
      expect(signaling.deleteSession).toHaveBeenCalledWith(drop.sessionId);
      expect(onDropUpdate).toHaveBeenCalledWith(drop.sessionId, { remoteCleaned: true });
    });

    manager.destroy();
  });

  it('does NOT consume drop when ACK is missing and allows retry with a new peerId', async () => {
    const signaling = makeMockSignaling();
    let accessCount = 0;
    const onDropUpdate = vi.fn();
    const onDropDelivered = vi.fn(() => {
      accessCount += 1;
      return { accessCount, maxAccess: 1, consumed: true };
    });

    const manager = new VoidDropManager({
      signaling,
      callbacks: { onDropUpdate, onDropDelivered },
      ackTimeoutMs: 50,
      heartbeatIntervalMs: 60000,
    });

    const drop = makeDrop();
    await manager.hostDrop(drop);

    // First peer disconnects without ACK
    signaling.emitPeers({
      peer1: { offer: { type: 'offer', sdp: 'v=0' } },
    });
    await vi.waitFor(() => expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(1));
    const dc1 = new MockDataChannel();
    MockRTCPeerConnection.instances[0].ondatachannel?.({ channel: dc1 });
    dc1.onopen?.();

    await vi.waitFor(() => expect(dc1.sent.length).toBeGreaterThanOrEqual(3));
    await vi.waitFor(() => expect(dc1.readyState).toBe('closed'));
    expect(onDropDelivered).not.toHaveBeenCalled();
    expect(signaling.deleteSession).not.toHaveBeenCalled();

    // Second peer retries and sends ACK
    signaling.emitPeers({
      peer2: { offer: { type: 'offer', sdp: 'v=0' } },
    });
    await vi.waitFor(() => expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(2));
    const dc2 = new MockDataChannel();
    MockRTCPeerConnection.instances[1].ondatachannel?.({ channel: dc2 });
    dc2.onopen?.();
    await vi.waitFor(() => expect(dc2.sent.length).toBeGreaterThanOrEqual(3));
    dc2.onmessage?.({ data: JSON.stringify({ type: 'ack' }) });

    await vi.waitFor(() => {
      expect(onDropDelivered).toHaveBeenCalledTimes(1);
      expect(signaling.deleteSession).toHaveBeenCalledWith(drop.sessionId);
      expect(onDropUpdate).toHaveBeenCalledWith(drop.sessionId, { remoteCleaned: true });
    });

    manager.destroy();
  });

  it('supports maxAccess=2 and only deletes session after second ACK', async () => {
    const signaling = makeMockSignaling();
    let accessCount = 0;
    const onDropDelivered = vi.fn(() => {
      accessCount += 1;
      return { accessCount, maxAccess: 2, consumed: accessCount >= 2 };
    });

    const manager = new VoidDropManager({
      signaling,
      callbacks: { onDropUpdate: vi.fn(), onDropDelivered },
      ackTimeoutMs: 200,
      heartbeatIntervalMs: 60000,
    });

    const drop = makeDrop({ maxAccess: 2 });
    await manager.hostDrop(drop);

    // Peer 1
    signaling.emitPeers({ peer1: { offer: { type: 'offer', sdp: 'v=0' } } });
    await vi.waitFor(() => expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(1));
    const dc1 = new MockDataChannel();
    MockRTCPeerConnection.instances[0].ondatachannel?.({ channel: dc1 });
    dc1.onopen?.();
    await vi.waitFor(() => expect(dc1.sent.length).toBeGreaterThanOrEqual(3));
    dc1.onmessage?.({ data: JSON.stringify({ type: 'ack' }) });
    await vi.waitFor(() => expect(onDropDelivered).toHaveBeenCalledTimes(1));
    expect(signaling.deleteSession).not.toHaveBeenCalled();

    // Peer 2
    signaling.emitPeers({ peer2: { offer: { type: 'offer', sdp: 'v=0' } } });
    await vi.waitFor(() => expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(2));
    const dc2 = new MockDataChannel();
    MockRTCPeerConnection.instances[1].ondatachannel?.({ channel: dc2 });
    dc2.onopen?.();
    await vi.waitFor(() => expect(dc2.sent.length).toBeGreaterThanOrEqual(3));
    dc2.onmessage?.({ data: JSON.stringify({ type: 'ack' }) });
    await vi.waitFor(() => expect(onDropDelivered).toHaveBeenCalledTimes(2));
    expect(signaling.deleteSession).toHaveBeenCalledWith(drop.sessionId);

    manager.destroy();
  });

  it('marks drop failed with actionable error when publishSession returns 401', async () => {
    const signaling = makeMockSignaling();
    signaling.publishSession.mockRejectedValue(
      new SignalingError('auth_error', 'Signaling database rejected request (HTTP 401).', 401, 'Update RTDB rules.')
    );
    const onDropUpdate = vi.fn();
    const onSignalingStatus = vi.fn();

    const manager = new VoidDropManager({
      signaling,
      callbacks: { onDropUpdate, onDropDelivered: vi.fn(), onSignalingStatus },
    });

    const drop = makeDrop();
    await expect(manager.hostDrop(drop)).rejects.toMatchObject({ code: 'auth_error' });
    expect(onDropUpdate).toHaveBeenCalledWith(
      drop.sessionId,
      expect.objectContaining({
        status: 'failed',
        lastError: expect.stringContaining('401'),
      })
    );
    expect(onSignalingStatus).toHaveBeenCalledWith(
      expect.objectContaining({ state: 'auth_error' })
    );
    manager.destroy();
  });

  it('cleanupRemoteSession returns true on success and false on failure', async () => {
    const signaling = makeMockSignaling();
    const manager = new VoidDropManager({
      signaling,
      callbacks: { onDropUpdate: vi.fn(), onDropDelivered: vi.fn() },
    });

    expect(await manager.cleanupRemoteSession('sess-ok')).toBe(true);
    expect(signaling.deleteSession).toHaveBeenCalledWith('sess-ok');

    signaling.deleteSession.mockRejectedValueOnce(new Error('network down'));
    expect(await manager.cleanupRemoteSession('sess-fail')).toBe(false);
    manager.destroy();
  });

  it('sanitizes sender ICE candidates before calling postPeerCandidate', async () => {
    const signaling = makeMockSignaling();
    const manager = new VoidDropManager({
      signaling,
      callbacks: { onDropUpdate: vi.fn(), onDropDelivered: vi.fn() },
      heartbeatIntervalMs: 60000,
    });

    const drop = makeDrop();
    await manager.hostDrop(drop);

    signaling.emitPeers({
      peerX: { offer: { type: 'offer', sdp: 'v=0' } },
    });
    await vi.waitFor(() => expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(1));

    const pc = MockRTCPeerConnection.instances[0];
    pc.onicecandidate?.({
      candidate: {
        toJSON: () => ({
          candidate: 'candidate:1 1 udp 2122260223 10.0.0.2 5000 typ host',
          sdpMid: '0',
          sdpMLineIndex: 0,
          usernameFragment: 'ufrag1',
          extraVendorProp: 'should-be-stripped',
          address: '10.0.0.2',
        }),
      },
    });

    expect(signaling.postPeerCandidate).toHaveBeenCalledWith(
      drop.sessionId,
      'peerX',
      'sender',
      {
        candidate: 'candidate:1 1 udp 2122260223 10.0.0.2 5000 typ host',
        sdpMid: '0',
        sdpMLineIndex: 0,
        usernameFragment: 'ufrag1',
      }
    );
    manager.destroy();
  });

  it('zeroizes cached Uint8Array file buffers on stopDrop(id, true) and destroy()', async () => {
    const signaling = makeMockSignaling();
    const manager = new VoidDropManager({
      signaling,
      callbacks: { onDropUpdate: vi.fn(), onDropDelivered: vi.fn() },
      heartbeatIntervalMs: 60000,
    });

    const drop1 = makeDrop({ isFile: true, name: 'a.bin', text: undefined });
    const bytes1 = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    await manager.hostDrop(drop1, bytes1);
    expect(manager.getCachedFileBytes(drop1.sessionId)).toBe(bytes1);

    await manager.stopDrop(drop1.sessionId, true);
    expect(bytes1.every((b) => b === 0)).toBe(true);
    expect(manager.getCachedFileBytes(drop1.sessionId)).toBeUndefined();

    const drop2 = makeDrop({ isFile: true, name: 'b.bin', text: undefined });
    const bytes2 = new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2]);
    await manager.hostDrop(drop2, bytes2);
    manager.destroy();
    expect(bytes2.every((b) => b === 0)).toBe(true);
    expect(manager.getCachedFileBytes(drop2.sessionId)).toBeUndefined();
  });

  it('clears preparedEncryptedPayload and senderSignature when stopping a drop with deleteRemote=true', async () => {
    const signaling = makeMockSignaling();
    const manager = new VoidDropManager({
      signaling,
      callbacks: { onDropUpdate: vi.fn(), onDropDelivered: vi.fn() },
      heartbeatIntervalMs: 60000,
    });

    const drop = makeDrop({
      envelopeVersion: 3,
      recipientEncryptionMode: 'age-pq',
      preparedEncryptedPayload: 'BASE64_CIPHERTEXT',
      signatureAlgorithm: 'openpgp',
      senderSignature: { algorithm: 'openpgp', signature: 'SIG' },
    });
    await manager.hostDrop(drop);
    await manager.stopDrop(drop.sessionId, true);

    expect(drop.preparedEncryptedPayload).toBeUndefined();
    expect(drop.senderSignature).toBeUndefined();
    expect(drop.aesKeyHex).toBeUndefined();
    expect(drop.text).toBeUndefined();
  });

  it('sends inferred/explicit mimeType in Envelope v3 header for file drops and omits it for recipient-encrypted drops', async () => {
    const signaling = makeMockSignaling();
    const manager = new VoidDropManager({
      signaling,
      callbacks: {
        onDropUpdate: vi.fn(),
        onDropDelivered: vi.fn(() => ({ accessCount: 1, maxAccess: 1, consumed: true })),
      },
      ackTimeoutMs: 200,
      heartbeatIntervalMs: 60000,
    });

    // 1. Legacy/untyped file drop -> inferred from decrypted bytes
    const pngBytes = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
    const untypedDrop = makeDrop({
      name: 'mystery-image',
      isFile: true,
      size: pngBytes.byteLength,
      text: undefined,
      mimeType: undefined,
    });
    await manager.hostDrop(untypedDrop, pngBytes);
    signaling.emitPeers({ peer1: { offer: { type: 'offer', sdp: 'v=0' } } });
    await vi.waitFor(() => expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(1));
    const dc1 = new MockDataChannel();
    MockRTCPeerConnection.instances[0].ondatachannel?.({ channel: dc1 });
    dc1.onopen?.();
    await vi.waitFor(() => expect(dc1.sent.length).toBeGreaterThanOrEqual(3));
    const header1 = JSON.parse(dc1.sent[0] as string);
    expect(header1.envelopeVersion).toBe(3);
    expect(header1.mimeType).toBe('image/png');
    dc1.onmessage?.({ data: JSON.stringify({ type: 'ack' }) });

    // 2. Explicit mimeType on file drop
    const explicitDrop = makeDrop({
      name: 'report.bin',
      isFile: true,
      size: 4,
      text: undefined,
      mimeType: 'application/pdf',
    });
    await manager.hostDrop(explicitDrop, new Uint8Array([1, 2, 3, 4]));
    signaling.emitPeers({ peer2: { offer: { type: 'offer', sdp: 'v=0' } } });
    await vi.waitFor(() => expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(2));
    const dc2 = new MockDataChannel();
    MockRTCPeerConnection.instances[1].ondatachannel?.({ channel: dc2 });
    dc2.onopen?.();
    await vi.waitFor(() => expect(dc2.sent.length).toBeGreaterThanOrEqual(3));
    const header2 = JSON.parse(dc2.sent[0] as string);
    expect(header2.mimeType).toBe('application/pdf');
    dc2.onmessage?.({ data: JSON.stringify({ type: 'ack' }) });

    // 3. Recipient-encrypted age drop -> mimeType omitted
    const ageDrop = makeDrop({
      envelopeVersion: 3,
      name: 'secret.png',
      isFile: true,
      size: pngBytes.byteLength,
      text: undefined,
      mimeType: 'image/png',
      recipientEncryptionMode: 'age',
      preparedEncryptedPayload: btoa('age-ciphertext'),
    });
    await manager.hostDrop(ageDrop);
    signaling.emitPeers({ peer3: { offer: { type: 'offer', sdp: 'v=0' } } });
    await vi.waitFor(() => expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(3));
    const dc3 = new MockDataChannel();
    MockRTCPeerConnection.instances[2].ondatachannel?.({ channel: dc3 });
    dc3.onopen?.();
    await vi.waitFor(() => expect(dc3.sent.length).toBeGreaterThanOrEqual(3));
    const header3 = JSON.parse(dc3.sent[0] as string);
    expect(header3.mimeType).toBeUndefined();
    dc3.onmessage?.({ data: JSON.stringify({ type: 'ack' }) });

    // 4. Legacy OpenPGP-encrypted drop -> mimeType omitted
    const gpgDrop = makeDrop({
      name: 'secret.pdf',
      isFile: true,
      size: 16,
      text: undefined,
      mimeType: 'application/pdf',
      gpgEncrypt: true,
      preparedGpgPayload: '-----BEGIN PGP MESSAGE-----\nTEST\n-----END PGP MESSAGE-----',
    });
    await manager.hostDrop(gpgDrop);
    signaling.emitPeers({ peer4: { offer: { type: 'offer', sdp: 'v=0' } } });
    await vi.waitFor(() => expect(signaling.putPeerAnswer).toHaveBeenCalledTimes(4));
    const dc4 = new MockDataChannel();
    MockRTCPeerConnection.instances[3].ondatachannel?.({ channel: dc4 });
    dc4.onopen?.();
    await vi.waitFor(() => expect(dc4.sent.length).toBeGreaterThanOrEqual(3));
    const header4 = JSON.parse(dc4.sent[0] as string);
    expect(header4.mimeType).toBeUndefined();
    dc4.onmessage?.({ data: JSON.stringify({ type: 'ack' }) });

    manager.destroy();
  });
});
