import type { VoidDropRecord } from '../../main/config';
import { buildEncryptedWirePayload, buildEnvelopeV3Header } from './voidDropCrypto';
import { SignalingClient, SignalingError } from './voidDropSignaling';

export const DEFAULT_ICE_SERVERS: RTCIceServer[] = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
  { urls: 'stun:stun2.l.google.com:19302' },
  { urls: 'stun:stun.cloudflare.com:3478' },
];

export type SignalingStatusState =
  | 'checking'
  | 'connected'
  | 'auth_error'
  | 'error';

export interface SignalingStatusInfo {
  state: SignalingStatusState;
  host?: string;
  authMode?: 'anonymous' | 'open' | 'bearer';
  latencyMs?: number;
  error?: SignalingError;
}

export interface VoidDropManagerCallbacks {
  onDropUpdate: (sessionId: string, patch: Partial<VoidDropRecord>) => void;
  onDropDelivered: (sessionId: string) => { accessCount: number; maxAccess: number; consumed: boolean };
  onSignalingStatus?: (status: SignalingStatusInfo) => void;
  readFileByToken?: (fileToken: string) => Promise<string>;
}

export interface VoidDropManagerOptions {
  signaling: SignalingClient;
  iceServers?: RTCIceServer[];
  callbacks: VoidDropManagerCallbacks;
  heartbeatIntervalMs?: number;
  ackTimeoutMs?: number;
  chunkSize?: number;
}

interface PeerSession {
  peerId: string;
  pc?: RTCPeerConnection;
  dc?: RTCDataChannel;
  remoteDescriptionSet: boolean;
  pendingCandidates: RTCIceCandidateInit[];
  seenCandidates: Set<string>;
  answered: boolean;
  completed: boolean;
  streaming: boolean;
  failed: boolean;
  ackResolve?: () => void;
  ackReject?: (err: Error) => void;
}

interface HostedSession {
  drop: VoidDropRecord;
  unsubscribe?: () => void;
  heartbeatTimer?: ReturnType<typeof setInterval>;
  peers: Map<string, PeerSession>;
  closed: boolean;
}

const HEARTBEAT_INTERVAL_MS = 20000;
const ACK_TIMEOUT_MS = 15000;
const CHUNK_SIZE = 16384;
const BUFFER_HIGH_WATER = 512 * 1024;
const BUFFER_LOW_WATER = 256 * 1024;

function sanitizeIceCandidate(raw: RTCIceCandidateInit): RTCIceCandidateInit {
  const out: RTCIceCandidateInit = {
    candidate: raw.candidate,
  };
  if (typeof raw.sdpMid === 'string') {
    out.sdpMid = raw.sdpMid;
  }
  if (typeof raw.sdpMLineIndex === 'number') {
    out.sdpMLineIndex = raw.sdpMLineIndex;
  }
  if (typeof raw.usernameFragment === 'string') {
    out.usernameFragment = raw.usernameFragment;
  }
  return out;
}

export class VoidDropManager {
  private signaling: SignalingClient;
  private iceServers: RTCIceServer[];
  private callbacks: VoidDropManagerCallbacks;
  private heartbeatIntervalMs: number;
  private ackTimeoutMs: number;
  private chunkSize: number;

  private hosted = new Map<string, HostedSession>();
  private cachedFiles = new Map<string, Uint8Array>();

  constructor(options: VoidDropManagerOptions) {
    this.signaling = options.signaling;
    this.iceServers =
      options.iceServers && options.iceServers.length > 0
        ? [...options.iceServers, ...DEFAULT_ICE_SERVERS]
        : DEFAULT_ICE_SERVERS;
    this.callbacks = options.callbacks;
    this.heartbeatIntervalMs = options.heartbeatIntervalMs ?? HEARTBEAT_INTERVAL_MS;
    this.ackTimeoutMs = options.ackTimeoutMs ?? ACK_TIMEOUT_MS;
    this.chunkSize = options.chunkSize ?? CHUNK_SIZE;
  }

  updateConfig(signaling: SignalingClient, iceServers?: RTCIceServer[]): void {
    this.signaling = signaling;
    this.iceServers =
      iceServers && iceServers.length > 0
        ? [...iceServers, ...DEFAULT_ICE_SERVERS]
        : DEFAULT_ICE_SERVERS;
  }

  getSignalingClient(): SignalingClient {
    return this.signaling;
  }

  isHosted(sessionId: string): boolean {
    const entry = this.hosted.get(sessionId);
    return !!entry && !entry.closed;
  }

  getCachedFileBytes(sessionId: string): Uint8Array | undefined {
    return this.cachedFiles.get(sessionId);
  }

  private zeroizeCachedFile(sessionId: string): void {
    const buf = this.cachedFiles.get(sessionId);
    if (buf) {
      buf.fill(0);
      this.cachedFiles.delete(sessionId);
    }
  }

  private clearDropSecrets(drop: VoidDropRecord): void {
    drop.text = undefined;
    drop.aesKeyHex = undefined;
    drop.url = undefined;
    drop.preparedGpgPayload = undefined;
    drop.preparedEncryptedPayload = undefined;
    drop.signature = undefined;
    drop.senderSignature = undefined;
    drop.filePath = undefined;
    drop.fileToken = undefined;
  }

  async hostDrop(
    drop: VoidDropRecord,
    initialFileBytes?: Uint8Array,
    opts?: { forceRestart?: boolean }
  ): Promise<void> {
    const { sessionId } = drop;
    if (initialFileBytes) {
      const prev = this.cachedFiles.get(sessionId);
      if (prev && prev !== initialFileBytes) {
        prev.fill(0);
      }
      this.cachedFiles.set(sessionId, initialFileBytes);
    }

    if (Date.now() > drop.expiresAt) {
      this.callbacks.onDropUpdate(sessionId, {
        status: 'failed',
        lastError: 'Drop link has expired.',
      });
      return;
    }
    if (drop.status === 'consumed') {
      return;
    }

    const existing = this.hosted.get(sessionId);
    if (existing && !existing.closed && !opts?.forceRestart) {
      existing.drop = drop;
      return;
    }

    if (existing) {
      this.teardownHosted(sessionId, false);
    }

    const entry: HostedSession = {
      drop,
      peers: new Map(),
      closed: false,
    };
    this.hosted.set(sessionId, entry);

    try {
      await this.signaling.publishSession(sessionId, {
        protocolVersion: 2,
        metadata: {
          createdAt: drop.created,
          expiresAt: drop.expiresAt,
          maxAccess: drop.maxAccess || 1,
          senderHeartbeat: Date.now(),
        },
      });
    } catch (err: any) {
      this.teardownHosted(sessionId, false);
      const sigErr =
        err instanceof SignalingError
          ? err
          : new SignalingError('network_error', err?.message || 'Failed to publish Void Drop session.');
      this.callbacks.onDropUpdate(sessionId, {
        status: 'failed',
        lastError: sigErr.actionableHint ? `${sigErr.message} ${sigErr.actionableHint}` : sigErr.message,
      });
      this.callbacks.onSignalingStatus?.({
        state: sigErr.code === 'auth_error' ? 'auth_error' : 'error',
        host: this.signaling.host,
        authMode: this.signaling.authMode,
        error: sigErr,
      });
      throw sigErr;
    }

    if (entry.closed) return;

    this.callbacks.onDropUpdate(sessionId, {
      status: 'pending',
      lastError: undefined,
      progress: undefined,
    });

    this.callbacks.onSignalingStatus?.({
      state: 'connected',
      host: this.signaling.host,
      authMode: this.signaling.authMode,
    });

    // Heartbeat so receivers know whether sender is awake & listening
    entry.heartbeatTimer = setInterval(() => {
      if (entry.closed) return;
      if (Date.now() > entry.drop.expiresAt) {
        this.stopDrop(sessionId, true).then((cleaned) => {
          if (cleaned) {
            this.callbacks.onDropUpdate(sessionId, { remoteCleaned: true });
          }
        });
        this.callbacks.onDropUpdate(sessionId, {
          status: 'failed',
          lastError: 'Drop link expired.',
        });
        return;
      }
      this.signaling
        .patchMetadata(sessionId, { senderHeartbeat: Date.now() })
        .catch((err: any) => {
          if (entry.closed) return;
          if (err instanceof SignalingError && err.code === 'auth_error') {
            this.teardownHosted(sessionId, false);
            this.callbacks.onDropUpdate(sessionId, {
              status: 'failed',
              lastError: err.actionableHint ? `${err.message} ${err.actionableHint}` : err.message,
            });
            this.callbacks.onSignalingStatus?.({
              state: 'auth_error',
              host: this.signaling.host,
              authMode: this.signaling.authMode,
              error: err,
            });
          }
        });
    }, this.heartbeatIntervalMs);

    // Subscribe to per-attempt receiver offers under /sessions/{sessionId}/peers
    entry.unsubscribe = this.signaling.subscribeSessionPeers(sessionId, {
      onPeersSnapshot: (peers) => {
        if (entry.closed || !peers) return;
        for (const [peerId, peerData] of Object.entries(peers)) {
          if (peerData && typeof peerData === 'object') {
            this.handlePeerUpdate(entry, peerId, peerData);
          }
        }
      },
      onSessionDeleted: () => {
        if (entry.closed) return;
        this.teardownHosted(sessionId, false);
      },
      onError: (sigErr) => {
        if (entry.closed) return;
        this.teardownHosted(sessionId, false);
        this.callbacks.onDropUpdate(sessionId, {
          status: 'failed',
          lastError: sigErr.actionableHint ? `${sigErr.message} ${sigErr.actionableHint}` : sigErr.message,
        });
        this.callbacks.onSignalingStatus?.({
          state: sigErr.code === 'auth_error' ? 'auth_error' : 'error',
          host: this.signaling.host,
          authMode: this.signaling.authMode,
          error: sigErr,
        });
      },
    });
  }

  private handlePeerUpdate(entry: HostedSession, peerId: string, peerData: any): void {
    const { sessionId } = entry.drop;
    if (entry.closed || entry.drop.status === 'consumed' || Date.now() > entry.drop.expiresAt) {
      return;
    }

    let peer = entry.peers.get(peerId);
    if (!peer) {
      peer = {
        peerId,
        remoteDescriptionSet: false,
        pendingCandidates: [],
        seenCandidates: new Set(),
        answered: false,
        completed: false,
        streaming: false,
        failed: false,
      };
      entry.peers.set(peerId, peer);
    }

    if (peer.completed || peer.failed) {
      return;
    }

    if (peerData.candidates?.receiver) {
      this.enqueueOrAddCandidates(peer, peerData.candidates.receiver);
    }

    if (peerData.offer && !peer.answered) {
      peer.answered = true;
      this.answerPeerOffer(entry, peer, peerData.offer).catch((err) => {
        console.error(`[VoidDrop] Failed answering peer ${peerId} for session ${sessionId}:`, err);
        this.cleanupPeer(entry, peerId, true);
      });
    }
  }

  private enqueueOrAddCandidates(peer: PeerSession, candidatesData: any): void {
    const list =
      candidatesData && typeof candidatesData === 'object' && candidatesData.candidate
        ? [candidatesData]
        : Object.values(candidatesData || {});

    for (const raw of list) {
      const cand = raw as RTCIceCandidateInit;
      if (!cand || typeof cand.candidate !== 'string') continue;
      const key = `${cand.candidate}|${cand.sdpMid ?? ''}|${cand.sdpMLineIndex ?? ''}`;
      if (peer.seenCandidates.has(key)) continue;
      peer.seenCandidates.add(key);

      if (peer.pc && peer.remoteDescriptionSet) {
        peer.pc.addIceCandidate(new RTCIceCandidate(cand)).catch((err) => {
          console.error('[VoidDrop] Failed adding receiver ICE candidate:', err);
        });
      } else {
        peer.pendingCandidates.push(cand);
      }
    }
  }

  private hasActiveTransfer(entry: HostedSession): boolean {
    for (const p of entry.peers.values()) {
      if (p.streaming && !p.completed && !p.failed) return true;
    }
    return false;
  }

  private cleanupPeer(entry: HostedSession, peerId: string, deleteRemote = false): void {
    const peer = entry.peers.get(peerId);
    if (!peer) return;
    peer.failed = true;
    if (peer.ackReject) {
      peer.ackReject(new Error('Peer connection closed before ACK.'));
      peer.ackReject = undefined;
      peer.ackResolve = undefined;
    }
    if (peer.dc) {
      try {
        peer.dc.close();
      } catch {
        // ignore
      }
      peer.dc = undefined;
    }
    if (peer.pc) {
      try {
        peer.pc.close();
      } catch {
        // ignore
      }
      peer.pc = undefined;
    }
    if (deleteRemote) {
      this.signaling.deletePeer(entry.drop.sessionId, peerId).catch(() => {});
    }
    if (!entry.closed && entry.drop.status !== 'consumed' && !this.hasActiveTransfer(entry)) {
      this.callbacks.onDropUpdate(entry.drop.sessionId, {
        status: 'pending',
        progress: undefined,
      });
    }
  }

  private async answerPeerOffer(
    entry: HostedSession,
    peer: PeerSession,
    offer: RTCSessionDescriptionInit
  ): Promise<void> {
    const { sessionId } = entry.drop;
    if (entry.closed) return;

    if (!this.hasActiveTransfer(entry)) {
      this.callbacks.onDropUpdate(sessionId, {
        status: 'connecting',
        lastError: undefined,
      });
    }

    const pc = new RTCPeerConnection({ iceServers: this.iceServers });
    peer.pc = pc;

    pc.onicecandidate = (event) => {
      if (event.candidate && !entry.closed && !peer.completed && !peer.failed) {
        const serialized =
          typeof event.candidate.toJSON === 'function'
            ? event.candidate.toJSON()
            : (event.candidate as unknown as RTCIceCandidateInit);
        this.signaling
          .postPeerCandidate(sessionId, peer.peerId, 'sender', sanitizeIceCandidate(serialized))
          .catch((err) => console.error('[VoidDrop] Failed to post sender ICE candidate:', err));
      }
    };

    const handleConnectionState = () => {
      if (peer.completed || peer.failed || entry.closed) return;
      const iceState = pc.iceConnectionState;
      const connState = pc.connectionState;
      if (iceState === 'failed' || connState === 'failed') {
        this.cleanupPeer(entry, peer.peerId, false);
      } else if (iceState === 'closed' || connState === 'closed') {
        this.cleanupPeer(entry, peer.peerId, false);
      }
    };

    pc.oniceconnectionstatechange = handleConnectionState;
    pc.onconnectionstatechange = handleConnectionState;

    pc.ondatachannel = (event) => {
      const dc = event.channel;
      peer.dc = dc;
      dc.binaryType = 'arraybuffer';
      try {
        dc.bufferedAmountLowThreshold = BUFFER_LOW_WATER;
      } catch {
        // Some test/mock environments may omit bufferedAmountLowThreshold
      }

      dc.onmessage = (msg) => {
        if (typeof msg.data !== 'string') return;
        try {
          const parsed = JSON.parse(msg.data);
          if (parsed?.type === 'ack') {
            peer.ackResolve?.();
            peer.ackResolve = undefined;
            peer.ackReject = undefined;
          }
        } catch {
          // ignore non-JSON messages
        }
      };

      dc.onopen = () => {
        this.streamPayloadToPeer(entry, peer, dc).catch((err) => {
          console.error('[VoidDrop] Data channel streaming error:', err);
          if (!peer.completed && !entry.closed) {
            this.cleanupPeer(entry, peer.peerId, false);
            this.callbacks.onDropUpdate(sessionId, {
              status: 'failed',
              lastError: err?.message || 'Failed to stream payload.',
            });
          }
        });
      };

      dc.onclose = () => {
        if (!peer.completed && peer.ackReject) {
          peer.ackReject(new Error('Data channel closed before receiver ACK.'));
          peer.ackReject = undefined;
          peer.ackResolve = undefined;
        }
      };
    };

    await pc.setRemoteDescription(new RTCSessionDescription(offer));
    peer.remoteDescriptionSet = true;

    // Flush any receiver ICE candidates that arrived before setRemoteDescription
    const queued = peer.pendingCandidates.splice(0, peer.pendingCandidates.length);
    for (const cand of queued) {
      await pc.addIceCandidate(new RTCIceCandidate(cand)).catch((err) => {
        console.error('[VoidDrop] Error flushing queued ICE candidate:', err);
      });
    }

    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);

    if (entry.closed || peer.failed) return;

    await this.signaling.putPeerAnswer(sessionId, peer.peerId, {
      sdp: answer.sdp,
      type: answer.type,
    });
  }

  private waitForBufferLow(dc: RTCDataChannel): Promise<void> {
    return new Promise((resolve, reject) => {
      if (dc.readyState !== 'open') {
        reject(new Error('Data channel closed while buffering.'));
        return;
      }
      if (dc.bufferedAmount <= BUFFER_HIGH_WATER) {
        resolve();
        return;
      }

      let settled = false;
      const finish = (err?: Error) => {
        if (settled) return;
        settled = true;
        clearTimeout(fallbackTimer);
        dc.removeEventListener('bufferedamountlow', onLow);
        dc.removeEventListener('close', onClose);
        dc.removeEventListener('error', onError);
        if (err) reject(err);
        else resolve();
      };

      const onLow = () => finish();
      const onClose = () => finish(new Error('Data channel closed during transfer.'));
      const onError = () => finish(new Error('Data channel error during transfer.'));
      const fallbackTimer = setTimeout(() => {
        if (dc.bufferedAmount <= BUFFER_HIGH_WATER || dc.readyState !== 'open') {
          finish(dc.readyState !== 'open' ? new Error('Data channel closed during transfer.') : undefined);
        } else {
          // Re-check gently without failing slow links
          finish();
        }
      }, 250);

      if (typeof dc.addEventListener === 'function') {
        dc.addEventListener('bufferedamountlow', onLow);
        dc.addEventListener('close', onClose);
        dc.addEventListener('error', onError);
      } else {
        setTimeout(() => finish(), 50);
      }
    });
  }

  private waitForDrain(dc: RTCDataChannel, timeoutMs = 5000): Promise<void> {
    const start = Date.now();
    return new Promise((resolve) => {
      const check = () => {
        if (dc.readyState !== 'open' || dc.bufferedAmount === 0 || Date.now() - start >= timeoutMs) {
          resolve();
          return;
        }
        setTimeout(check, 25);
      };
      check();
    });
  }

  private async streamPayloadToPeer(
    entry: HostedSession,
    peer: PeerSession,
    dc: RTCDataChannel
  ): Promise<void> {
    const { drop } = entry;
    const { sessionId } = drop;
    if (entry.closed || peer.completed || peer.failed) return;

    peer.streaming = true;
    this.callbacks.onDropUpdate(sessionId, {
      status: 'sending',
      progress: 0,
      lastError: undefined,
    });

    const cachedFile = this.cachedFiles.get(sessionId);
    const { encryptedBytes, sha256, plaintextSha256, detectedMimeType } = await buildEncryptedWirePayload(
      drop,
      cachedFile,
      this.callbacks.readFileByToken
    );

    if (entry.closed || peer.failed || dc.readyState !== 'open') {
      throw new Error('Data channel closed before payload transmission.');
    }

    const ackPromise = new Promise<boolean>((resolve) => {
      peer.ackResolve = () => resolve(true);
      peer.ackReject = () => resolve(false);
    });

    const header = buildEnvelopeV3Header({
      drop,
      totalEncryptedBytes: encryptedBytes.byteLength,
      sha256,
      plaintextSha256,
      mimeType: detectedMimeType,
    });
    dc.send(JSON.stringify(header));

    let offset = 0;
    const total = encryptedBytes.byteLength;
    while (offset < total) {
      if (entry.closed || peer.failed || dc.readyState !== 'open') {
        throw new Error('Data channel closed mid-transfer.');
      }

      if (dc.bufferedAmount > BUFFER_HIGH_WATER) {
        await this.waitForBufferLow(dc);
      }

      const end = Math.min(offset + this.chunkSize, total);
      const chunk = encryptedBytes.slice(offset, end);
      dc.send(chunk);
      offset = end;

      const progress = total === 0 ? 100 : Math.min(100, Math.round((offset / total) * 100));
      this.callbacks.onDropUpdate(sessionId, { progress });
    }

    dc.send(
      JSON.stringify({
        type: 'eof',
        totalEncryptedBytes: total,
        sha256,
      })
    );

    // Wait for buffered bytes to flush, then await receiver ACK (with bounded timeout)
    await this.waitForDrain(dc);
    const acked = await Promise.race<boolean>([
      ackPromise,
      new Promise<boolean>((resolve) => setTimeout(() => resolve(false), this.ackTimeoutMs)),
    ]);

    if (!acked) {
      // Do NOT consume drop if receiver disconnected before verifying & ACKing
      this.cleanupPeer(entry, peer.peerId, true);
      return;
    }

    peer.completed = true;
    peer.streaming = false;

    const delivery = this.callbacks.onDropDelivered(sessionId);
    entry.drop = {
      ...entry.drop,
      accessCount: delivery.accessCount,
      status: delivery.consumed ? 'consumed' : 'pending',
    };

    // Clean up this peer record immediately
    this.signaling.deletePeer(sessionId, peer.peerId).catch(() => {});

    try {
      dc.close();
    } catch {
      // ignore
    }
    try {
      peer.pc?.close();
    } catch {
      // ignore
    }

    if (delivery.consumed) {
      const cleaned = await this.teardownHosted(sessionId, true);
      if (cleaned) {
        this.callbacks.onDropUpdate(sessionId, { remoteCleaned: true });
      }
    } else if (!this.hasActiveTransfer(entry)) {
      this.callbacks.onDropUpdate(sessionId, {
        status: 'pending',
        progress: undefined,
      });
    }
  }

  async cleanupRemoteSession(sessionId: string): Promise<boolean> {
    try {
      await this.signaling.deleteSession(sessionId);
      return true;
    } catch {
      return false;
    }
  }

  private teardownHosted(sessionId: string, deleteRemote: boolean): Promise<boolean> {
    const entry = this.hosted.get(sessionId);
    if (entry) {
      entry.closed = true;
      if (entry.heartbeatTimer) {
        clearInterval(entry.heartbeatTimer);
        entry.heartbeatTimer = undefined;
      }
      if (entry.unsubscribe) {
        entry.unsubscribe();
        entry.unsubscribe = undefined;
      }
      for (const peer of entry.peers.values()) {
        peer.failed = true;
        if (peer.ackReject) {
          peer.ackReject(new Error('Session stopped.'));
          peer.ackReject = undefined;
          peer.ackResolve = undefined;
        }
        try {
          peer.dc?.close();
        } catch {
          // ignore
        }
        try {
          peer.pc?.close();
        } catch {
          // ignore
        }
      }
      entry.peers.clear();
      if (deleteRemote) {
        this.clearDropSecrets(entry.drop);
      }
      this.hosted.delete(sessionId);
    }

    if (deleteRemote) {
      this.zeroizeCachedFile(sessionId);
      return this.cleanupRemoteSession(sessionId);
    }
    return Promise.resolve(true);
  }

  async reconnectDrop(drop: VoidDropRecord): Promise<void> {
    if (drop.status === 'consumed' || Date.now() > drop.expiresAt) return;
    await this.hostDrop(drop, this.cachedFiles.get(drop.sessionId), { forceRestart: true });
  }

  async reconnectAll(drops: VoidDropRecord[]): Promise<void> {
    const active = drops.filter((d) => d.status !== 'consumed' && Date.now() < d.expiresAt);
    await Promise.allSettled(active.map((d) => this.reconnectDrop(d)));
  }

  stopDrop(sessionId: string, deleteRemote = false): Promise<boolean> {
    return this.teardownHosted(sessionId, deleteRemote);
  }

  async testWebRtcIce(): Promise<{
    ok: boolean;
    hasPublicCandidate: boolean;
    candidateTypes: string[];
    error?: string;
  }> {
    if (typeof RTCPeerConnection === 'undefined') {
      return {
        ok: false,
        hasPublicCandidate: false,
        candidateTypes: [],
        error: 'WebRTC is not available in this environment.',
      };
    }

    const types = new Set<string>();
    let pc: RTCPeerConnection | null = null;
    try {
      pc = new RTCPeerConnection({ iceServers: this.iceServers });
      pc.createDataChannel('ice-probe');

      const gatherDone = new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, 4000);
        pc!.onicecandidate = (e) => {
          if (!e.candidate) {
            clearTimeout(timer);
            resolve();
            return;
          }
          const candStr = e.candidate.candidate || '';
          const match = candStr.match(/\btyp\s+([a-zA-Z0-9]+)/);
          if (match) {
            types.add(match[1]);
          }
          if (match && (match[1] === 'srflx' || match[1] === 'relay')) {
            clearTimeout(timer);
            resolve();
          }
        };
      });

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await gatherDone;

      const candidateTypes = Array.from(types);
      const hasPublicCandidate = candidateTypes.includes('srflx') || candidateTypes.includes('relay');
      return {
        ok: candidateTypes.length > 0,
        hasPublicCandidate,
        candidateTypes,
      };
    } catch (err: any) {
      return {
        ok: false,
        hasPublicCandidate: false,
        candidateTypes: Array.from(types),
        error: err?.message || 'ICE gathering failed.',
      };
    } finally {
      try {
        pc?.close();
      } catch {
        // ignore
      }
    }
  }

  destroy(): void {
    for (const sessionId of Array.from(this.hosted.keys())) {
      this.teardownHosted(sessionId, false);
    }
    for (const sessionId of Array.from(this.cachedFiles.keys())) {
      this.zeroizeCachedFile(sessionId);
    }
    this.cachedFiles.clear();
  }
}
