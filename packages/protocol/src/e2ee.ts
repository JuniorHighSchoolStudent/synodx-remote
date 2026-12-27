import { fromBase64Url, toBase64Url, utf8Decode, utf8Encode } from './base64url.js';
import { E2EE_FRAME_SCHEMA, E2EE_INFO, isValidE2eeWireFrame, type E2eeWireFrame, type PeerSide } from './types.js';

export class E2eeSecurityError extends Error {
  readonly code: string;
  constructor(code: string, message?: string) {
    super(message ?? code);
    this.name = 'E2eeSecurityError';
    this.code = code;
  }
}

export interface ExportedX25519KeyPair {
  publicKey: string;
  privateKeyPkcs8: string;
}

function subtle(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) {
    throw new E2eeSecurityError('webcrypto_unavailable', 'WebCrypto subtle API is required');
  }
  return globalThis.crypto.subtle;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function generateX25519KeyPair(): Promise<ExportedX25519KeyPair> {
  const pair = (await subtle().generateKey({ name: 'X25519' }, true, ['deriveBits'])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await subtle().exportKey('raw', pair.publicKey));
  const pkcs8Priv = new Uint8Array(await subtle().exportKey('pkcs8', pair.privateKey));
  return {
    publicKey: toBase64Url(rawPub),
    privateKeyPkcs8: toBase64Url(pkcs8Priv),
  };
}

export interface ChannelDerivationParams {
  hostId: string;
  channelId: string;
  role: PeerSide;
  localPrivateKeyPkcs8: string;
  peerPublicKey: string;
  keyEpoch?: number;
  initialSendSeq?: number;
  initialLastRecvSeq?: number;
}

export class E2eeChannelSession {
  readonly hostId: string;
  readonly channelId: string;
  readonly role: PeerSide;
  readonly peerRole: PeerSide;
  readonly keyEpoch: number;
  private readonly sendKey: CryptoKey;
  private readonly recvKey: CryptoKey;
  private sendSeq: number;
  private lastRecvSeq: number;

  constructor(params: {
    hostId: string;
    channelId: string;
    role: PeerSide;
    keyEpoch: number;
    sendKey: CryptoKey;
    recvKey: CryptoKey;
    initialSendSeq?: number;
    initialLastRecvSeq?: number;
  }) {
    this.hostId = params.hostId;
    this.channelId = params.channelId;
    this.role = params.role;
    this.peerRole = params.role === 'host' ? 'client' : 'host';
    this.keyEpoch = params.keyEpoch;
    this.sendKey = params.sendKey;
    this.recvKey = params.recvKey;
    this.sendSeq = params.initialSendSeq ?? 0;
    this.lastRecvSeq = params.initialLastRecvSeq ?? 0;
  }

  get currentSendSeq(): number {
    return this.sendSeq;
  }

  get currentLastRecvSeq(): number {
    return this.lastRecvSeq;
  }

  syncWatermarks(minSendSeq?: number, minRecvSeq?: number): void {
    if (minSendSeq !== undefined) {
      if (!Number.isSafeInteger(minSendSeq) || minSendSeq < 0) {
        throw new E2eeSecurityError('invalid_channel_params');
      }
      this.sendSeq = Math.max(this.sendSeq, minSendSeq);
    }
    if (minRecvSeq !== undefined) {
      if (!Number.isSafeInteger(minRecvSeq) || minRecvSeq < 0) {
        throw new E2eeSecurityError('invalid_channel_params');
      }
      this.lastRecvSeq = Math.max(this.lastRecvSeq, minRecvSeq);
    }
  }

  private buildAad(sender: PeerSide, recipient: PeerSide, seq: number): ArrayBuffer {
    return toArrayBuffer(utf8Encode(`${this.hostId}:${this.channelId}:${sender}:${recipient}:${this.keyEpoch}:${seq}`));
  }

  async seal<T extends object>(payload: T): Promise<E2eeWireFrame> {
    if (!payload || typeof payload !== 'object') {
      throw new E2eeSecurityError('invalid_payload');
    }
    const seq = ++this.sendSeq;
    const nonce = new Uint8Array(12);
    globalThis.crypto.getRandomValues(nonce);
    const plaintext = utf8Encode(JSON.stringify(payload));
    const aad = this.buildAad(this.role, this.peerRole, seq);
    const encrypted = new Uint8Array(
      await subtle().encrypt({ name: 'AES-GCM', iv: toArrayBuffer(nonce), additionalData: aad, tagLength: 128 }, this.sendKey, toArrayBuffer(plaintext)),
    );
    return {
      schema: E2EE_FRAME_SCHEMA,
      type: 'e2ee_frame',
      host_id: this.hostId,
      channel_id: this.channelId,
      sender: this.role,
      recipient: this.peerRole,
      key_epoch: this.keyEpoch,
      seq,
      nonce: toBase64Url(nonce),
      ciphertext: toBase64Url(encrypted),
    };
  }

  async open<T = Record<string, unknown>>(frame: unknown): Promise<T> {
    if (!isValidE2eeWireFrame(frame)) {
      throw new E2eeSecurityError('invalid_e2ee_frame');
    }
    if (
      frame.host_id !== this.hostId ||
      frame.channel_id !== this.channelId ||
      frame.sender !== this.peerRole ||
      frame.recipient !== this.role ||
      frame.key_epoch !== this.keyEpoch
    ) {
      throw new E2eeSecurityError('e2ee_routing_mismatch');
    }
    if (frame.seq <= this.lastRecvSeq) {
      throw new E2eeSecurityError('e2ee_replay_detected');
    }
    let nonce: Uint8Array;
    let cipher: Uint8Array;
    try {
      nonce = fromBase64Url(frame.nonce);
      cipher = fromBase64Url(frame.ciphertext);
    } catch {
      throw new E2eeSecurityError('e2ee_integrity_failed');
    }
    if (nonce.byteLength !== 12 || cipher.byteLength < 16) {
      throw new E2eeSecurityError('e2ee_integrity_failed');
    }
    try {
      const aad = this.buildAad(this.peerRole, this.role, frame.seq);
      const plainBuf = await subtle().decrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(nonce), additionalData: aad, tagLength: 128 },
        this.recvKey,
        toArrayBuffer(cipher),
      );
      const parsed = JSON.parse(utf8Decode(new Uint8Array(plainBuf)));
      if (!parsed || typeof parsed !== 'object') {
        throw new Error('not_json_object');
      }
      this.lastRecvSeq = frame.seq;
      return parsed as T;
    } catch (err) {
      if (err instanceof E2eeSecurityError) throw err;
      throw new E2eeSecurityError('e2ee_integrity_failed');
    }
  }
}

export async function deriveE2eeSession(params: ChannelDerivationParams): Promise<E2eeChannelSession> {
  const keyEpoch = params.keyEpoch ?? 1;
  if (!params.hostId || !params.channelId || !Number.isInteger(keyEpoch) || keyEpoch < 1) {
    throw new E2eeSecurityError('invalid_channel_params');
  }
  if (params.initialSendSeq !== undefined && (!Number.isSafeInteger(params.initialSendSeq) || params.initialSendSeq < 0)) {
    throw new E2eeSecurityError('invalid_channel_params');
  }
  if (params.initialLastRecvSeq !== undefined && (!Number.isSafeInteger(params.initialLastRecvSeq) || params.initialLastRecvSeq < 0)) {
    throw new E2eeSecurityError('invalid_channel_params');
  }
  let localPriv: CryptoKey;
  let peerPub: CryptoKey;
  let sharedBits: ArrayBuffer;
  try {
    localPriv = await subtle().importKey('pkcs8', toArrayBuffer(fromBase64Url(params.localPrivateKeyPkcs8)), { name: 'X25519' }, false, ['deriveBits']);
    peerPub = await subtle().importKey('raw', toArrayBuffer(fromBase64Url(params.peerPublicKey)), { name: 'X25519' }, false, []);
    sharedBits = await subtle().deriveBits({ name: 'X25519', public: peerPub }, localPriv, 256);
  } catch {
    throw new E2eeSecurityError('invalid_channel_key');
  }
  const hkdfKey = await subtle().importKey('raw', sharedBits, 'HKDF', false, ['deriveBits']);
  const salt = toArrayBuffer(utf8Encode(`${params.hostId}:${params.channelId}:${keyEpoch}`));
  const okm = new Uint8Array(
    await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: toArrayBuffer(utf8Encode(E2EE_INFO)) }, hkdfKey, 512),
  );
  const hostToClient = okm.slice(0, 32);
  const clientToHost = okm.slice(32, 64);
  const [rawSend, rawRecv] = params.role === 'host' ? [hostToClient, clientToHost] : [clientToHost, hostToClient];
  const sendKey = await subtle().importKey('raw', toArrayBuffer(rawSend), { name: 'AES-GCM' }, false, ['encrypt']);
  const recvKey = await subtle().importKey('raw', toArrayBuffer(rawRecv), { name: 'AES-GCM' }, false, ['decrypt']);
  return new E2eeChannelSession({
    hostId: params.hostId,
    channelId: params.channelId,
    role: params.role,
    keyEpoch,
    sendKey,
    recvKey,
    initialSendSeq: params.initialSendSeq ?? 0,
    initialLastRecvSeq: params.initialLastRecvSeq ?? 0,
  });
}

export function channelWatermarkKey(params: {
  hostId: string;
  hostPublicKey: string;
  deviceId: string;
  clientPublicKey: string;
  keyEpoch: number;
}): string {
  return `${params.hostId}:${params.hostPublicKey}:${params.deviceId}:${params.clientPublicKey}:${params.keyEpoch}`;
}

export async function assertUsableX25519PublicKey(localPrivateKeyPkcs8: string, peerPublicKey: string): Promise<void> {
  let peerPubBytes: Uint8Array;
  try {
    peerPubBytes = fromBase64Url(peerPublicKey);
  } catch {
    throw new E2eeSecurityError('invalid_channel_key');
  }
  if (peerPubBytes.byteLength !== 32) {
    throw new E2eeSecurityError('invalid_channel_key');
  }
  try {
    const localPriv = await subtle().importKey('pkcs8', toArrayBuffer(fromBase64Url(localPrivateKeyPkcs8)), { name: 'X25519' }, false, ['deriveBits']);
    const peerPub = await subtle().importKey('raw', toArrayBuffer(peerPubBytes), { name: 'X25519' }, false, []);
    await subtle().deriveBits({ name: 'X25519', public: peerPub }, localPriv, 256);
  } catch {
    throw new E2eeSecurityError('invalid_channel_key');
  }
}
