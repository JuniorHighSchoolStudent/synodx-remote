import { generateX25519KeyPair, type ExportedX25519KeyPair } from '@synodx/protocol';
import type { ConnectionProfile } from './transport.js';

export type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

export interface ChannelWatermarks {
  sendSeq: number;
  lastRecvSeq: number;
}

const STORAGE_KEY = 'synodx_remote_profile_v1';
const DEVICE_KEYPAIR_STORAGE_KEY = 'synodx_remote_device_keypair_v1';
const CHANNEL_SEQ_PREFIX = 'synodx_remote_seq_v1:';

export function getDefaultStorage(): StorageLike | null {
  return typeof window !== 'undefined' && window.localStorage ? window.localStorage : null;
}

function resolveStorage(storage?: StorageLike): StorageLike | null {
  return storage ?? getDefaultStorage();
}

function isValidWatermarkValue(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function loadSavedProfile(storage?: StorageLike): ConnectionProfile | null {
  const target = resolveStorage(storage);
  if (!target) return null;
  try {
    const raw = target.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    return parsed as ConnectionProfile;
  } catch {
    return null;
  }
}

export function saveProfile(profile: ConnectionProfile, storage?: StorageLike): void {
  const target = resolveStorage(storage);
  if (!target) return;
  try {
    target.setItem(STORAGE_KEY, JSON.stringify(profile));
  } catch {
    // Ignore storage quota / private-mode failures.
  }
}

export function clearProfile(storage?: StorageLike): void {
  const target = resolveStorage(storage);
  if (!target) return;
  try {
    target.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage failures.
  }
}

function parseDeviceKeyPair(raw: string | null): ExportedX25519KeyPair | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown> | null;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const publicKey = parsed.publicKey;
    const privateKeyPkcs8 = parsed.privateKeyPkcs8;
    if (typeof publicKey !== 'string' || publicKey.length === 0) return null;
    if (typeof privateKeyPkcs8 !== 'string' || privateKeyPkcs8.length === 0) return null;
    return { publicKey, privateKeyPkcs8 };
  } catch {
    return null;
  }
}

function persistDeviceKeyPair(keys: ExportedX25519KeyPair, storage: StorageLike | null): void {
  if (!storage) return;
  try {
    storage.setItem(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(keys));
  } catch {
    // Ignore storage quota / private-mode failures.
  }
}

export async function loadOrCreateDeviceKeyPair(storage?: StorageLike): Promise<ExportedX25519KeyPair> {
  const target = resolveStorage(storage);
  if (target) {
    try {
      const existing = parseDeviceKeyPair(target.getItem(DEVICE_KEYPAIR_STORAGE_KEY));
      if (existing) return existing;
    } catch {
      // Fall through to regenerate when storage reads fail.
    }
  }
  const created = await generateX25519KeyPair();
  persistDeviceKeyPair(created, target);
  return created;
}

export async function rotateDeviceKeyPair(storage?: StorageLike): Promise<ExportedX25519KeyPair> {
  const target = resolveStorage(storage);
  const created = await generateX25519KeyPair();
  persistDeviceKeyPair(created, target);
  return created;
}

export function channelSeqStorageKey(channelKey: string): string {
  return `${CHANNEL_SEQ_PREFIX}${channelKey}`;
}

export function loadChannelWatermarks(channelKey: string, storage?: StorageLike): ChannelWatermarks {
  const target = resolveStorage(storage);
  const fallback: ChannelWatermarks = { sendSeq: 0, lastRecvSeq: 0 };
  if (!target) return fallback;
  try {
    const raw = target.getItem(channelSeqStorageKey(channelKey));
    if (!raw) return fallback;
    const parsed = JSON.parse(raw) as Record<string, unknown> | null;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return fallback;
    return {
      sendSeq: isValidWatermarkValue(parsed.sendSeq) ? parsed.sendSeq : 0,
      lastRecvSeq: isValidWatermarkValue(parsed.lastRecvSeq) ? parsed.lastRecvSeq : 0,
    };
  } catch {
    return fallback;
  }
}

export function saveChannelWatermarks(
  channelKey: string,
  update: { sendSeq?: number; lastRecvSeq?: number },
  storage?: StorageLike,
): ChannelWatermarks {
  const current = loadChannelWatermarks(channelKey, storage);
  const next: ChannelWatermarks = {
    sendSeq: isValidWatermarkValue(update.sendSeq) ? Math.max(current.sendSeq, update.sendSeq) : current.sendSeq,
    lastRecvSeq: isValidWatermarkValue(update.lastRecvSeq) ? Math.max(current.lastRecvSeq, update.lastRecvSeq) : current.lastRecvSeq,
  };
  const target = resolveStorage(storage);
  if (target) {
    try {
      target.setItem(channelSeqStorageKey(channelKey), JSON.stringify(next));
    } catch {
      // Ignore storage quota / private-mode failures.
    }
  }
  return next;
}

export function reserveNextClientSendSeq(channelKey: string, storage?: StorageLike): number {
  const current = loadChannelWatermarks(channelKey, storage);
  const next = current.sendSeq + 1;
  saveChannelWatermarks(channelKey, { sendSeq: next, lastRecvSeq: current.lastRecvSeq }, storage);
  return next;
}

export async function createDefaultProfile(storage?: StorageLike): Promise<ConnectionProfile> {
  const keys = await loadOrCreateDeviceKeyPair(storage);
  const loc = typeof window !== 'undefined' && window.location ? window.location : null;
  const proto = loc?.protocol === 'https:' ? 'wss:' : 'ws:';
  const host = loc?.host ?? 'localhost';
  const origin = loc?.origin ?? 'http://localhost';
  return {
    mode: 'relay_e2ee',
    hostId: 'pc-home',
    deviceId: '',
    relayWsUrl: `${proto}//${host}/synodx-relay/ws`,
    relayTicket: '',
    hostPublicKey: '',
    clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
    clientPublicKey: keys.publicKey,
    keyEpoch: 1,
    directBaseUrl: origin,
    directToken: '',
  };
}

export function reconcileProfileWithDeviceKeys(
  profile: ConnectionProfile,
  deviceKeys: ExportedX25519KeyPair,
): ConnectionProfile {
  if (!profile.clientPrivateKeyPkcs8) {
    return {
      ...profile,
      clientPrivateKeyPkcs8: deviceKeys.privateKeyPkcs8,
      clientPublicKey: deviceKeys.publicKey,
    };
  }
  if (!profile.clientPublicKey) {
    if (profile.clientPrivateKeyPkcs8 === deviceKeys.privateKeyPkcs8) {
      return { ...profile, clientPublicKey: deviceKeys.publicKey };
    }
    // Legacy pre-S2 ephemeral private key: keep the profile valid as-is.
    return profile;
  }
  if (profile.clientPrivateKeyPkcs8 === deviceKeys.privateKeyPkcs8 && profile.clientPublicKey !== deviceKeys.publicKey) {
    return { ...profile, clientPublicKey: deviceKeys.publicKey };
  }
  return profile;
}

export function bindProfileToDeviceKeys(
  profile: ConnectionProfile,
  deviceKeys: ExportedX25519KeyPair,
): ConnectionProfile {
  return {
    ...profile,
    clientPrivateKeyPkcs8: deviceKeys.privateKeyPkcs8,
    clientPublicKey: deviceKeys.publicKey,
  };
}
