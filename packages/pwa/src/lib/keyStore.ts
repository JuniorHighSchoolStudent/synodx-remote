import { generateX25519KeyPair, type ExportedX25519KeyPair } from '@synodx/protocol';
import { clearHostProfileBookLocked } from './hostProfiles.js';
import type { ConnectionProfile, LockManagerLike } from './transport.js';

export type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

export interface ChannelWatermarks {
  sendSeq: number;
  lastRecvSeq: number;
}

export class WatermarkStorageError extends Error {
  readonly code = 'watermark_storage_error';

  constructor(message: string) {
    super(message);
    this.name = 'WatermarkStorageError';
  }
}

export class DeviceIdentityStorageError extends Error {
  readonly code = 'device_identity_storage_error';

  constructor(message = 'device_identity_storage_error') {
    super(message);
    this.name = 'DeviceIdentityStorageError';
  }
}

const STORAGE_KEY = 'synodx_remote_profile_v1';
export const DEVICE_KEYPAIR_STORAGE_KEY = 'synodx_remote_device_keypair_v1';
const CHANNEL_SEQ_PREFIX = 'synodx_remote_seq_v1:';
const DEVICE_IDENTITY_LOCK_NAME = 'synodx-remote-device-identity';
const inProcessIdentityLocks = new Map<unknown, Promise<void>>();

export function getDefaultStorage(): StorageLike | null {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return window.localStorage;
    }
  } catch {
    // Storage access denied (e.g. SecurityError in restricted browser context)
  }
  return null;
}

function resolveStorage(storage?: StorageLike | null): StorageLike | null {
  return storage ?? getDefaultStorage();
}

function isValidWatermarkValue(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function loadSavedProfile(storage?: StorageLike): ConnectionProfile | null {
  try {
    const target = resolveStorage(storage);
    if (!target) return null;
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
  try {
    resolveStorage(storage)?.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage failures.
  }
}

function readStoredDeviceKeyPair(target: StorageLike): ExportedX25519KeyPair | null {
  let raw: string | null;
  try {
    raw = target.getItem(DEVICE_KEYPAIR_STORAGE_KEY);
  } catch {
    throw new DeviceIdentityStorageError('device_identity_read_failed');
  }
  if (raw === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new DeviceIdentityStorageError('device_identity_corrupt');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new DeviceIdentityStorageError('device_identity_corrupt');
  }
  const record = parsed as Record<string, unknown>;
  const publicKey = record.publicKey;
  const privateKeyPkcs8 = record.privateKeyPkcs8;
  if (typeof publicKey !== 'string' || publicKey.length === 0) {
    throw new DeviceIdentityStorageError('device_identity_corrupt');
  }
  if (typeof privateKeyPkcs8 !== 'string' || privateKeyPkcs8.length === 0) {
    throw new DeviceIdentityStorageError('device_identity_corrupt');
  }
  return { publicKey, privateKeyPkcs8 };
}

function persistDeviceKeyPair(
  keys: ExportedX25519KeyPair,
  storage: StorageLike | null,
  pendingHostBookClear = false,
): void {
  if (!storage) {
    throw new DeviceIdentityStorageError('device_identity_storage_unavailable');
  }
  const record = pendingHostBookClear ? { ...keys, pendingHostBookClear: true as const } : keys;
  try {
    storage.setItem(DEVICE_KEYPAIR_STORAGE_KEY, JSON.stringify(record));
  } catch {
    throw new DeviceIdentityStorageError('device_identity_write_failed');
  }
}

function readRawDeviceKeyRecord(target: StorageLike): Record<string, unknown> | null {
  let raw: string | null;
  try {
    raw = target.getItem(DEVICE_KEYPAIR_STORAGE_KEY);
  } catch {
    return null;
  }
  if (raw === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  return parsed as Record<string, unknown>;
}

export function readPersistedDeviceKeyPair(storage?: StorageLike): ExportedX25519KeyPair | null {
  const target = resolveStorage(storage);
  if (!target) return null;
  try {
    return readStoredDeviceKeyPair(target);
  } catch {
    return null;
  }
}

export function isHostBookClearPending(storage?: StorageLike): boolean {
  const target = resolveStorage(storage);
  if (!target) return false;
  let raw: string | null;
  try {
    raw = target.getItem(DEVICE_KEYPAIR_STORAGE_KEY);
  } catch {
    // Fail closed: unreadable identity state cannot prove the host book is clean.
    return true;
  }
  if (raw === null) return false;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return true;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return true;
  return (parsed as Record<string, unknown>).pendingHostBookClear === true;
}

export async function markHostBookClearComplete(
  expectedPublicKey: string,
  storage?: StorageLike,
  locks?: LockManagerLike,
): Promise<boolean> {
  const target = resolveStorage(storage);
  return withIdentityLock(target, locks, async () => {
    if (!target) return false;
    const record = readRawDeviceKeyRecord(target);
    if (!record) return false;
    const persisted = readPersistedDeviceKeyPair(target);
    if (!persisted || persisted.publicKey !== expectedPublicKey) return false;
    if (record.pendingHostBookClear === true) {
      persistDeviceKeyPair(
        { publicKey: persisted.publicKey, privateKeyPkcs8: persisted.privateKeyPkcs8 },
        target,
      );
    }
    return true;
  });
}

async function withIdentityLock<T>(
  target: StorageLike | null,
  locks: LockManagerLike | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  const injected = locks ?? (globalThis as unknown as { navigator?: { locks?: LockManagerLike } }).navigator?.locks;
  if (injected && typeof injected.request === 'function') {
    return injected.request(DEVICE_IDENTITY_LOCK_NAME, fn);
  }
  const key = target ?? globalThis;
  const previous = inProcessIdentityLocks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const tail = previous.then(() => current);
  inProcessIdentityLocks.set(key, tail);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (inProcessIdentityLocks.get(key) === tail) inProcessIdentityLocks.delete(key);
  }
}

export async function loadOrCreateDeviceKeyPair(
  storage?: StorageLike,
  locks?: LockManagerLike,
): Promise<ExportedX25519KeyPair> {
  const target = resolveStorage(storage);
  return withIdentityLock(target, locks, async () => {
    if (target) {
      // Re-read inside the identity lock: a concurrent caller may have already persisted the keypair.
      const existing = readStoredDeviceKeyPair(target);
      if (existing) return existing;
    }
    const created = await generateX25519KeyPair();
    persistDeviceKeyPair(created, target);
    return created;
  });
}

export async function resetDeviceKeyPair(
  storage?: StorageLike,
  locks?: LockManagerLike,
  options: { pendingHostBookClear?: boolean } = {},
): Promise<ExportedX25519KeyPair> {
  const target = resolveStorage(storage);
  return withIdentityLock(target, locks, async () => {
    const created = await generateX25519KeyPair();
    persistDeviceKeyPair(created, target, options.pendingHostBookClear === true);
    return created;
  });
}

export async function rotateDeviceKeyPair(
  storage?: StorageLike,
  locks?: LockManagerLike,
): Promise<ExportedX25519KeyPair> {
  return resetDeviceKeyPair(storage, locks);
}

export async function executeResetDeviceKeys(
  options: { storage?: StorageLike; locks?: LockManagerLike } = {},
): Promise<{ nextKeys: ExportedX25519KeyPair; nextDraft: ConnectionProfile }> {
  const keys = await resetDeviceKeyPair(options.storage, options.locks, { pendingHostBookClear: true });
  await clearHostProfileBookLocked({
    storage: options.storage,
    locks: options.locks,
    shouldCommit: () => readPersistedDeviceKeyPair(options.storage)?.publicKey === keys.publicKey
      && isHostBookClearPending(options.storage),
  });
  const completed = await markHostBookClearComplete(keys.publicKey, options.storage, options.locks);
  if (!completed) throw new DeviceIdentityStorageError('device_identity_superseded');
  return { nextKeys: keys, nextDraft: buildDefaultProfileForKeys(keys) };
}

export function channelSeqStorageKey(channelKey: string): string {
  return `${CHANNEL_SEQ_PREFIX}${channelKey}`;
}

export function loadChannelWatermarks(channelKey: string, storage?: StorageLike | null): ChannelWatermarks {
  const target = resolveStorage(storage);
  if (!target) return { sendSeq: 0, lastRecvSeq: 0 };
  const key = channelSeqStorageKey(channelKey);
  let raw: string | null;
  try {
    raw = target.getItem(key);
  } catch {
    throw new WatermarkStorageError('watermark_read_failed');
  }
  if (raw === null) return { sendSeq: 0, lastRecvSeq: 0 };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new WatermarkStorageError('watermark_corrupt');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new WatermarkStorageError('watermark_corrupt');
  }
  const record = parsed as Record<string, unknown>;
  if (!isValidWatermarkValue(record.sendSeq) || !isValidWatermarkValue(record.lastRecvSeq)) {
    throw new WatermarkStorageError('watermark_corrupt');
  }
  return { sendSeq: record.sendSeq, lastRecvSeq: record.lastRecvSeq };
}

export function saveChannelWatermarks(
  channelKey: string,
  update: { sendSeq?: number; lastRecvSeq?: number },
  storage?: StorageLike | null,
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
      throw new WatermarkStorageError('watermark_write_failed');
    }
  }
  return next;
}

export function reserveNextClientSendSeq(channelKey: string, storage?: StorageLike | null): number {
  const current = loadChannelWatermarks(channelKey, storage);
  const next = current.sendSeq + 1;
  saveChannelWatermarks(channelKey, { sendSeq: next, lastRecvSeq: current.lastRecvSeq }, storage);
  return next;
}

export function buildDefaultProfileForKeys(keys: ExportedX25519KeyPair): ConnectionProfile {
  const loc = typeof window !== 'undefined' && window.location ? window.location : null;
  const proto = loc?.protocol === 'https:' ? 'wss:' : 'ws:';
  const host = loc?.host ?? 'localhost';
  const origin = loc?.origin ?? 'http://127.0.0.1:8765';
  return {
    mode: 'relay_e2ee',
    hostId: 'pc-home',
    deviceId: '',
    keyEpoch: 1,
    relayWsUrl: `${proto}//${host}/synodx-relay/ws`,
    relayTicket: '',
    hostPublicKey: '',
    clientPrivateKeyPkcs8: keys.privateKeyPkcs8,
    clientPublicKey: keys.publicKey,
    directBaseUrl: origin,
    directToken: '',
  };
}

export async function createDefaultProfile(storage?: StorageLike): Promise<ConnectionProfile> {
  const keys = await loadOrCreateDeviceKeyPair(storage);
  return buildDefaultProfileForKeys(keys);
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

export function prepareProfileForSave(
  draft: ConnectionProfile,
  deviceKeys: ExportedX25519KeyPair | null,
): ConnectionProfile {
  if (draft.mode !== 'relay_e2ee' || !deviceKeys) return { ...draft };
  if (!draft.clientPrivateKeyPkcs8 || draft.clientPrivateKeyPkcs8 === deviceKeys.privateKeyPkcs8) {
    return bindProfileToDeviceKeys(draft, deviceKeys);
  }
  // Non-empty legacy pre-S2 relay private key: preserve it until explicit pairing import or key reset.
  return { ...draft };
}
