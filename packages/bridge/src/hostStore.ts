import {
  closeSync,
  existsSync,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from 'node:fs';
import { randomBytes, randomUUID } from 'node:crypto';
import path from 'node:path';
import {
  assertUsableX25519PublicKey,
  channelWatermarkKey,
  fromBase64Url,
  generateX25519KeyPair,
  normalizeAllowedProjects,
  type DeviceRole,
  type ExportedX25519KeyPair,
  type RevokeChannelReason,
} from '@synodx/protocol';

const DEVICE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const VALID_ROLES = new Set<DeviceRole>(['viewer', 'operator', 'owner']);
const VALID_REVOKE_REASONS = new Set<RevokeChannelReason>(['channel_revoked', 'key_rotation_required']);

let bridgeStateReadHook: (() => void) | undefined;

/** Optional deterministic test hook invoked after closing a state fd read. */
export function setBridgeStateReadHook(hook?: () => void): void {
  bridgeStateReadHook = hook;
}

export interface PairedRemoteDevice {
  deviceId: string;
  deviceToken: string;
  clientPublicKey: string;
  role: DeviceRole;
  keyEpoch: number;
  revoked: boolean;
  pairedAt: number;
  allowedProjects?: string[];
}

export type PairedDeviceRecord = PairedRemoteDevice;

export interface PendingChannelReset {
  reason: RevokeChannelReason;
  upToKeyEpoch: number;
  resetId: string;
  createdAt: number;
}

export interface HostBridgeState {
  schema: 'synodx-bridge-state/1';
  hostId: string;
  hostKeyPair: ExportedX25519KeyPair;
  hostKeyEpoch?: number;
  devices: Record<string, PairedRemoteDevice>;
  revision?: number;
  pendingChannelResets?: Record<string, PendingChannelReset>;
  pendingWebPushPurges?: Record<string, number>;
}

export interface StateLockOptions {
  timeoutMs?: number;
  staleLockMs?: number;
  retryMs?: number;
  isProcessAlive?: (pid: number) => boolean;
  onBeforeRecovery?: () => Promise<void> | void;
}

export interface HostBridgeStoreOpenOptions {
  explicitHostId?: string;
  fallbackHostId?: string;
  lockOptions?: StateLockOptions;
}

export interface PairContext {
  isNewHost: boolean;
  hostId: string;
  hostPublicKey: string;
  hostPrivateKeyPkcs8: string;
  hostKeyEpoch?: number;
  nextKeyEpoch: number;
  revision: number;
}

export interface RegisterDeviceParams {
  deviceId: string;
  deviceToken: string;
  clientPublicKey: string;
  role: DeviceRole;
  allowedProjects?: string[];
}

export interface CommitPairedDeviceParams {
  ctx: PairContext;
  deviceId: string;
  deviceToken: string;
  clientPublicKey: string;
  role: DeviceRole;
  expectedKeyEpoch: number;
  allowedProjects?: string[];
  lockOptions?: StateLockOptions;
}

export interface HostRotationDraft {
  prevState: HostBridgeState;
  nextState: HostBridgeState;
  previousHostKeyPair: ExportedX25519KeyPair;
  rotatedDevices: PairedRemoteDevice[];
  revokedDevices: PairedRemoteDevice[];
}

export interface RotateHostKeyOptions {
  revokeAllDevices?: boolean;
  nextHostKeyPair?: ExportedX25519KeyPair;
  beforeCommit?: (draft: HostRotationDraft) => Promise<void> | void;
  lockOptions?: StateLockOptions;
}

export interface RotateHostKeyResult {
  hostId: string;
  previousHostKeyPair: ExportedX25519KeyPair;
  previousHostKeyEpoch: number;
  hostKeyPair: ExportedX25519KeyPair;
  hostKeyEpoch: number;
  revision: number;
  revokedAll: boolean;
  rotatedDevices: PairedRemoteDevice[];
  revokedDevices: PairedRemoteDevice[];
  pendingChannelResets: Record<string, PendingChannelReset>;
  pendingWebPushPurges: Record<string, number>;
}

export interface DeviceRotationDraft {
  prevState: HostBridgeState;
  nextState: HostBridgeState;
  prevDevice: PairedRemoteDevice;
  nextDevice: PairedRemoteDevice;
  mode: 'epoch_advance' | 'client_key_replace';
}

export interface RotateDeviceKeyOptions {
  clientPublicKey?: string;
  deviceToken?: string;
  beforeCommit?: (draft: DeviceRotationDraft) => Promise<void> | void;
  lockOptions?: StateLockOptions;
}

export interface RotateDeviceKeyResult {
  hostId: string;
  mode: 'epoch_advance' | 'client_key_replace';
  device: PairedRemoteDevice;
  previousKeyEpoch: number;
  hostKeyEpoch: number;
  revision: number;
  pendingReset: PendingChannelReset;
}

export interface UpdateDeviceAccessParams {
  role?: DeviceRole;
  allowedProjects?: string[];
  clearAllowedProjects?: boolean;
  deviceToken?: string;
}

export interface UpdateDeviceAccessResult {
  device: PairedRemoteDevice;
  revision: number;
  changed: boolean;
}

export type ClearChannelResetMatcher =
  | string
  | number
  | { resetId?: string; supersededByKeyEpoch?: number };

export interface ChannelWatermark {
  sendSeq: number;
  lastRecvSeq: number;
}

interface BridgeSeqState {
  schema: 'synodx-bridge-seq/1';
  channels: Record<string, ChannelWatermark>;
}

interface ResolvedLockOptions {
  timeoutMs: number;
  staleLockMs: number;
  retryMs: number;
  isProcessAlive: (pid: number) => boolean;
}

interface LockInspection {
  exists: boolean;
  parsed: Record<string, unknown> | null;
  age: number;
  isStale: boolean;
}

export type StateTransitionResult = { ok: true } | { ok: false; reason: string };

export type AuthoritativeHostStateResult =
  | { ok: true; state: HostBridgeState }
  | {
      ok: false;
      reason: 'missing' | 'corrupt' | 'unreadable' | 'host_mismatch' | 'invalid_transition';
      detail?: string;
    };

export interface AuthoritativeHostStateMonitorOptions {
  stateFilePath: string;
  expectedHostId: string;
  initialState?: HostBridgeState;
  initialHostPublicKey?: string;
}

export function checkedIncrement(value: number, errorCode = 'state_counter_overflow'): number {
  if (!Number.isSafeInteger(value) || value < 0 || value >= Number.MAX_SAFE_INTEGER - 1) {
    throw new Error(errorCode);
  }
  return value + 1;
}

export function effectiveHostKeyEpoch(state: Pick<HostBridgeState, 'hostKeyEpoch'>): number {
  return state.hostKeyEpoch ?? 1;
}

export function effectiveRevision(state: Pick<HostBridgeState, 'revision'>): number {
  return state.revision ?? 0;
}

function isBoundedSafeInt(value: number, min: number): boolean {
  return Number.isSafeInteger(value) && value >= min && value < Number.MAX_SAFE_INTEGER;
}

function cloneDevice(device: PairedRemoteDevice): PairedRemoteDevice {
  return {
    ...device,
    ...(device.allowedProjects !== undefined ? { allowedProjects: [...device.allowedProjects] } : {}),
  };
}

export function cloneBridgeState(state: HostBridgeState): HostBridgeState {
  const devices: Record<string, PairedRemoteDevice> = {};
  for (const [k, v] of Object.entries(state.devices)) devices[k] = cloneDevice(v);
  const pendingChannelResets: Record<string, PendingChannelReset> = {};
  if (state.pendingChannelResets) {
    for (const [k, v] of Object.entries(state.pendingChannelResets)) pendingChannelResets[k] = { ...v };
  }
  const pendingWebPushPurges: Record<string, number> = {};
  if (state.pendingWebPushPurges) {
    for (const [k, v] of Object.entries(state.pendingWebPushPurges)) pendingWebPushPurges[k] = v;
  }
  return {
    schema: 'synodx-bridge-state/1',
    hostId: state.hostId,
    hostKeyPair: { ...state.hostKeyPair },
    ...(state.hostKeyEpoch !== undefined ? { hostKeyEpoch: state.hostKeyEpoch } : {}),
    devices,
    ...(state.revision !== undefined ? { revision: state.revision } : {}),
    ...(Object.keys(pendingChannelResets).length > 0 ? { pendingChannelResets } : {}),
    ...(Object.keys(pendingWebPushPurges).length > 0 ? { pendingWebPushPurges } : {}),
  };
}

function defaultIsProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException)?.code !== 'ESRCH';
  }
}

function resolveLockOptions(opts?: StateLockOptions): ResolvedLockOptions {
  return {
    timeoutMs: opts?.timeoutMs ?? 3000,
    staleLockMs: opts?.staleLockMs ?? 10000,
    retryMs: opts?.retryMs ?? 15,
    isProcessAlive: opts?.isProcessAlive ?? defaultIsProcessAlive,
  };
}

function sleepAsync(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function sleepSync(ms: number): void {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function safeUnlink(filePath: string): void {
  try {
    unlinkSync(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err;
  }
}

function inspectLockFile(
  lockPath: string,
  staleLockMs: number,
  isProcessAlive: (pid: number) => boolean,
): LockInspection {
  let text: string;
  try {
    text = readFileSync(lockPath, 'utf-8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
      return { exists: false, parsed: null, age: 0, isStale: false };
    }
    throw err;
  }
  let parsed: Record<string, unknown> | null = null;
  try {
    const json: unknown = JSON.parse(text);
    if (json && typeof json === 'object' && !Array.isArray(json)) {
      parsed = json as Record<string, unknown>;
    }
  } catch {
    parsed = null;
  }
  let age: number;
  if (parsed && typeof parsed.createdAt === 'number') {
    age = Date.now() - parsed.createdAt;
  } else {
    try {
      age = Date.now() - statSync(lockPath).mtimeMs;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') {
        return { exists: false, parsed: null, age: 0, isStale: false };
      }
      throw err;
    }
  }
  const hasPid = parsed !== null && typeof parsed.pid === 'number';
  const alive = hasPid ? isProcessAlive(parsed!.pid as number) : false;
  return { exists: true, parsed, age, isStale: age >= staleLockMs && (!hasPid || !alive) };
}

function tryCreateLockFile(lockPath: string, owner: string): boolean {
  let fd: number;
  try {
    fd = openSync(lockPath, 'wx', 0o600);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'EEXIST') return false;
    throw err;
  }
  try {
    writeSync(fd, JSON.stringify({ owner, pid: process.pid, createdAt: Date.now() }));
  } finally {
    closeSync(fd);
  }
  return true;
}

function makeAssertLockOwned(lockPath: string, owner: string): () => void {
  return () => {
    let parsed: Record<string, unknown> | null = null;
    try {
      const json: unknown = JSON.parse(readFileSync(lockPath, 'utf-8'));
      if (json && typeof json === 'object' && !Array.isArray(json)) parsed = json as Record<string, unknown>;
    } catch {
      parsed = null;
    }
    if (!parsed || parsed.owner !== owner) throw new Error('state_lock_lost');
  };
}

function releaseOwnedLock(lockPath: string, owner: string): void {
  try {
    const json = JSON.parse(readFileSync(lockPath, 'utf-8')) as Record<string, unknown>;
    if (json && typeof json === 'object' && json.owner === owner) safeUnlink(lockPath);
  } catch {
    // Lock absent or unreadable: never delete another holder's lock.
  }
}

async function acquireRecoverMetaLockAsync(
  recoverPath: string,
  deadline: number,
  retryMs: number,
): Promise<void> {
  while (true) {
    try {
      const fd = openSync(recoverPath, 'wx', 0o600);
      closeSync(fd);
      return;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EEXIST') throw err;
      if (Date.now() >= deadline) {
        throw new Error(
          `state_recovery_lock_stuck: remove ${recoverPath} after verifying no bridge process is running`,
        );
      }
      await sleepAsync(retryMs);
    }
  }
}

function acquireRecoverMetaLockSync(recoverPath: string, deadline: number, retryMs: number): void {
  while (true) {
    try {
      const fd = openSync(recoverPath, 'wx', 0o600);
      closeSync(fd);
      return;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'EEXIST') throw err;
      if (Date.now() >= deadline) {
        throw new Error(
          `state_recovery_lock_stuck: remove ${recoverPath} after verifying no bridge process is running`,
        );
      }
      sleepSync(retryMs);
    }
  }
}

function recoverUnderMetaLock(lockPath: string, resolved: ResolvedLockOptions): void {
  const recoverPath = `${lockPath}.recover`;
  try {
    const rechecked = inspectLockFile(lockPath, resolved.staleLockMs, resolved.isProcessAlive);
    if (rechecked.exists && rechecked.isStale) safeUnlink(lockPath);
  } finally {
    safeUnlink(recoverPath);
  }
}

/** ABA-free, ownership-safe advisory lock shared by all bridge state writers. */
export async function withStateLock<T>(
  lockPath: string,
  fn: (assertLockOwned: () => void) => Promise<T> | T,
  opts?: StateLockOptions,
): Promise<T> {
  const resolved = resolveLockOptions(opts);
  const owner = `${process.pid}:${randomBytes(8).toString('hex')}`;
  const deadline = Date.now() + resolved.timeoutMs;
  while (!tryCreateLockFile(lockPath, owner)) {
    const inspected = inspectLockFile(lockPath, resolved.staleLockMs, resolved.isProcessAlive);
    if (!inspected.exists) continue;
    if (inspected.isStale) {
      await opts?.onBeforeRecovery?.();
      await acquireRecoverMetaLockAsync(`${lockPath}.recover`, deadline, resolved.retryMs);
      recoverUnderMetaLock(lockPath, resolved);
      continue;
    }
    if (Date.now() >= deadline) throw new Error('state_lock_timeout');
    await sleepAsync(resolved.retryMs);
  }
  let result: T | Promise<T>;
  try {
    result = fn(makeAssertLockOwned(lockPath, owner));
  } catch (err) {
    releaseOwnedLock(lockPath, owner);
    throw err;
  }
  if (result && typeof (result as Promise<T>).then === 'function') {
    try {
      return await result;
    } finally {
      releaseOwnedLock(lockPath, owner);
    }
  }
  releaseOwnedLock(lockPath, owner);
  return result as T;
}

function withStateLockSync<T>(
  lockPath: string,
  fn: (assertLockOwned: () => void) => T,
  opts?: StateLockOptions,
): T {
  const resolved = resolveLockOptions(opts);
  const owner = `${process.pid}:${randomBytes(8).toString('hex')}`;
  const deadline = Date.now() + resolved.timeoutMs;
  while (!tryCreateLockFile(lockPath, owner)) {
    const inspected = inspectLockFile(lockPath, resolved.staleLockMs, resolved.isProcessAlive);
    if (!inspected.exists) continue;
    if (inspected.isStale) {
      void opts?.onBeforeRecovery?.();
      acquireRecoverMetaLockSync(`${lockPath}.recover`, deadline, resolved.retryMs);
      recoverUnderMetaLock(lockPath, resolved);
      continue;
    }
    if (Date.now() >= deadline) throw new Error('state_lock_timeout');
    sleepSync(resolved.retryMs);
  }
  try {
    return fn(makeAssertLockOwned(lockPath, owner));
  } finally {
    releaseOwnedLock(lockPath, owner);
  }
}

export function statSig(filePath: string): string | null {
  try {
    const st = statSync(filePath);
    return `${st.ino}:${st.ctimeMs}:${st.mtimeMs}:${st.size}`;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null;
    throw err;
  }
}

function normalizeHostId(value?: string): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function decodeKeyMaterial(value: unknown, exactBytes?: number): void {
  if (typeof value !== 'string' || value.length === 0 || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('state_corrupt');
  }
  let bytes: Uint8Array;
  try {
    bytes = fromBase64Url(value);
  } catch {
    throw new Error('state_corrupt');
  }
  if (exactBytes === undefined ? bytes.byteLength < 32 : bytes.byteLength !== exactBytes) {
    throw new Error('state_corrupt');
  }
}

function parseDeviceEntry(key: string, value: unknown): PairedRemoteDevice {
  if (!isPlainRecord(value)) throw new Error('state_corrupt');
  if (
    typeof value.deviceId !== 'string' ||
    value.deviceId !== key ||
    !DEVICE_ID_RE.test(value.deviceId) ||
    !VALID_ROLES.has(value.role as DeviceRole) ||
    typeof value.deviceToken !== 'string' ||
    value.deviceToken.length === 0 ||
    typeof value.clientPublicKey !== 'string' ||
    typeof value.keyEpoch !== 'number' ||
    !isBoundedSafeInt(value.keyEpoch, 1) ||
    typeof value.revoked !== 'boolean' ||
    typeof value.pairedAt !== 'number' ||
    !Number.isFinite(value.pairedAt) ||
    value.pairedAt < 0
  ) {
    throw new Error('state_corrupt');
  }
  decodeKeyMaterial(value.clientPublicKey, 32);
  let allowedProjects: string[] | undefined;
  if (value.allowedProjects !== undefined) {
    try {
      allowedProjects = normalizeAllowedProjects(value.allowedProjects);
    } catch {
      throw new Error('state_corrupt');
    }
  }
  return {
    deviceId: value.deviceId,
    deviceToken: value.deviceToken,
    clientPublicKey: value.clientPublicKey,
    role: value.role as DeviceRole,
    keyEpoch: value.keyEpoch,
    revoked: value.revoked,
    pairedAt: value.pairedAt,
    ...(allowedProjects !== undefined ? { allowedProjects } : {}),
  };
}

function parsePendingChannelResets(raw: unknown): Record<string, PendingChannelReset> | undefined {
  if (raw === undefined) return undefined;
  if (!isPlainRecord(raw)) throw new Error('state_corrupt');
  const resets: Record<string, PendingChannelReset> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (!DEVICE_ID_RE.test(key) || !isPlainRecord(value)) throw new Error('state_corrupt');
    if (
      !VALID_REVOKE_REASONS.has(value.reason as RevokeChannelReason) ||
      typeof value.upToKeyEpoch !== 'number' ||
      !isBoundedSafeInt(value.upToKeyEpoch, 1) ||
      typeof value.resetId !== 'string' ||
      value.resetId.trim().length === 0 ||
      typeof value.createdAt !== 'number' ||
      !Number.isFinite(value.createdAt) ||
      value.createdAt < 0
    ) {
      throw new Error('state_corrupt');
    }
    resets[key] = {
      reason: value.reason as RevokeChannelReason,
      upToKeyEpoch: value.upToKeyEpoch,
      resetId: value.resetId,
      createdAt: value.createdAt,
    };
  }
  return Object.keys(resets).length > 0 ? resets : undefined;
}

function parsePendingWebPushPurges(raw: unknown): Record<string, number> | undefined {
  if (raw === undefined) return undefined;
  if (!isPlainRecord(raw)) throw new Error('state_corrupt');
  const purges: Record<string, number> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (!DEVICE_ID_RE.test(key) || typeof value !== 'number' || !isBoundedSafeInt(value, 1)) {
      throw new Error('state_corrupt');
    }
    purges[key] = value;
  }
  return Object.keys(purges).length > 0 ? purges : undefined;
}

export function validateBridgeState(raw: unknown): HostBridgeState {
  if (!isPlainRecord(raw) || raw.schema !== 'synodx-bridge-state/1') throw new Error('state_corrupt');
  if (typeof raw.hostId !== 'string' || raw.hostId.length === 0) throw new Error('state_corrupt');
  if (!isPlainRecord(raw.hostKeyPair)) throw new Error('state_corrupt');
  decodeKeyMaterial(raw.hostKeyPair.publicKey, 32);
  decodeKeyMaterial(raw.hostKeyPair.privateKeyPkcs8);
  let hostKeyEpoch = 1;
  if (raw.hostKeyEpoch !== undefined) {
    if (typeof raw.hostKeyEpoch !== 'number' || !isBoundedSafeInt(raw.hostKeyEpoch, 1)) {
      throw new Error('state_corrupt');
    }
    hostKeyEpoch = raw.hostKeyEpoch;
  }
  if (!isPlainRecord(raw.devices)) throw new Error('state_corrupt');
  let revision = 0;
  if (raw.revision !== undefined) {
    if (typeof raw.revision !== 'number' || !isBoundedSafeInt(raw.revision, 0)) {
      throw new Error('state_corrupt');
    }
    revision = raw.revision;
  }
  const devices: Record<string, PairedRemoteDevice> = {};
  for (const [key, value] of Object.entries(raw.devices)) {
    devices[key] = parseDeviceEntry(key, value);
  }
  const pendingChannelResets = parsePendingChannelResets(raw.pendingChannelResets);
  const pendingWebPushPurges = parsePendingWebPushPurges(raw.pendingWebPushPurges);
  return {
    schema: 'synodx-bridge-state/1',
    hostId: raw.hostId,
    hostKeyPair: {
      publicKey: raw.hostKeyPair.publicKey as string,
      privateKeyPkcs8: raw.hostKeyPair.privateKeyPkcs8 as string,
    },
    hostKeyEpoch,
    devices,
    revision,
    ...(pendingChannelResets ? { pendingChannelResets } : {}),
    ...(pendingWebPushPurges ? { pendingWebPushPurges } : {}),
  };
}

function sameStringArray(a?: readonly string[], b?: readonly string[]): boolean {
  if (a === undefined && b === undefined) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function samePendingResets(
  a?: Record<string, PendingChannelReset>,
  b?: Record<string, PendingChannelReset>,
): boolean {
  const keysA = Object.keys(a ?? {});
  const keysB = Object.keys(b ?? {});
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    const va = a?.[k];
    const vb = b?.[k];
    if (!va || !vb) return false;
    if (
      va.reason !== vb.reason ||
      va.upToKeyEpoch !== vb.upToKeyEpoch ||
      va.resetId !== vb.resetId ||
      va.createdAt !== vb.createdAt
    ) {
      return false;
    }
  }
  return true;
}

function samePendingPurges(a?: Record<string, number>, b?: Record<string, number>): boolean {
  const keysA = Object.keys(a ?? {});
  const keysB = Object.keys(b ?? {});
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (a?.[k] !== b?.[k]) return false;
  }
  return true;
}

function sameDeviceRecord(a: PairedRemoteDevice, b: PairedRemoteDevice): boolean {
  return (
    a.deviceId === b.deviceId &&
    a.deviceToken === b.deviceToken &&
    a.clientPublicKey === b.clientPublicKey &&
    a.role === b.role &&
    a.keyEpoch === b.keyEpoch &&
    a.revoked === b.revoked &&
    a.pairedAt === b.pairedAt &&
    sameStringArray(a.allowedProjects, b.allowedProjects)
  );
}

function areStatesCanonicallyEqual(prev: HostBridgeState, next: HostBridgeState): boolean {
  if (
    prev.hostId !== next.hostId ||
    effectiveHostKeyEpoch(prev) !== effectiveHostKeyEpoch(next) ||
    prev.hostKeyPair.publicKey !== next.hostKeyPair.publicKey ||
    prev.hostKeyPair.privateKeyPkcs8 !== next.hostKeyPair.privateKeyPkcs8
  ) {
    return false;
  }
  const prevKeys = Object.keys(prev.devices);
  const nextKeys = Object.keys(next.devices);
  if (prevKeys.length !== nextKeys.length) return false;
  for (const key of prevKeys) {
    const a = prev.devices[key];
    const b = next.devices[key];
    if (!a || !b || !sameDeviceRecord(a, b)) return false;
  }
  return (
    samePendingResets(prev.pendingChannelResets, next.pendingChannelResets) &&
    samePendingPurges(prev.pendingWebPushPurges, next.pendingWebPushPurges)
  );
}

function checkStateSafeIntegerBounds(state: HostBridgeState): boolean {
  if (!isBoundedSafeInt(effectiveHostKeyEpoch(state), 1)) return false;
  if (!isBoundedSafeInt(effectiveRevision(state), 0)) return false;
  for (const dev of Object.values(state.devices)) {
    if (!isBoundedSafeInt(dev.keyEpoch, 1)) return false;
  }
  for (const reset of Object.values(state.pendingChannelResets ?? {})) {
    if (!isBoundedSafeInt(reset.upToKeyEpoch, 1)) return false;
  }
  for (const epoch of Object.values(state.pendingWebPushPurges ?? {})) {
    if (!isBoundedSafeInt(epoch, 1)) return false;
  }
  return true;
}

/** Enforces all 6 canonical state-transition invariants from S7 plan §2.3. */
export function validateStateTransition(
  prev: HostBridgeState,
  next: HostBridgeState,
): StateTransitionResult {
  if (next.hostId !== prev.hostId) return { ok: false, reason: 'host_id_changed' };
  if (!checkStateSafeIntegerBounds(prev) || !checkStateSafeIntegerBounds(next)) {
    return { ok: false, reason: 'unsafe_integer_bound' };
  }
  const prevHostEpoch = effectiveHostKeyEpoch(prev);
  const nextHostEpoch = effectiveHostKeyEpoch(next);
  const prevRev = effectiveRevision(prev);
  const nextRev = effectiveRevision(next);
  if (nextHostEpoch < prevHostEpoch || nextRev < prevRev) {
    return { ok: false, reason: 'epoch_or_revision_regressed' };
  }
  if (nextRev === prevRev && !areStatesCanonicallyEqual(prev, next)) {
    return { ok: false, reason: 'equal_revision_state_mutated' };
  }
  if (nextHostEpoch === prevHostEpoch) {
    if (
      next.hostKeyPair.publicKey !== prev.hostKeyPair.publicKey ||
      next.hostKeyPair.privateKeyPkcs8 !== prev.hostKeyPair.privateKeyPkcs8
    ) {
      return { ok: false, reason: 'host_key_changed_without_epoch_bump' };
    }
  } else {
    if (next.hostKeyPair.publicKey === prev.hostKeyPair.publicKey) {
      return { ok: false, reason: 'host_rotation_key_unchanged' };
    }
    if (nextRev <= prevRev) return { ok: false, reason: 'host_rotation_revision_unchanged' };
  }
  for (const [deviceId, prevDev] of Object.entries(prev.devices)) {
    const nextDev = next.devices[deviceId];
    if (!nextDev) return { ok: false, reason: 'device_deleted' };
    if (nextDev.keyEpoch < prevDev.keyEpoch) return { ok: false, reason: 'device_epoch_regressed' };
    if (nextHostEpoch > prevHostEpoch && !nextDev.revoked && nextDev.keyEpoch <= prevDev.keyEpoch) {
      return { ok: false, reason: 'host_rotation_active_device_epoch_not_bumped' };
    }
    if (nextDev.keyEpoch === prevDev.keyEpoch) {
      if (nextDev.clientPublicKey !== prevDev.clientPublicKey) {
        return { ok: false, reason: 'device_key_changed_without_epoch_bump' };
      }
      if (prevDev.revoked && !nextDev.revoked) {
        return { ok: false, reason: 'device_unrevoked_without_epoch_bump' };
      }
    }
  }
  return { ok: true };
}

/** Reads state and its stat signature from the exact same open file descriptor. */
export function readBridgeStateWithSig(filePath: string): { state: HostBridgeState; sig: string } | null {
  let fd: number;
  try {
    fd = openSync(filePath, 'r');
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null;
    throw new Error('state_corrupt');
  }
  let result: { state: HostBridgeState; sig: string };
  try {
    const st = fstatSync(fd);
    const sig = `${st.ino}:${st.ctimeMs}:${st.mtimeMs}:${st.size}`;
    const raw = readFileSync(fd, 'utf-8');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new Error('state_corrupt');
    }
    result = { state: validateBridgeState(parsed), sig };
  } finally {
    closeSync(fd);
  }
  bridgeStateReadHook?.();
  return result;
}

/** Single live high-water-mark reader shared across bridge, WebPush, Feishu, and WeCom. */
export class AuthoritativeHostStateMonitor {
  private readonly stateFilePath: string;
  private readonly expectedHostId: string;
  private readonly initialHostPublicKey?: string;
  private highWaterState: HostBridgeState | null;

  constructor(options: AuthoritativeHostStateMonitorOptions) {
    this.stateFilePath = options.stateFilePath;
    this.expectedHostId = options.expectedHostId;
    this.initialHostPublicKey = options.initialHostPublicKey;
    this.highWaterState = options.initialState ? cloneBridgeState(options.initialState) : null;
  }

  get currentHighWaterState(): HostBridgeState | null {
    return this.highWaterState ? cloneBridgeState(this.highWaterState) : null;
  }

  private evaluateValidatedState(state: HostBridgeState): AuthoritativeHostStateResult {
    if (state.hostId !== this.expectedHostId) return { ok: false, reason: 'host_mismatch' };
    if (this.highWaterState === null) {
      if (
        this.initialHostPublicKey &&
        effectiveHostKeyEpoch(state) === 1 &&
        state.hostKeyPair.publicKey !== this.initialHostPublicKey
      ) {
        return { ok: false, reason: 'host_mismatch' };
      }
      const selfCheck = validateStateTransition(state, state);
      if (!selfCheck.ok) return { ok: false, reason: 'invalid_transition', detail: selfCheck.reason };
      this.highWaterState = cloneBridgeState(state);
      return { ok: true, state: cloneBridgeState(state) };
    }
    const transition = validateStateTransition(this.highWaterState, state);
    if (!transition.ok) {
      return { ok: false, reason: 'invalid_transition', detail: transition.reason };
    }
    this.highWaterState = cloneBridgeState(state);
    return { ok: true, state: cloneBridgeState(state) };
  }

  /** Evaluates an externally loaded candidate state against this monitor's single high-water-mark. */
  evaluateCandidate(candidate: HostBridgeState | null): AuthoritativeHostStateResult {
    if (!candidate) return { ok: false, reason: 'missing' };
    let state: HostBridgeState;
    try {
      state = validateBridgeState(candidate);
    } catch {
      return { ok: false, reason: 'corrupt' };
    }
    return this.evaluateValidatedState(state);
  }

  private evaluateParsedState(raw: string): AuthoritativeHostStateResult {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { ok: false, reason: 'corrupt' };
    }
    let state: HostBridgeState;
    try {
      state = validateBridgeState(parsed);
    } catch {
      return { ok: false, reason: 'corrupt' };
    }
    return this.evaluateValidatedState(state);
  }

  readSync(): AuthoritativeHostStateResult {
    let fd: number;
    try {
      fd = openSync(this.stateFilePath, 'r');
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return { ok: false, reason: 'missing' };
      return { ok: false, reason: 'unreadable' };
    }
    let raw: string;
    try {
      raw = readFileSync(fd, 'utf-8');
    } catch {
      return { ok: false, reason: 'unreadable' };
    } finally {
      closeSync(fd);
    }
    bridgeStateReadHook?.();
    return this.evaluateParsedState(raw);
  }

  async read(): Promise<AuthoritativeHostStateResult> {
    // Yield once so async callers never starve timers, then perform a single-turn
    // synchronous open/read/close so Windows atomic renameSync never collides with an open fd.
    await Promise.resolve();
    return this.readSync();
  }
}

/** Fresh authoritative disk read; never returns in-memory cached state. */
export async function readAuthoritativeHostState(
  stateFilePath: string,
  expectedHostId: string,
  expectedHostPublicKey: string,
): Promise<AuthoritativeHostStateResult> {
  let fd: number;
  try {
    fd = openSync(stateFilePath, 'r');
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return { ok: false, reason: 'missing' };
    return { ok: false, reason: 'unreadable' };
  }
  let raw: string;
  try {
    raw = readFileSync(fd, 'utf-8');
  } catch {
    return { ok: false, reason: 'unreadable' };
  } finally {
    closeSync(fd);
  }
  bridgeStateReadHook?.();
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, reason: 'corrupt' };
  }
  let state: HostBridgeState;
  try {
    state = validateBridgeState(parsed);
  } catch {
    return { ok: false, reason: 'corrupt' };
  }
  if (state.hostId !== expectedHostId || state.hostKeyPair.publicKey !== expectedHostPublicKey) {
    return { ok: false, reason: 'host_mismatch' };
  }
  return { ok: true, state };
}

function readBridgeStateIfExists(filePath: string): HostBridgeState | null {
  return readBridgeStateWithSig(filePath)?.state ?? null;
}

function readBridgeStateRequired(filePath: string): HostBridgeState {
  const state = readBridgeStateIfExists(filePath);
  if (!state) throw new Error('state_not_found');
  return state;
}

function writeJsonAtomic(filePath: string, value: unknown, assertLockOwned: () => void): void {
  const tmp = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  writeFileSync(tmp, JSON.stringify(value, null, 2) + '\n', { encoding: 'utf-8', mode: 0o600 });
  assertLockOwned();
  let lastErr: unknown;
  for (let attempt = 0; attempt < 8; attempt += 1) {
    try {
      renameSync(tmp, filePath);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      lastErr = err;
      if ((code === 'EPERM' || code === 'EBUSY') && attempt < 7) {
        sleepSync(5);
        assertLockOwned();
        continue;
      }
      safeUnlink(tmp);
      throw err;
    }
  }
  safeUnlink(tmp);
  throw lastErr;
}

function buildNextHostState(
  prev: HostBridgeState,
  patch: {
    hostKeyPair?: ExportedX25519KeyPair;
    hostKeyEpoch?: number;
    devices?: Record<string, PairedRemoteDevice>;
    pendingChannelResets?: Record<string, PendingChannelReset>;
    pendingWebPushPurges?: Record<string, number>;
  },
): HostBridgeState {
  const nextResets = patch.pendingChannelResets ?? prev.pendingChannelResets;
  const nextPurges = patch.pendingWebPushPurges ?? prev.pendingWebPushPurges;
  const candidate: HostBridgeState = {
    schema: 'synodx-bridge-state/1',
    hostId: prev.hostId,
    hostKeyPair: patch.hostKeyPair ? { ...patch.hostKeyPair } : { ...prev.hostKeyPair },
    hostKeyEpoch: patch.hostKeyEpoch ?? effectiveHostKeyEpoch(prev),
    devices: patch.devices ?? prev.devices,
    revision: checkedIncrement(effectiveRevision(prev)),
    ...(nextResets && Object.keys(nextResets).length > 0 ? { pendingChannelResets: nextResets } : {}),
    ...(nextPurges && Object.keys(nextPurges).length > 0 ? { pendingWebPushPurges: nextPurges } : {}),
  };
  const validated = validateBridgeState(candidate);
  const transition = validateStateTransition(prev, validated);
  if (!transition.ok) throw new Error(`invalid_state_transition:${transition.reason}`);
  return validated;
}

function mergeRegisteredDevice(
  disk: HostBridgeState,
  params: RegisterDeviceParams,
): { next: HostBridgeState; record: PairedRemoteDevice } {
  const allowedProjects = normalizeAllowedProjects(params.allowedProjects);
  const existing = disk.devices[params.deviceId];
  const nextEpoch = existing ? checkedIncrement(existing.keyEpoch) : 1;
  const record: PairedRemoteDevice = {
    deviceId: params.deviceId,
    deviceToken: params.deviceToken,
    clientPublicKey: params.clientPublicKey,
    role: params.role,
    keyEpoch: nextEpoch,
    revoked: false,
    pairedAt: Math.floor(Date.now() / 1000),
    ...(allowedProjects !== undefined ? { allowedProjects } : {}),
  };
  // Preserve existing pendingChannelResets verbatim across re-pairing; they clear ONLY via
  // explicit matching reset_id ACK or an authenticated E2EE frame with key_epoch > upToKeyEpoch.
  const pendingWebPushPurges = { ...(disk.pendingWebPushPurges ?? {}) };
  if (existing) {
    pendingWebPushPurges[params.deviceId] = Math.max(pendingWebPushPurges[params.deviceId] ?? 0, existing.keyEpoch);
  }
  const next = buildNextHostState(disk, {
    devices: { ...disk.devices, [params.deviceId]: record },
    pendingWebPushPurges,
  });
  return { record, next };
}

function mergeRevokedDevice(
  disk: HostBridgeState,
  deviceId: string,
): { next: HostBridgeState; found: boolean; revokedKeyEpoch?: number } {
  const existing = disk.devices[deviceId];
  if (!existing) return { next: disk, found: false };
  const pendingChannelResets = { ...(disk.pendingChannelResets ?? {}) };
  pendingChannelResets[deviceId] = {
    reason: 'channel_revoked',
    upToKeyEpoch: existing.keyEpoch,
    resetId: randomUUID(),
    createdAt: Date.now(),
  };
  const pendingWebPushPurges = { ...(disk.pendingWebPushPurges ?? {}) };
  pendingWebPushPurges[deviceId] = Math.max(pendingWebPushPurges[deviceId] ?? 0, existing.keyEpoch);
  const next = buildNextHostState(disk, {
    devices: { ...disk.devices, [deviceId]: { ...existing, revoked: true } },
    pendingChannelResets,
    pendingWebPushPurges,
  });
  return { found: true, revokedKeyEpoch: existing.keyEpoch, next };
}

function computeHostRotationDraft(
  disk: HostBridgeState,
  nextHostKeyPair: ExportedX25519KeyPair,
  revokeAllDevices: boolean,
): HostRotationDraft {
  const nextHostKeyEpoch = checkedIncrement(effectiveHostKeyEpoch(disk));
  const nextDevices: Record<string, PairedRemoteDevice> = {};
  const pendingChannelResets = { ...(disk.pendingChannelResets ?? {}) };
  const pendingWebPushPurges = { ...(disk.pendingWebPushPurges ?? {}) };
  const rotatedDevices: PairedRemoteDevice[] = [];
  const revokedDevices: PairedRemoteDevice[] = [];
  const nowMs = Date.now();
  for (const [deviceId, prevDev] of Object.entries(disk.devices)) {
    if (revokeAllDevices) {
      const revokedDev: PairedRemoteDevice = { ...cloneDevice(prevDev), revoked: true };
      nextDevices[deviceId] = revokedDev;
      revokedDevices.push(cloneDevice(revokedDev));
      pendingChannelResets[deviceId] = {
        reason: 'channel_revoked',
        upToKeyEpoch: prevDev.keyEpoch,
        resetId: randomUUID(),
        createdAt: nowMs,
      };
      pendingWebPushPurges[deviceId] = Math.max(pendingWebPushPurges[deviceId] ?? 0, prevDev.keyEpoch);
    } else if (prevDev.revoked) {
      nextDevices[deviceId] = cloneDevice(prevDev);
    } else {
      const bumpedEpoch = checkedIncrement(prevDev.keyEpoch);
      const bumpedDev: PairedRemoteDevice = { ...cloneDevice(prevDev), keyEpoch: bumpedEpoch };
      nextDevices[deviceId] = bumpedDev;
      rotatedDevices.push(cloneDevice(bumpedDev));
      pendingChannelResets[deviceId] = {
        reason: 'key_rotation_required',
        upToKeyEpoch: bumpedEpoch - 1,
        resetId: randomUUID(),
        createdAt: nowMs,
      };
      pendingWebPushPurges[deviceId] = Math.max(pendingWebPushPurges[deviceId] ?? 0, prevDev.keyEpoch);
    }
  }
  const nextState = buildNextHostState(disk, {
    hostKeyPair: nextHostKeyPair,
    hostKeyEpoch: nextHostKeyEpoch,
    devices: nextDevices,
    pendingChannelResets,
    pendingWebPushPurges,
  });
  return {
    prevState: cloneBridgeState(disk),
    nextState,
    previousHostKeyPair: { ...disk.hostKeyPair },
    rotatedDevices,
    revokedDevices,
  };
}

function readBridgeSeqState(seqPath: string): BridgeSeqState | null {
  let text: string;
  try {
    text = readFileSync(seqPath, 'utf-8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null;
    throw new Error('state_corrupt');
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error('state_corrupt');
  }
  if (!isPlainRecord(raw) || raw.schema !== 'synodx-bridge-seq/1' || !isPlainRecord(raw.channels)) {
    throw new Error('state_corrupt');
  }
  const channels: Record<string, ChannelWatermark> = {};
  for (const [key, value] of Object.entries(raw.channels)) {
    if (!isPlainRecord(value)) throw new Error('state_corrupt');
    if (
      typeof value.sendSeq !== 'number' ||
      !Number.isSafeInteger(value.sendSeq) ||
      value.sendSeq < 0 ||
      typeof value.lastRecvSeq !== 'number' ||
      !Number.isSafeInteger(value.lastRecvSeq) ||
      value.lastRecvSeq < 0
    ) {
      throw new Error('state_corrupt');
    }
    channels[key] = { sendSeq: value.sendSeq, lastRecvSeq: value.lastRecvSeq };
  }
  return { schema: 'synodx-bridge-seq/1', channels };
}

export class HostBridgeStore {
  private readonly filePath: string;
  private readonly stateLockPath: string;
  private readonly seqPath: string;
  private readonly seqLockPath: string;
  private readonly lockOptions?: StateLockOptions;
  private state: HostBridgeState;
  private lastStatSig: string | null;

  private constructor(
    filePath: string,
    state: HostBridgeState,
    lastStatSig: string | null,
    lockOptions?: StateLockOptions,
  ) {
    const stateDir = path.dirname(filePath);
    this.filePath = filePath;
    this.stateLockPath = path.join(stateDir, 'bridge-state.lock');
    this.seqPath = path.join(stateDir, 'bridge-seq.json');
    this.seqLockPath = path.join(stateDir, 'bridge-seq.lock');
    this.lockOptions = lockOptions;
    this.state = state;
    this.lastStatSig = lastStatSig;
  }

  static async open(
    stateDir: string,
    hostId?: string,
    options?: HostBridgeStoreOpenOptions,
  ): Promise<HostBridgeStore> {
    const filePath = path.join(stateDir, 'bridge-state.json');
    const lockPath = path.join(stateDir, 'bridge-state.lock');
    const explicitFromOptions = normalizeHostId(options?.explicitHostId);
    const explicitFromArg = normalizeHostId(hostId);
    if (explicitFromOptions && explicitFromArg && explicitFromOptions !== explicitFromArg) {
      throw new Error('host_id_mismatch');
    }
    const explicitHostId = explicitFromOptions ?? explicitFromArg;
    const fallbackHostId = normalizeHostId(options?.fallbackHostId) ?? 'synodx-host';
    const existing = readBridgeStateWithSig(filePath);
    if (existing) {
      if (explicitHostId && explicitHostId !== existing.state.hostId) throw new Error('host_id_mismatch');
      return new HostBridgeStore(filePath, existing.state, existing.sig, options?.lockOptions);
    }
    mkdirSync(stateDir, { recursive: true });
    return withStateLock(
      lockPath,
      async (assertLockOwned) => {
        const raced = readBridgeStateWithSig(filePath);
        if (raced) {
          if (explicitHostId && explicitHostId !== raced.state.hostId) throw new Error('host_id_mismatch');
          return new HostBridgeStore(filePath, raced.state, raced.sig, options?.lockOptions);
        }
        const hostKeyPair = await generateX25519KeyPair();
        const fresh: HostBridgeState = {
          schema: 'synodx-bridge-state/1',
          hostId: explicitHostId ?? fallbackHostId,
          hostKeyPair,
          hostKeyEpoch: 1,
          devices: {},
          revision: 1,
        };
        const validated = validateBridgeState(fresh);
        writeJsonAtomic(filePath, validated, assertLockOwned);
        const committed = readBridgeStateWithSig(filePath);
        return new HostBridgeStore(
          filePath,
          committed?.state ?? validated,
          committed?.sig ?? statSig(filePath),
          options?.lockOptions,
        );
      },
      options?.lockOptions,
    );
  }

  static async openExisting(
    stateDir: string,
    explicitHostId?: string,
    lockOptions?: StateLockOptions,
  ): Promise<HostBridgeStore> {
    const filePath = path.join(stateDir, 'bridge-state.json');
    const read = readBridgeStateWithSig(filePath);
    if (!read) throw new Error('state_not_found');
    const explicit = normalizeHostId(explicitHostId);
    if (explicit && explicit !== read.state.hostId) throw new Error('host_id_mismatch');
    return new HostBridgeStore(filePath, read.state, read.sig, lockOptions);
  }

  static async preparePairContext(
    stateDir: string,
    deviceId: string,
    explicitHostId?: string,
    fallbackHostId?: string,
  ): Promise<PairContext> {
    const filePath = path.join(stateDir, 'bridge-state.json');
    const explicit = normalizeHostId(explicitHostId);
    const state = readBridgeStateIfExists(filePath);
    if (state) {
      if (explicit && explicit !== state.hostId) throw new Error('host_id_mismatch');
      const existingDevice = state.devices[deviceId];
      return {
        isNewHost: false,
        hostId: state.hostId,
        hostPublicKey: state.hostKeyPair.publicKey,
        hostPrivateKeyPkcs8: state.hostKeyPair.privateKeyPkcs8,
        hostKeyEpoch: effectiveHostKeyEpoch(state),
        nextKeyEpoch: existingDevice ? checkedIncrement(existingDevice.keyEpoch) : 1,
        revision: effectiveRevision(state),
      };
    }
    const hostKeyPair = await generateX25519KeyPair();
    return {
      isNewHost: true,
      hostId: explicit ?? normalizeHostId(fallbackHostId) ?? 'synodx-host',
      hostPublicKey: hostKeyPair.publicKey,
      hostPrivateKeyPkcs8: hostKeyPair.privateKeyPkcs8,
      hostKeyEpoch: 1,
      nextKeyEpoch: 1,
      revision: 0,
    };
  }

  static async commitPairedDevice(
    stateDir: string,
    params: CommitPairedDeviceParams,
  ): Promise<PairedRemoteDevice> {
    const allowedProjects = normalizeAllowedProjects(params.allowedProjects);
    mkdirSync(stateDir, { recursive: true });
    const filePath = path.join(stateDir, 'bridge-state.json');
    const lockPath = path.join(stateDir, 'bridge-state.lock');
    return withStateLock(
      lockPath,
      (assertLockOwned) => {
        if (params.ctx.isNewHost) {
          if (existsSync(filePath)) throw new Error('state_concurrent_init');
          if (params.expectedKeyEpoch !== 1) throw new Error('epoch_conflict');
          const record: PairedRemoteDevice = {
            deviceId: params.deviceId,
            deviceToken: params.deviceToken,
            clientPublicKey: params.clientPublicKey,
            role: params.role,
            keyEpoch: 1,
            revoked: false,
            pairedAt: Math.floor(Date.now() / 1000),
            ...(allowedProjects !== undefined ? { allowedProjects } : {}),
          };
          const fresh = validateBridgeState({
            schema: 'synodx-bridge-state/1',
            hostId: params.ctx.hostId,
            hostKeyPair: {
              publicKey: params.ctx.hostPublicKey,
              privateKeyPkcs8: params.ctx.hostPrivateKeyPkcs8,
            },
            hostKeyEpoch: 1,
            devices: { [params.deviceId]: record },
            revision: 1,
          });
          writeJsonAtomic(filePath, fresh, assertLockOwned);
          return cloneDevice(record);
        }
        const disk = readBridgeStateRequired(filePath);
        if (disk.hostId !== params.ctx.hostId) throw new Error('host_id_mismatch');
        if (disk.hostKeyPair.publicKey !== params.ctx.hostPublicKey) throw new Error('host_key_mismatch');
        const existing = disk.devices[params.deviceId];
        const actualNextEpoch = existing ? checkedIncrement(existing.keyEpoch) : 1;
        if (actualNextEpoch !== params.expectedKeyEpoch) throw new Error('epoch_conflict');
        const merged = mergeRegisteredDevice(disk, {
          deviceId: params.deviceId,
          deviceToken: params.deviceToken,
          clientPublicKey: params.clientPublicKey,
          role: params.role,
          allowedProjects,
        });
        writeJsonAtomic(filePath, merged.next, assertLockOwned);
        return cloneDevice(merged.record);
      },
      params.lockOptions ?? undefined,
    );
  }

  get stateFilePath(): string {
    return this.filePath;
  }

  get hostId(): string {
    return this.state.hostId;
  }

  get hostPublicKey(): string {
    return this.state.hostKeyPair.publicKey;
  }

  get hostPrivateKeyPkcs8(): string {
    return this.state.hostKeyPair.privateKeyPkcs8;
  }

  get hostKeyEpoch(): number {
    return effectiveHostKeyEpoch(this.state);
  }

  get revision(): number {
    return effectiveRevision(this.state);
  }

  get pendingChannelResets(): Record<string, PendingChannelReset> {
    this.syncFromDisk();
    return cloneBridgeState(this.state).pendingChannelResets ?? {};
  }

  get pendingWebPushPurges(): Record<string, number> {
    this.syncFromDisk();
    return cloneBridgeState(this.state).pendingWebPushPurges ?? {};
  }

  snapshot(): HostBridgeState {
    this.syncFromDisk();
    return cloneBridgeState(this.state);
  }

  syncFromDisk(): void {
    let read: { state: HostBridgeState; sig: string } | null;
    try {
      read = readBridgeStateWithSig(this.filePath);
    } catch (err) {
      console.warn(`[synodx-bridge] refusing to reload state: ${err instanceof Error ? err.message : String(err)}`);
      return;
    }
    if (!read) {
      if (this.lastStatSig === null) return;
      console.warn('[synodx-bridge] refusing to reload state: state_not_found');
      return;
    }
    if (read.sig === this.lastStatSig) return;
    const transition = validateStateTransition(this.state, read.state);
    if (!transition.ok) {
      console.warn(`[synodx-bridge] refusing to reload state: ${transition.reason}`);
      return;
    }
    this.state = read.state;
    this.lastStatSig = read.sig;
  }

  getDevice(deviceId: string): PairedRemoteDevice | undefined {
    this.syncFromDisk();
    const device = this.state.devices[deviceId];
    return device ? cloneDevice(device) : undefined;
  }

  listActiveDevices(): PairedRemoteDevice[] {
    this.syncFromDisk();
    return Object.values(this.state.devices).filter((d) => !d.revoked).map(cloneDevice);
  }

  listAllDevices(): PairedRemoteDevice[] {
    this.syncFromDisk();
    return Object.values(this.state.devices).map(cloneDevice);
  }

  registerDevice(params: RegisterDeviceParams): PairedRemoteDevice {
    return withStateLockSync(
      this.stateLockPath,
      (assertLockOwned) => {
        const disk = this.requireAuthoritativeDiskState();
        const merged = mergeRegisteredDevice(disk, params);
        writeJsonAtomic(this.filePath, merged.next, assertLockOwned);
        this.applyWrittenState(merged.next);
        return cloneDevice(merged.record);
      },
      this.lockOptions,
    );
  }

  async registerDeviceAsync(
    params: RegisterDeviceParams,
    lockOptions?: StateLockOptions,
  ): Promise<PairedRemoteDevice> {
    return withStateLock(
      this.stateLockPath,
      (assertLockOwned) => {
        const disk = this.requireAuthoritativeDiskState();
        const merged = mergeRegisteredDevice(disk, params);
        writeJsonAtomic(this.filePath, merged.next, assertLockOwned);
        this.applyWrittenState(merged.next);
        return cloneDevice(merged.record);
      },
      lockOptions ?? this.lockOptions,
    );
  }

  revokeDevice(deviceId: string): boolean {
    return this.revokeDeviceWithEpoch(deviceId).revoked;
  }

  async revokeDeviceAsync(deviceId: string, lockOptions?: StateLockOptions): Promise<boolean> {
    return (await this.revokeDeviceWithEpochAsync(deviceId, lockOptions)).revoked;
  }

  /** Synchronous locked revoke capturing the exact revoked keyEpoch atomically. */
  revokeDeviceWithEpoch(
    deviceId: string,
    lockOptions?: StateLockOptions,
    onRevokedLocked?: (revokedKeyEpoch: number) => void,
  ): { revoked: boolean; revokedKeyEpoch?: number } {
    return withStateLockSync(
      this.stateLockPath,
      (assertLockOwned) => {
        const result = this.applyRevokeLocked(deviceId, assertLockOwned);
        if (result.revoked && result.revokedKeyEpoch !== undefined && onRevokedLocked) {
          try {
            onRevokedLocked(result.revokedKeyEpoch);
          } catch {
            // Notification failure must never abort the committed revoke.
          }
        }
        return result;
      },
      lockOptions ?? this.lockOptions,
    );
  }

  /** Async locked revoke capturing the exact revoked keyEpoch atomically. */
  async revokeDeviceWithEpochAsync(
    deviceId: string,
    lockOptions?: StateLockOptions,
    onRevokedLocked?: (revokedKeyEpoch: number) => void,
  ): Promise<{ revoked: boolean; revokedKeyEpoch?: number }> {
    return withStateLock(
      this.stateLockPath,
      (assertLockOwned) => {
        const result = this.applyRevokeLocked(deviceId, assertLockOwned);
        if (result.revoked && result.revokedKeyEpoch !== undefined && onRevokedLocked) {
          try {
            onRevokedLocked(result.revokedKeyEpoch);
          } catch {
            // Notification failure must never abort the committed revoke.
          }
        }
        return result;
      },
      lockOptions ?? this.lockOptions,
    );
  }

  async rotateHostKeyAsync(options?: RotateHostKeyOptions): Promise<RotateHostKeyResult> {
    const generated = options?.nextHostKeyPair ?? (await generateX25519KeyPair());
    return withStateLock(
      this.stateLockPath,
      async (assertLockOwned) => {
        const disk = this.requireAuthoritativeDiskState();
        const revokeAll = options?.revokeAllDevices === true;
        const draft = computeHostRotationDraft(disk, generated, revokeAll);
        await options?.beforeCommit?.(draft);
        writeJsonAtomic(this.filePath, draft.nextState, assertLockOwned);
        this.applyWrittenState(draft.nextState);
        return {
          hostId: draft.nextState.hostId,
          previousHostKeyPair: draft.previousHostKeyPair,
          previousHostKeyEpoch: effectiveHostKeyEpoch(disk),
          hostKeyPair: { ...draft.nextState.hostKeyPair },
          hostKeyEpoch: effectiveHostKeyEpoch(draft.nextState),
          revision: effectiveRevision(draft.nextState),
          revokedAll: revokeAll,
          rotatedDevices: draft.rotatedDevices,
          revokedDevices: draft.revokedDevices,
          pendingChannelResets: cloneBridgeState(draft.nextState).pendingChannelResets ?? {},
          pendingWebPushPurges: cloneBridgeState(draft.nextState).pendingWebPushPurges ?? {},
        };
      },
      options?.lockOptions ?? this.lockOptions,
    );
  }

  async rotateDeviceKeyEpochAsync(
    deviceId: string,
    options?: RotateDeviceKeyOptions,
  ): Promise<RotateDeviceKeyResult> {
    return withStateLock(
      this.stateLockPath,
      async (assertLockOwned) => {
        const disk = this.requireAuthoritativeDiskState();
        const prevDev = disk.devices[deviceId];
        if (!prevDev) throw new Error('device_not_found');
        if (prevDev.revoked) throw new Error('device_revoked');
        const nextClientKey = options?.clientPublicKey?.trim() || prevDev.clientPublicKey;
        const mode: 'epoch_advance' | 'client_key_replace' =
          options?.clientPublicKey && nextClientKey !== prevDev.clientPublicKey
            ? 'client_key_replace'
            : 'epoch_advance';
        if (mode === 'client_key_replace') {
          await assertUsableX25519PublicKey(disk.hostKeyPair.privateKeyPkcs8, nextClientKey);
        }
        const nextToken = options?.deviceToken?.trim() || prevDev.deviceToken;
        const nextEpoch = checkedIncrement(prevDev.keyEpoch);
        const nextDev: PairedRemoteDevice = {
          ...cloneDevice(prevDev),
          clientPublicKey: nextClientKey,
          deviceToken: nextToken,
          keyEpoch: nextEpoch,
          revoked: false,
        };
        const pendingReset: PendingChannelReset = {
          reason: 'key_rotation_required',
          upToKeyEpoch: nextEpoch - 1,
          resetId: randomUUID(),
          createdAt: Date.now(),
        };
        const pendingChannelResets = { ...(disk.pendingChannelResets ?? {}), [deviceId]: pendingReset };
        const pendingWebPushPurges = {
          ...(disk.pendingWebPushPurges ?? {}),
          [deviceId]: Math.max(disk.pendingWebPushPurges?.[deviceId] ?? 0, prevDev.keyEpoch),
        };
        const nextState = buildNextHostState(disk, {
          devices: { ...disk.devices, [deviceId]: nextDev },
          pendingChannelResets,
          pendingWebPushPurges,
        });
        await options?.beforeCommit?.({
          prevState: cloneBridgeState(disk),
          nextState: cloneBridgeState(nextState),
          prevDevice: cloneDevice(prevDev),
          nextDevice: cloneDevice(nextDev),
          mode,
        });
        writeJsonAtomic(this.filePath, nextState, assertLockOwned);
        this.applyWrittenState(nextState);
        return {
          hostId: nextState.hostId,
          mode,
          device: cloneDevice(nextDev),
          previousKeyEpoch: prevDev.keyEpoch,
          hostKeyEpoch: effectiveHostKeyEpoch(nextState),
          revision: effectiveRevision(nextState),
          pendingReset: { ...pendingReset },
        };
      },
      options?.lockOptions ?? this.lockOptions,
    );
  }

  async updateDeviceAccessAsync(
    deviceId: string,
    params: UpdateDeviceAccessParams,
    lockOptions?: StateLockOptions,
  ): Promise<UpdateDeviceAccessResult> {
    if (params.role !== undefined && !VALID_ROLES.has(params.role)) throw new Error('invalid_role');
    if (params.allowedProjects !== undefined && params.clearAllowedProjects === true) {
      throw new Error('invalid_allowed_projects');
    }
    const normalizedProjects =
      params.allowedProjects !== undefined ? normalizeAllowedProjects(params.allowedProjects) : undefined;
    const nextTokenParam = params.deviceToken !== undefined ? params.deviceToken.trim() : undefined;
    if (params.deviceToken !== undefined && !nextTokenParam) throw new Error('missing_device_token');
    return withStateLock(
      this.stateLockPath,
      (assertLockOwned) => {
        const disk = this.requireAuthoritativeDiskState();
        const prevDev = disk.devices[deviceId];
        if (!prevDev) throw new Error('device_not_found');
        if (prevDev.revoked) throw new Error('device_revoked');
        const nextRole = params.role ?? prevDev.role;
        const nextProjects = params.clearAllowedProjects
          ? undefined
          : normalizedProjects !== undefined
            ? normalizedProjects
            : prevDev.allowedProjects;
        const nextToken = nextTokenParam ?? prevDev.deviceToken;
        const nextDev: PairedRemoteDevice = {
          deviceId: prevDev.deviceId,
          deviceToken: nextToken,
          clientPublicKey: prevDev.clientPublicKey,
          role: nextRole,
          keyEpoch: prevDev.keyEpoch,
          revoked: prevDev.revoked,
          pairedAt: prevDev.pairedAt,
          ...(nextProjects !== undefined ? { allowedProjects: [...nextProjects] } : {}),
        };
        if (sameDeviceRecord(prevDev, nextDev)) {
          this.applyWrittenState(disk);
          return { device: cloneDevice(prevDev), revision: effectiveRevision(disk), changed: false };
        }
        const nextState = buildNextHostState(disk, {
          devices: { ...disk.devices, [deviceId]: nextDev },
        });
        writeJsonAtomic(this.filePath, nextState, assertLockOwned);
        this.applyWrittenState(nextState);
        return { device: cloneDevice(nextDev), revision: effectiveRevision(nextState), changed: true };
      },
      lockOptions ?? this.lockOptions,
    );
  }

  async clearPendingChannelResetAsync(
    deviceId: string,
    matcher: ClearChannelResetMatcher,
    lockOptions?: StateLockOptions,
  ): Promise<boolean> {
    const resetId = typeof matcher === 'string' ? matcher : typeof matcher === 'object' ? matcher.resetId : undefined;
    const supersededEpoch =
      typeof matcher === 'number' ? matcher : typeof matcher === 'object' ? matcher.supersededByKeyEpoch : undefined;
    return withStateLock(
      this.stateLockPath,
      (assertLockOwned) => {
        const disk = this.requireAuthoritativeDiskState();
        const pending = disk.pendingChannelResets?.[deviceId];
        if (!pending) return false;
        const dev = disk.devices[deviceId];
        const matchesResetId = resetId !== undefined && pending.resetId === resetId;
        const matchesSuperseded =
          supersededEpoch !== undefined &&
          supersededEpoch > pending.upToKeyEpoch &&
          Boolean(dev && !dev.revoked && dev.keyEpoch >= supersededEpoch);
        if (!matchesResetId && !matchesSuperseded) return false;
        const nextResets = { ...(disk.pendingChannelResets ?? {}) };
        delete nextResets[deviceId];
        const nextState = buildNextHostState(disk, { pendingChannelResets: nextResets });
        writeJsonAtomic(this.filePath, nextState, assertLockOwned);
        this.applyWrittenState(nextState);
        return true;
      },
      lockOptions ?? this.lockOptions,
    );
  }

  async clearPendingWebPushPurgeStatusAsync(
    deviceId: string,
    upToEpoch: number,
    lockOptions?: StateLockOptions,
  ): Promise<'cleared' | 'absent' | 'superseded'> {
    return withStateLock(
      this.stateLockPath,
      (assertLockOwned) => {
        const disk = this.requireAuthoritativeDiskState();
        const pendingEpoch = disk.pendingWebPushPurges?.[deviceId];
        if (pendingEpoch === undefined) return 'absent';
        if (pendingEpoch > upToEpoch) return 'superseded';
        const nextPurges = { ...(disk.pendingWebPushPurges ?? {}) };
        delete nextPurges[deviceId];
        const nextState = buildNextHostState(disk, { pendingWebPushPurges: nextPurges });
        writeJsonAtomic(this.filePath, nextState, assertLockOwned);
        this.applyWrittenState(nextState);
        return 'cleared';
      },
      lockOptions ?? this.lockOptions,
    );
  }

  async clearPendingWebPushPurgeAsync(
    deviceId: string,
    upToEpoch: number,
    lockOptions?: StateLockOptions,
  ): Promise<boolean> {
    return (await this.clearPendingWebPushPurgeStatusAsync(deviceId, upToEpoch, lockOptions)) === 'cleared';
  }

  private applyRevokeLocked(
    deviceId: string,
    assertLockOwned: () => void,
  ): { revoked: boolean; revokedKeyEpoch?: number } {
    const disk = this.requireAuthoritativeDiskState();
    const merged = mergeRevokedDevice(disk, deviceId);
    if (!merged.found || merged.revokedKeyEpoch === undefined) {
      this.applyWrittenState(disk);
      return { revoked: false };
    }
    writeJsonAtomic(this.filePath, merged.next, assertLockOwned);
    this.applyWrittenState(merged.next);
    return { revoked: true, revokedKeyEpoch: merged.revokedKeyEpoch };
  }

  private requireAuthoritativeDiskState(): HostBridgeState {
    const disk = readBridgeStateRequired(this.filePath);
    if (disk.hostId !== this.state.hostId) throw new Error('host_id_mismatch');
    const transition = validateStateTransition(this.state, disk);
    if (!transition.ok) {
      if (transition.reason === 'host_key_changed_without_epoch_bump') {
        throw new Error('host_key_mismatch');
      }
      throw new Error(`invalid_state_transition:${transition.reason}`);
    }
    return disk;
  }

  private applyWrittenState(next: HostBridgeState): void {
    this.state = next;
    this.lastStatSig = readBridgeStateWithSig(this.filePath)?.sig ?? statSig(this.filePath);
  }

  loadChannelWatermarks(
    deviceId: string,
    clientPublicKey: string,
    keyEpoch: number,
    hostPublicKeyOverride?: string,
  ): ChannelWatermark {
    const state = readBridgeSeqState(this.seqPath);
    if (!state) return { sendSeq: 0, lastRecvSeq: 0 };
    const key = channelWatermarkKey({
      hostId: this.hostId,
      hostPublicKey: hostPublicKeyOverride ?? this.hostPublicKey,
      deviceId,
      clientPublicKey,
      keyEpoch,
    });
    const entry = state.channels[key];
    return entry ? { ...entry } : { sendSeq: 0, lastRecvSeq: 0 };
  }

  async saveChannelWatermarks(
    deviceId: string,
    clientPublicKey: string,
    keyEpoch: number,
    update: { sendSeq?: number; lastRecvSeq?: number },
    hostPublicKeyOverride?: string,
  ): Promise<void> {
    mkdirSync(path.dirname(this.seqPath), { recursive: true });
    const key = channelWatermarkKey({
      hostId: this.hostId,
      hostPublicKey: hostPublicKeyOverride ?? this.hostPublicKey,
      deviceId,
      clientPublicKey,
      keyEpoch,
    });
    await withStateLock(
      this.seqLockPath,
      (assertLockOwned) => {
        const current = readBridgeSeqState(this.seqPath);
        const channels = current?.channels ?? {};
        const prev = channels[key] ?? { sendSeq: 0, lastRecvSeq: 0 };
        const nextSend = update.sendSeq === undefined ? prev.sendSeq : Math.max(prev.sendSeq, update.sendSeq);
        const nextRecv =
          update.lastRecvSeq === undefined ? prev.lastRecvSeq : Math.max(prev.lastRecvSeq, update.lastRecvSeq);
        const next: BridgeSeqState = {
          schema: 'synodx-bridge-seq/1',
          channels: { ...channels, [key]: { sendSeq: nextSend, lastRecvSeq: nextRecv } },
        };
        writeJsonAtomic(this.seqPath, next, assertLockOwned);
      },
      this.lockOptions,
    );
  }
}
