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
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import {
  channelWatermarkKey,
  fromBase64Url,
  generateX25519KeyPair,
  type DeviceRole,
  type ExportedX25519KeyPair,
} from '@synodx/protocol';

const DEVICE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const VALID_ROLES = new Set<DeviceRole>(['viewer', 'operator', 'owner']);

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
}

export interface HostBridgeState {
  schema: 'synodx-bridge-state/1';
  hostId: string;
  hostKeyPair: ExportedX25519KeyPair;
  devices: Record<string, PairedRemoteDevice>;
  revision?: number;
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
  nextKeyEpoch: number;
  revision: number;
}

export interface RegisterDeviceParams {
  deviceId: string;
  deviceToken: string;
  clientPublicKey: string;
  role: DeviceRole;
}

export interface CommitPairedDeviceParams {
  ctx: PairContext;
  deviceId: string;
  deviceToken: string;
  clientPublicKey: string;
  role: DeviceRole;
  expectedKeyEpoch: number;
  lockOptions?: StateLockOptions;
}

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

function validateBridgeState(raw: unknown): HostBridgeState {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('state_corrupt');
  const obj = raw as Record<string, unknown>;
  if (obj.schema !== 'synodx-bridge-state/1') throw new Error('state_corrupt');
  if (typeof obj.hostId !== 'string' || obj.hostId.length === 0) throw new Error('state_corrupt');
  const kp = obj.hostKeyPair;
  if (!kp || typeof kp !== 'object' || Array.isArray(kp)) throw new Error('state_corrupt');
  const kpObj = kp as Record<string, unknown>;
  decodeKeyMaterial(kpObj.publicKey, 32);
  decodeKeyMaterial(kpObj.privateKeyPkcs8);
  if (!obj.devices || typeof obj.devices !== 'object' || Array.isArray(obj.devices)) {
    throw new Error('state_corrupt');
  }
  let revision = 0;
  if (obj.revision !== undefined) {
    if (typeof obj.revision !== 'number' || !Number.isSafeInteger(obj.revision) || obj.revision < 0) {
      throw new Error('state_corrupt');
    }
    revision = obj.revision;
  }
  const devices: Record<string, PairedRemoteDevice> = {};
  for (const [key, value] of Object.entries(obj.devices as Record<string, unknown>)) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('state_corrupt');
    const entry = value as Record<string, unknown>;
    if (
      typeof entry.deviceId !== 'string' ||
      entry.deviceId !== key ||
      !DEVICE_ID_RE.test(entry.deviceId) ||
      !VALID_ROLES.has(entry.role as DeviceRole) ||
      typeof entry.deviceToken !== 'string' ||
      entry.deviceToken.length === 0 ||
      typeof entry.clientPublicKey !== 'string' ||
      typeof entry.keyEpoch !== 'number' ||
      !Number.isSafeInteger(entry.keyEpoch) ||
      entry.keyEpoch < 1 ||
      typeof entry.revoked !== 'boolean' ||
      typeof entry.pairedAt !== 'number' ||
      !Number.isFinite(entry.pairedAt) ||
      entry.pairedAt < 0
    ) {
      throw new Error('state_corrupt');
    }
    decodeKeyMaterial(entry.clientPublicKey, 32);
    devices[key] = {
      deviceId: entry.deviceId,
      deviceToken: entry.deviceToken,
      clientPublicKey: entry.clientPublicKey,
      role: entry.role as DeviceRole,
      keyEpoch: entry.keyEpoch,
      revoked: entry.revoked,
      pairedAt: entry.pairedAt,
    };
  }
  return {
    schema: 'synodx-bridge-state/1',
    hostId: obj.hostId,
    hostKeyPair: { publicKey: kpObj.publicKey as string, privateKeyPkcs8: kpObj.privateKeyPkcs8 as string },
    devices,
    revision,
  };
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

export type AuthoritativeHostStateResult =
  | { ok: true; state: HostBridgeState }
  | { ok: false; reason: 'missing' | 'corrupt' | 'unreadable' | 'host_mismatch' };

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
  renameSync(tmp, filePath);
}

function mergeRegisteredDevice(
  disk: HostBridgeState,
  params: RegisterDeviceParams,
): { next: HostBridgeState; record: PairedRemoteDevice } {
  const existing = disk.devices[params.deviceId];
  const record: PairedRemoteDevice = {
    deviceId: params.deviceId,
    deviceToken: params.deviceToken,
    clientPublicKey: params.clientPublicKey,
    role: params.role,
    keyEpoch: existing ? existing.keyEpoch + 1 : 1,
    revoked: false,
    pairedAt: Math.floor(Date.now() / 1000),
  };
  return {
    record,
    next: {
      schema: 'synodx-bridge-state/1',
      hostId: disk.hostId,
      hostKeyPair: { ...disk.hostKeyPair },
      devices: { ...disk.devices, [params.deviceId]: record },
      revision: (disk.revision ?? 0) + 1,
    },
  };
}

function mergeRevokedDevice(
  disk: HostBridgeState,
  deviceId: string,
): { next: HostBridgeState; found: boolean } {
  const existing = disk.devices[deviceId];
  if (!existing) return { next: disk, found: false };
  return {
    found: true,
    next: {
      schema: 'synodx-bridge-state/1',
      hostId: disk.hostId,
      hostKeyPair: { ...disk.hostKeyPair },
      devices: { ...disk.devices, [deviceId]: { ...existing, revoked: true } },
      revision: (disk.revision ?? 0) + 1,
    },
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
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('state_corrupt');
  const obj = raw as Record<string, unknown>;
  if (obj.schema !== 'synodx-bridge-seq/1') throw new Error('state_corrupt');
  if (!obj.channels || typeof obj.channels !== 'object' || Array.isArray(obj.channels)) {
    throw new Error('state_corrupt');
  }
  const channels: Record<string, ChannelWatermark> = {};
  for (const [key, value] of Object.entries(obj.channels as Record<string, unknown>)) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('state_corrupt');
    const entry = value as Record<string, unknown>;
    if (
      typeof entry.sendSeq !== 'number' ||
      !Number.isSafeInteger(entry.sendSeq) ||
      entry.sendSeq < 0 ||
      typeof entry.lastRecvSeq !== 'number' ||
      !Number.isSafeInteger(entry.lastRecvSeq) ||
      entry.lastRecvSeq < 0
    ) {
      throw new Error('state_corrupt');
    }
    channels[key] = { sendSeq: entry.sendSeq, lastRecvSeq: entry.lastRecvSeq };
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
        nextKeyEpoch: existingDevice ? existingDevice.keyEpoch + 1 : 1,
        revision: state.revision ?? 0,
      };
    }
    const hostKeyPair = await generateX25519KeyPair();
    return {
      isNewHost: true,
      hostId: explicit ?? normalizeHostId(fallbackHostId) ?? 'synodx-host',
      hostPublicKey: hostKeyPair.publicKey,
      hostPrivateKeyPkcs8: hostKeyPair.privateKeyPkcs8,
      nextKeyEpoch: 1,
      revision: 0,
    };
  }

  static async commitPairedDevice(
    stateDir: string,
    params: CommitPairedDeviceParams,
  ): Promise<PairedRemoteDevice> {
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
          };
          const fresh: HostBridgeState = {
            schema: 'synodx-bridge-state/1',
            hostId: params.ctx.hostId,
            hostKeyPair: {
              publicKey: params.ctx.hostPublicKey,
              privateKeyPkcs8: params.ctx.hostPrivateKeyPkcs8,
            },
            devices: { [params.deviceId]: record },
            revision: 1,
          };
          const validatedFresh = validateBridgeState(fresh);
          writeJsonAtomic(filePath, validatedFresh, assertLockOwned);
          return { ...record };
        }
        const disk = readBridgeStateRequired(filePath);
        if (disk.hostId !== params.ctx.hostId) throw new Error('host_id_mismatch');
        if (disk.hostKeyPair.publicKey !== params.ctx.hostPublicKey) throw new Error('host_key_mismatch');
        const existing = disk.devices[params.deviceId];
        const actualNextEpoch = existing ? existing.keyEpoch + 1 : 1;
        if (actualNextEpoch !== params.expectedKeyEpoch) throw new Error('epoch_conflict');
        const record: PairedRemoteDevice = {
          deviceId: params.deviceId,
          deviceToken: params.deviceToken,
          clientPublicKey: params.clientPublicKey,
          role: params.role,
          keyEpoch: params.expectedKeyEpoch,
          revoked: false,
          pairedAt: Math.floor(Date.now() / 1000),
        };
        const next: HostBridgeState = {
          schema: 'synodx-bridge-state/1',
          hostId: disk.hostId,
          hostKeyPair: { ...disk.hostKeyPair },
          devices: { ...disk.devices, [params.deviceId]: record },
          revision: (disk.revision ?? 0) + 1,
        };
        const validatedNext = validateBridgeState(next);
        writeJsonAtomic(filePath, validatedNext, assertLockOwned);
        return { ...record };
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
    const disk = read.state;
    if (disk.hostId !== this.state.hostId || disk.hostKeyPair.publicKey !== this.state.hostKeyPair.publicKey) {
      console.warn('[synodx-bridge] refusing to reload state with mismatched host identity');
      return;
    }
    this.state = {
      schema: 'synodx-bridge-state/1',
      hostId: this.state.hostId,
      hostKeyPair: this.state.hostKeyPair,
      devices: disk.devices,
      revision: disk.revision ?? 0,
    };
    this.lastStatSig = read.sig;
  }

  getDevice(deviceId: string): PairedRemoteDevice | undefined {
    this.syncFromDisk();
    const device = this.state.devices[deviceId];
    return device ? { ...device } : undefined;
  }

  listActiveDevices(): PairedRemoteDevice[] {
    this.syncFromDisk();
    return Object.values(this.state.devices).filter((d) => !d.revoked).map((d) => ({ ...d }));
  }

  listAllDevices(): PairedRemoteDevice[] {
    this.syncFromDisk();
    return Object.values(this.state.devices).map((d) => ({ ...d }));
  }

  registerDevice(params: RegisterDeviceParams): PairedRemoteDevice {
    return withStateLockSync(
      this.stateLockPath,
      (assertLockOwned) => {
        const disk = this.requireAuthoritativeDiskState();
        const merged = mergeRegisteredDevice(disk, params);
        const next = validateBridgeState(merged.next);
        writeJsonAtomic(this.filePath, next, assertLockOwned);
        this.applyWrittenState(next);
        return { ...merged.record };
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
        const next = validateBridgeState(merged.next);
        writeJsonAtomic(this.filePath, next, assertLockOwned);
        this.applyWrittenState(next);
        return { ...merged.record };
      },
      lockOptions ?? this.lockOptions,
    );
  }

  revokeDevice(deviceId: string): boolean {
    return this.revokeDeviceWithEpoch(deviceId).revoked;
  }

  async revokeDeviceAsync(deviceId: string, lockOptions?: StateLockOptions): Promise<boolean> {
    return (await this.revokeDeviceWithEpochAsync(deviceId, undefined, lockOptions)).revoked;
  }

  /** Synchronous locked revoke capturing the exact revoked keyEpoch atomically. */
  revokeDeviceWithEpoch(
    deviceId: string,
    onRevokedLocked?: (revokedKeyEpoch: number) => void,
    lockOptions?: StateLockOptions,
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
    onRevokedLocked?: (revokedKeyEpoch: number) => void,
    lockOptions?: StateLockOptions,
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

  private applyRevokeLocked(
    deviceId: string,
    assertLockOwned: () => void,
  ): { revoked: boolean; revokedKeyEpoch?: number } {
    const disk = this.requireAuthoritativeDiskState();
    const target = disk.devices[deviceId];
    const merged = mergeRevokedDevice(disk, deviceId);
    if (!merged.found || !target) {
      this.applyWrittenState(disk);
      return { revoked: false };
    }
    const next = validateBridgeState(merged.next);
    writeJsonAtomic(this.filePath, next, assertLockOwned);
    this.applyWrittenState(next);
    return { revoked: true, revokedKeyEpoch: target.keyEpoch };
  }

  private requireAuthoritativeDiskState(): HostBridgeState {
    const disk = readBridgeStateRequired(this.filePath);
    if (disk.hostId !== this.state.hostId) throw new Error('host_id_mismatch');
    if (disk.hostKeyPair.publicKey !== this.state.hostKeyPair.publicKey) {
      throw new Error('host_key_mismatch');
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
  ): ChannelWatermark {
    const state = readBridgeSeqState(this.seqPath);
    if (!state) return { sendSeq: 0, lastRecvSeq: 0 };
    const key = channelWatermarkKey({
      hostId: this.hostId,
      hostPublicKey: this.hostPublicKey,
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
  ): Promise<void> {
    mkdirSync(path.dirname(this.seqPath), { recursive: true });
    const key = channelWatermarkKey({
      hostId: this.hostId,
      hostPublicKey: this.hostPublicKey,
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
