import { randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { generateVapidKeyPair, validateVapidConfig, type WebPushActiveSubscription } from '@synodx/notifier';
import {
  fromBase64Url,
  isProjectAllowed,
  isSafeProjectScopeId,
  type NotifySummary,
  type WebPushSubscriptionInput,
} from '@synodx/protocol';
import {
  withStateLock,
  type AuthoritativeHostStateResult,
  type HostBridgeState,
  type HostBridgeStore,
} from './hostStore.js';

const VAPID_SUBJECT = 'https://synodx.local';
const SUBS_SCHEMA = 'synodx-webpush-subs/1';
const VAPID_SCHEMA = 'synodx-vapid-keys/1';

export interface WebPushPairingIdentity {
  deviceId: string;
  clientPublicKey: string;
  keyEpoch: number;
}

export interface WebPushSubscriptionRecord {
  subscriptionId: string;
  deviceId: string;
  clientPublicKey: string;
  keyEpoch: number;
  endpoint: string;
  keys: { p256dh: string; auth: string };
  updatedAt: number;
}

export type ReadAuthStateFn = () => Promise<AuthoritativeHostStateResult>;

export interface LoadedVapidKeys {
  publicKey: string;
  privateKey: string;
  createdAt: number;
  filePath: string;
  created: boolean;
}

export type UpsertSubscriptionResult =
  | { ok: true; status: 200; subscription_id: string }
  | { ok: false; status: 400 | 403 | 409 | 503; error: string };

export type RemoveOwnSubscriptionResult =
  | { ok: true; status: 200; removed: boolean }
  | { ok: false; status: 400 | 403 | 503; error: string };

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

/** Raised when persisted WebPush subscriptions are corrupt; callers must fail closed without overwriting. */
export class WebPushStoreCorruptError extends Error {
  constructor(message = 'webpush_store_corrupt') {
    super(message);
    this.name = 'WebPushStoreCorruptError';
  }
}

function writeJsonAtomic(filePath: string, value: unknown, assertLockOwned?: () => void): void {
  const tmp = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  writeFileSync(tmp, JSON.stringify(value, null, 2) + '\n', { encoding: 'utf-8', mode: 0o600 });
  assertLockOwned?.();
  renameSync(tmp, filePath);
}

function readVapidKeys(filePath: string): LoadedVapidKeys | null {
  let text: string;
  try {
    text = readFileSync(filePath, 'utf-8');
  } catch {
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isRecord(parsed) || parsed.schema !== VAPID_SCHEMA) return null;
  if (typeof parsed.publicKey !== 'string' || typeof parsed.privateKey !== 'string') return null;
  if (typeof parsed.createdAt !== 'number' || !Number.isFinite(parsed.createdAt) || parsed.createdAt < 0) {
    return null;
  }
  try {
    validateVapidConfig({ publicKey: parsed.publicKey, privateKey: parsed.privateKey }, VAPID_SUBJECT);
  } catch {
    return null;
  }
  return {
    publicKey: parsed.publicKey,
    privateKey: parsed.privateKey,
    createdAt: parsed.createdAt,
    filePath,
    created: false,
  };
}

/** Idempotent P-256 VAPID keypair loader; regenerates atomically with `force: true`. */
export function loadOrCreateVapidKeys(
  stateDir: string,
  options?: { force?: boolean },
): LoadedVapidKeys {
  mkdirSync(stateDir, { recursive: true });
  const filePath = path.join(stateDir, 'vapid-keys.json');
  if (options?.force !== true) {
    const existing = readVapidKeys(filePath);
    if (existing) return existing;
  }
  const pair = generateVapidKeyPair();
  const keys: LoadedVapidKeys = {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    createdAt: Date.now(),
    filePath,
    created: true,
  };
  writeJsonAtomic(filePath, {
    schema: VAPID_SCHEMA,
    publicKey: keys.publicKey,
    privateKey: keys.privateKey,
    createdAt: keys.createdAt,
  });
  return keys;
}

function isValidSubscriptionInput(sub: unknown): sub is WebPushSubscriptionInput {
  if (!isRecord(sub)) return false;
  if (typeof sub.endpoint !== 'string' || !sub.endpoint.trim()) return false;
  const keys = sub.keys;
  if (!isRecord(keys) || typeof keys.p256dh !== 'string' || typeof keys.auth !== 'string') return false;
  try {
    const p256dh = fromBase64Url(keys.p256dh);
    const auth = fromBase64Url(keys.auth);
    return p256dh.byteLength === 65 && p256dh[0] === 0x04 && auth.byteLength === 16;
  } catch {
    return false;
  }
}

function isValidSubscriptionRecord(value: unknown): value is WebPushSubscriptionRecord {
  if (!isRecord(value)) return false;
  if (typeof value.subscriptionId !== 'string' || !value.subscriptionId) return false;
  if (typeof value.deviceId !== 'string' || !value.deviceId) return false;
  if (typeof value.clientPublicKey !== 'string' || !value.clientPublicKey) return false;
  if (typeof value.keyEpoch !== 'number' || !Number.isSafeInteger(value.keyEpoch) || value.keyEpoch < 1) {
    return false;
  }
  if (typeof value.endpoint !== 'string' || !value.endpoint) return false;
  if (typeof value.updatedAt !== 'number' || !Number.isFinite(value.updatedAt)) return false;
  return isValidSubscriptionInput({ endpoint: value.endpoint, keys: value.keys });
}

function readSubscriptionsFile(filePath: string): WebPushSubscriptionRecord[] {
  let text: string;
  try {
    text = readFileSync(filePath, 'utf-8');
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return [];
    throw err;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new WebPushStoreCorruptError();
  }
  if (!isRecord(parsed) || parsed.schema !== SUBS_SCHEMA || !Array.isArray(parsed.subscriptions)) {
    throw new WebPushStoreCorruptError();
  }
  const records: WebPushSubscriptionRecord[] = [];
  for (const entry of parsed.subscriptions) {
    if (!isValidSubscriptionRecord(entry)) throw new WebPushStoreCorruptError();
    records.push(entry);
  }
  return records;
}

function samePairing(
  record: WebPushPairingIdentity,
  identity: WebPushPairingIdentity,
): boolean {
  return (
    record.deviceId === identity.deviceId &&
    record.clientPublicKey === identity.clientPublicKey &&
    record.keyEpoch === identity.keyEpoch
  );
}

function isLiveOwner(
  record: WebPushPairingIdentity,
  state: HostBridgeState,
  revokedEpochs: ReadonlyMap<string, number>,
): boolean {
  const dev = state.devices[record.deviceId];
  if (!dev || dev.revoked) return false;
  if (dev.clientPublicKey !== record.clientPublicKey || dev.keyEpoch !== record.keyEpoch) return false;
  const maxPurgedEpoch = Math.max(
    revokedEpochs.get(record.deviceId) ?? 0,
    state.pendingWebPushPurges?.[record.deviceId] ?? 0,
  );
  return record.keyEpoch > maxPurgedEpoch;
}

function isDeviceAllowedForSummary(
  record: WebPushSubscriptionRecord,
  state: HostBridgeState,
  summary?: NotifySummary,
): boolean {
  const dev = state.devices[record.deviceId];
  if (!dev) return false;
  if (dev.allowedProjects === undefined) return true;
  const scopeProjectId = isSafeProjectScopeId(summary?.scope_project_id)
    ? summary.scope_project_id.trim()
    : undefined;
  return scopeProjectId !== undefined && isProjectAllowed(scopeProjectId, dev.allowedProjects);
}

function toActiveSubscription(record: WebPushSubscriptionRecord): WebPushActiveSubscription {
  return {
    subscriptionId: record.subscriptionId,
    deviceId: record.deviceId,
    clientPublicKey: record.clientPublicKey,
    keyEpoch: record.keyEpoch,
    endpoint: record.endpoint,
    keys: { ...record.keys },
  };
}

export interface WebPushSubscriptionCoordinatorOptions {
  /** Deterministic test barrier invoked before a generation-fenced purge begins. */
  beforePurge?: () => Promise<void> | void;
}

export class WebPushSubscriptionCoordinator {
  readonly maxPerDevice = 4;
  readonly maxTotal = 128;
  readonly maxRevokedEpochByDevice = new Map<string, number>();
  private readonly filePath: string;
  private readonly lockPath: string;
  private readonly options?: WebPushSubscriptionCoordinatorOptions;
  private mutex: Promise<void> = Promise.resolve();

  constructor(stateDir: string, options?: WebPushSubscriptionCoordinatorOptions) {
    mkdirSync(stateDir, { recursive: true });
    this.filePath = path.join(stateDir, 'webpush-subscriptions.json');
    this.lockPath = path.join(stateDir, 'webpush-subscriptions.lock');
    this.options = options;
  }

  private async withMutex<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.mutex;
    let release!: () => void;
    this.mutex = new Promise<void>((resolve) => { release = resolve; });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  private async runLocked<T>(fn: (assertLockOwned: () => void) => Promise<T> | T): Promise<T> {
    return this.withMutex(() => withStateLock(this.lockPath, fn));
  }

  private persist(records: WebPushSubscriptionRecord[], assertLockOwned: () => void): void {
    writeJsonAtomic(this.filePath, { schema: SUBS_SCHEMA, subscriptions: records }, assertLockOwned);
  }

  private enforceBounds(
    records: WebPushSubscriptionRecord[],
    identity: WebPushPairingIdentity,
    auth: HostBridgeState,
    protectedSubscriptionId: string,
  ): void {
    const isStale = (r: WebPushSubscriptionRecord): boolean =>
      !isLiveOwner(r, auth, this.maxRevokedEpochByDevice);
    const isProtected = (r: WebPushSubscriptionRecord): boolean =>
      r.subscriptionId === protectedSubscriptionId;
    const protectedOwnCount = records.filter(
      (r) => r.deviceId === identity.deviceId && isProtected(r),
    ).length;
    const own = records.filter(
      (r) => r.deviceId === identity.deviceId && !isProtected(r),
    );
    const ownBudget = Math.max(0, this.maxPerDevice - protectedOwnCount);
    if (own.length > ownBudget) {
      const sorted = [...own].sort(
        (a, b) => Number(isStale(b)) - Number(isStale(a)) || a.updatedAt - b.updatedAt,
      );
      const drop = new Set(sorted.slice(0, own.length - ownBudget).map((r) => r.subscriptionId));
      for (let i = records.length - 1; i >= 0; i -= 1) {
        if (drop.has(records[i]!.subscriptionId)) records.splice(i, 1);
      }
    }
    if (records.length <= this.maxTotal) return;
    for (let i = records.length - 1; i >= 0; i -= 1) {
      const r = records[i]!;
      if (!isProtected(r) && isStale(r)) records.splice(i, 1);
    }
    if (records.length > this.maxTotal) {
      const protectedRecord = records.find(isProtected);
      const rest = records
        .filter((r) => !isProtected(r))
        .sort((a, b) => a.updatedAt - b.updatedAt);
      const restBudget = Math.max(0, this.maxTotal - (protectedRecord ? 1 : 0));
      const kept = rest.slice(Math.max(0, rest.length - restBudget));
      records.splice(0, records.length, ...(protectedRecord ? [protectedRecord, ...kept] : kept));
    }
  }

  async upsertSubscription(
    identity: WebPushPairingIdentity,
    sub: WebPushSubscriptionInput,
    readAuthState: ReadAuthStateFn,
  ): Promise<UpsertSubscriptionResult> {
    if (!isValidSubscriptionInput(sub)) {
      return { ok: false, status: 400, error: 'invalid_subscription' };
    }
    return this.runLocked(async (assertLockOwned) => {
      const auth = await readAuthState();
      if (!auth.ok) return { ok: false, status: 503, error: 'host_state_unavailable' };
      if (!isLiveOwner(identity, auth.state, this.maxRevokedEpochByDevice)) {
        return { ok: false, status: 403, error: 'device_unauthorized' };
      }
      const records = readSubscriptionsFile(this.filePath);
      const existing = records.find((r) => r.endpoint === sub.endpoint);
      if (existing) {
        if (samePairing(existing, identity)) {
          existing.keys = { ...sub.keys };
          existing.updatedAt = Date.now();
          this.persist(records, assertLockOwned);
          return { ok: true, status: 200, subscription_id: existing.subscriptionId };
        }
        if (isLiveOwner(existing, auth.state, this.maxRevokedEpochByDevice)) {
          return { ok: false, status: 409, error: 'subscription_endpoint_owned_by_other_device' };
        }
        records.splice(records.indexOf(existing), 1);
      }
      const record: WebPushSubscriptionRecord = {
        subscriptionId: randomUUID(),
        deviceId: identity.deviceId,
        clientPublicKey: identity.clientPublicKey,
        keyEpoch: identity.keyEpoch,
        endpoint: sub.endpoint,
        keys: { ...sub.keys },
        updatedAt: Date.now(),
      };
      records.push(record);
      this.enforceBounds(records, identity, auth.state, record.subscriptionId);
      this.persist(records, assertLockOwned);
      return { ok: true, status: 200, subscription_id: record.subscriptionId };
    });
  }

  async removeOwnSubscription(
    identity: WebPushPairingIdentity,
    endpoint: string,
    readAuthState: ReadAuthStateFn,
  ): Promise<RemoveOwnSubscriptionResult> {
    if (typeof endpoint !== 'string' || !endpoint.trim()) {
      return { ok: false, status: 400, error: 'invalid_endpoint' };
    }
    return this.runLocked(async (assertLockOwned) => {
      const auth = await readAuthState();
      if (!auth.ok) return { ok: false, status: 503, error: 'host_state_unavailable' };
      if (!isLiveOwner(identity, auth.state, this.maxRevokedEpochByDevice)) {
        return { ok: false, status: 403, error: 'device_unauthorized' };
      }
      const records = readSubscriptionsFile(this.filePath);
      const next = records.filter((r) => !(r.endpoint === endpoint && samePairing(r, identity)));
      const removed = next.length !== records.length;
      if (removed) this.persist(next, assertLockOwned);
      return { ok: true, status: 200, removed };
    });
  }

  async listActiveSubscriptions(
    readAuthState: ReadAuthStateFn,
    summary?: NotifySummary,
  ): Promise<WebPushActiveSubscription[]> {
    return this.runLocked(async () => {
      const auth = await readAuthState();
      if (!auth.ok) return [];
      return readSubscriptionsFile(this.filePath)
        .filter(
          (r) =>
            isLiveOwner(r, auth.state, this.maxRevokedEpochByDevice) &&
            isDeviceAllowedForSummary(r, auth.state, summary),
        )
        .map(toActiveSubscription);
    });
  }

  async reconcileActiveDevices(
    readAuthState: ReadAuthStateFn,
  ): Promise<{ reconciled: boolean; pruned: number }> {
    return this.runLocked(async (assertLockOwned) => {
      const auth = await readAuthState();
      if (!auth.ok) return { reconciled: false, pruned: 0 };
      const records = readSubscriptionsFile(this.filePath);
      const next = records.filter((r) => isLiveOwner(r, auth.state, this.maxRevokedEpochByDevice));
      const pruned = records.length - next.length;
      if (pruned > 0) this.persist(next, assertLockOwned);
      return { reconciled: true, pruned };
    });
  }

  async reconcilePendingPurges(
    store: Pick<HostBridgeStore, 'clearPendingWebPushPurgeAsync'> &
      Partial<Pick<HostBridgeStore, 'clearPendingWebPushPurgeStatusAsync'>>,
    readAuthState: ReadAuthStateFn,
  ): Promise<{ purged: number; cleared: number; pending: number; failed: number }> {
    const auth = await readAuthState();
    if (!auth.ok) return { purged: 0, cleared: 0, pending: 0, failed: 1 };
    const pendingEntries = Object.entries(auth.state.pendingWebPushPurges ?? {});
    let purged = 0;
    let cleared = 0;
    let pending = 0;
    let failed = 0;
    for (const [deviceId, upToEpoch] of pendingEntries) {
      try {
        this.recordRevocation(deviceId, upToEpoch);
        purged += await this.removeSubscriptionsUpToEpoch(deviceId, upToEpoch);
      } catch {
        failed += 1;
        pending += 1;
        continue;
      }
      try {
        if (store.clearPendingWebPushPurgeStatusAsync) {
          const status = await store.clearPendingWebPushPurgeStatusAsync(deviceId, upToEpoch);
          if (status === 'cleared') cleared += 1;
          else if (status === 'superseded') pending += 1;
        } else {
          const ok = await store.clearPendingWebPushPurgeAsync(deviceId, upToEpoch);
          if (ok) cleared += 1;
          else pending += 1;
        }
      } catch {
        failed += 1;
        pending += 1;
      }
    }
    return { purged, cleared, pending, failed };
  }

  recordRevocation(deviceId: string, revokedKeyEpoch: number): void {
    const prev = this.maxRevokedEpochByDevice.get(deviceId) ?? 0;
    if (revokedKeyEpoch > prev) this.maxRevokedEpochByDevice.set(deviceId, revokedKeyEpoch);
  }

  async removeSubscriptionsUpToEpoch(deviceId: string, maxRevokedEpoch: number): Promise<number> {
    await this.options?.beforePurge?.();
    return this.runLocked((assertLockOwned) => {
      const records = readSubscriptionsFile(this.filePath);
      const next = records.filter((r) => !(r.deviceId === deviceId && r.keyEpoch <= maxRevokedEpoch));
      const removed = records.length - next.length;
      if (removed > 0) this.persist(next, assertLockOwned);
      return removed;
    });
  }

  async removeIfMatching(info: { endpoint: string; subscriptionId: string }): Promise<boolean> {
    return this.runLocked((assertLockOwned) => {
      const records = readSubscriptionsFile(this.filePath);
      const next = records.filter(
        (r) => !(r.endpoint === info.endpoint && r.subscriptionId === info.subscriptionId),
      );
      const removed = next.length !== records.length;
      if (removed) this.persist(next, assertLockOwned);
      return removed;
    });
  }
}

export interface RevokeDeviceAndCleanupWebPushParams {
  store: Pick<HostBridgeStore, 'revokeDeviceWithEpochAsync'> &
    Partial<Pick<HostBridgeStore, 'clearPendingWebPushPurgeAsync' | 'clearPendingWebPushPurgeStatusAsync'>>;
  deviceId: string;
  coordinator?: WebPushSubscriptionCoordinator;
  stateDir: string;
}

export interface RevokeDeviceAndCleanupWebPushResult {
  revoked: boolean;
  revokedKeyEpoch?: number;
  webpushCleanupOk: boolean;
  webpushCleanupPending: boolean;
}

/** Shared generation-fenced revocation + WebPush cleanup for daemon and CLI. */
export async function revokeDeviceAndCleanupWebPush(
  params: RevokeDeviceAndCleanupWebPushParams,
): Promise<RevokeDeviceAndCleanupWebPushResult> {
  const { store, deviceId, stateDir } = params;
  const { revoked, revokedKeyEpoch } = await store.revokeDeviceWithEpochAsync(deviceId);
  const coordinator = params.coordinator ?? new WebPushSubscriptionCoordinator(stateDir);
  if (!revoked || revokedKeyEpoch === undefined) {
    return { revoked, revokedKeyEpoch, webpushCleanupOk: true, webpushCleanupPending: false };
  }
  try {
    coordinator.recordRevocation(deviceId, revokedKeyEpoch);
    await coordinator.removeSubscriptionsUpToEpoch(deviceId, revokedKeyEpoch);
  } catch {
    return { revoked, revokedKeyEpoch, webpushCleanupOk: false, webpushCleanupPending: true };
  }
  if (store.clearPendingWebPushPurgeStatusAsync) {
    try {
      const clearStatus = await store.clearPendingWebPushPurgeStatusAsync(deviceId, revokedKeyEpoch);
      return {
        revoked,
        revokedKeyEpoch,
        webpushCleanupOk: true,
        webpushCleanupPending: clearStatus === 'superseded',
      };
    } catch {
      return { revoked, revokedKeyEpoch, webpushCleanupOk: false, webpushCleanupPending: true };
    }
  }
  if (store.clearPendingWebPushPurgeAsync) {
    try {
      const cleared = await store.clearPendingWebPushPurgeAsync(deviceId, revokedKeyEpoch);
      return {
        revoked,
        revokedKeyEpoch,
        webpushCleanupOk: true,
        webpushCleanupPending: !cleared,
      };
    } catch {
      return { revoked, revokedKeyEpoch, webpushCleanupOk: false, webpushCleanupPending: true };
    }
  }
  return { revoked, revokedKeyEpoch, webpushCleanupOk: false, webpushCleanupPending: true };
}
