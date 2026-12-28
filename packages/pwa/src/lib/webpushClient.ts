import {
  WEBPUSH_SUBSCRIBE_PATH,
  WEBPUSH_UNSUBSCRIBE_PATH,
  WEBPUSH_VAPID_KEY_PATH,
  fromBase64Url,
  toBase64Url,
} from '@synodx/protocol';
import type { StorageLike } from './keyStore.js';
import type { ConnectionProfile, RemoteTransport } from './transport.js';

export const WEBPUSH_OWNER_STORAGE_KEY = 'synodx_remote_webpush_owner_v1';

export interface WebPushOwnerRecord {
  entryId: string;
  hostId: string;
  deviceId: string;
  clientPublicKey: string;
  keyEpoch: number;
  applicationServerKey: string;
  endpoint: string;
}

export interface PushSubscriptionOptionsLike {
  applicationServerKey?: ArrayBuffer | Uint8Array | null;
}

export interface PushSubscriptionJSONLike {
  endpoint?: string;
  keys?: { p256dh?: string; auth?: string };
}

export interface PushSubscriptionLike {
  endpoint: string;
  options?: PushSubscriptionOptionsLike | null;
  getKey?(name: 'p256dh' | 'auth'): ArrayBuffer | null;
  toJSON?(): PushSubscriptionJSONLike;
  unsubscribe?(): Promise<boolean>;
}

export interface PushManagerLike {
  getSubscription(): Promise<PushSubscriptionLike | null>;
  subscribe(options: { userVisibleOnly: boolean; applicationServerKey: Uint8Array }): Promise<PushSubscriptionLike>;
}

export interface PushRegistrationLike {
  pushManager: PushManagerLike;
}

export interface WebPushHostBookLike {
  hosts: Array<{ id: string; profile: ConnectionProfile }>;
}

export interface EnableWebPushArgs {
  transport: RemoteTransport;
  registration: PushRegistrationLike | null;
  entryId: string;
  profile: ConnectionProfile;
  storage?: StorageLike;
  unsubscribeOldHost?: (owner: WebPushOwnerRecord) => Promise<void> | void;
  oldHostCleanupTimeoutMs?: number;
  shouldAbort?: () => boolean;
}

export type EnableWebPushResult =
  | { ok: true; owner: WebPushOwnerRecord }
  | {
      ok: false;
      error:
        | 'webpush_unsupported_in_direct_mode'
        | 'vapid_key_unavailable'
        | 'notification_permission_denied'
        | 'registration_unavailable'
        | 'subscribe_failed'
        | 'owner_persist_failed'
        | 'operation_aborted';
    };

export interface ReconcileWebPushOwnerArgs {
  hostBook: WebPushHostBookLike;
  registration: PushRegistrationLike | null;
  storage?: StorageLike;
}

export interface WebPushCleanupArgs {
  transport?: RemoteTransport | null;
  registration: PushRegistrationLike | null;
  storage?: StorageLike;
  owner?: WebPushOwnerRecord | null;
  entryId?: string;
  profile?: ConnectionProfile;
}

export interface WebPushCleanupResult {
  cleared: boolean;
  unsubscribed: boolean;
  storageError?: boolean;
}

interface StorageLockState {
  locked: boolean;
  waiters: Array<() => void>;
}

const storageLockStates = new WeakMap<StorageLike, StorageLockState>();
const defaultStorageLockState: StorageLockState = { locked: false, waiters: [] };

function withWebPushStorageLock<T>(storage: StorageLike | undefined, fn: () => Promise<T>): Promise<T> {
  const key = resolveStorage(storage) ?? undefined;
  const state = key
    ? (storageLockStates.get(key) ?? { locked: false, waiters: [] })
    : defaultStorageLockState;
  if (key) storageLockStates.set(key, state);
  const run = (): Promise<T> => {
    state.locked = true;
    try {
      return Promise.resolve(fn()).finally(() => {
        const next = state.waiters.shift();
        if (next) next();
        else state.locked = false;
      });
    } catch (err) {
      state.locked = false;
      return Promise.reject(err);
    }
  };
  if (!state.locked) return run();
  return new Promise<T>((resolve, reject) => {
    state.waiters.push(() => { run().then(resolve, reject); });
  });
}

async function runBounded<T>(promise: Promise<T>, timeoutMs: number): Promise<T | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<undefined>((resolve) => {
        timer = setTimeout(() => resolve(undefined), timeoutMs);
      }),
    ]);
  } catch {
    return undefined;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export function urlBase64ToUint8Array(base64url: string): Uint8Array {
  try {
    return fromBase64Url(base64url);
  } catch {
    return new Uint8Array(0);
  }
}

export function bytesEqual(a: Uint8Array | ArrayBuffer | null | undefined, b: Uint8Array): boolean {
  if (!a || b.length === 0) return false;
  const left = a instanceof Uint8Array ? a : new Uint8Array(a);
  if (left.length !== b.length) return false;
  for (let i = 0; i < left.length; i += 1) {
    if (left[i] !== b[i]) return false;
  }
  return true;
}

function resolveStorage(storage?: StorageLike): StorageLike | null {
  if (storage) return storage;
  try {
    if (typeof window !== 'undefined' && window.localStorage) return window.localStorage;
  } catch {
    // Storage access denied.
  }
  return null;
}

export function readWebPushOwner(storage?: StorageLike): WebPushOwnerRecord | null {
  const target = resolveStorage(storage);
  if (!target) return null;
  let raw: string | null;
  try {
    raw = target.getItem(WEBPUSH_OWNER_STORAGE_KEY);
  } catch {
    return null;
  }
  if (!raw) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const rec = parsed as Record<string, unknown>;
  const stringFields = ['entryId', 'hostId', 'deviceId', 'clientPublicKey', 'applicationServerKey', 'endpoint'];
  if (!stringFields.every((field) => typeof rec[field] === 'string' && (rec[field] as string).length > 0)) return null;
  if (!Number.isSafeInteger(rec.keyEpoch) || (rec.keyEpoch as number) < 1) return null;
  return rec as unknown as WebPushOwnerRecord;
}

export function sameWebPushOwner(a: WebPushOwnerRecord, b: WebPushOwnerRecord): boolean {
  return a.entryId === b.entryId
    && a.hostId === b.hostId
    && a.deviceId === b.deviceId
    && a.clientPublicKey === b.clientPublicKey
    && a.keyEpoch === b.keyEpoch
    && a.applicationServerKey === b.applicationServerKey
    && a.endpoint === b.endpoint;
}

export function saveWebPushOwner(record: WebPushOwnerRecord, storage?: StorageLike): boolean {
  const target = resolveStorage(storage);
  if (!target) return false;
  try {
    target.setItem(WEBPUSH_OWNER_STORAGE_KEY, JSON.stringify(record));
  } catch {
    return false;
  }
  const persisted = readWebPushOwner(storage);
  return persisted !== null && sameWebPushOwner(persisted, record);
}

export function clearWebPushOwner(storage?: StorageLike): boolean {
  const target = resolveStorage(storage);
  if (!target) return false;
  try {
    target.removeItem(WEBPUSH_OWNER_STORAGE_KEY);
  } catch {
    return false;
  }
  try {
    return target.getItem(WEBPUSH_OWNER_STORAGE_KEY) === null;
  } catch {
    return false;
  }
}

export function clearWebPushOwnerIfMatching(
  expected: WebPushOwnerRecord,
  storage?: StorageLike,
): 'cleared' | 'mismatch' | 'storage_error' {
  const target = resolveStorage(storage);
  if (!target) return 'storage_error';
  try {
    if (target.getItem(WEBPUSH_OWNER_STORAGE_KEY) === null) return 'mismatch';
  } catch {
    return 'storage_error';
  }
  const current = readWebPushOwner(storage);
  if (!current || !sameWebPushOwner(current, expected)) return 'mismatch';
  return clearWebPushOwner(storage) ? 'cleared' : 'storage_error';
}

function cleanupOutcome(
  outcome: 'cleared' | 'mismatch' | 'storage_error',
  unsubscribed: boolean,
): WebPushCleanupResult {
  if (outcome === 'storage_error') return { cleared: false, unsubscribed, storageError: true };
  return { cleared: outcome === 'cleared', unsubscribed };
}

function sameOwnerOrNull(current: WebPushOwnerRecord | null, expected: WebPushOwnerRecord | null): boolean {
  if (expected === null) return current === null;
  return current !== null && sameWebPushOwner(current, expected);
}

function ownerStillCurrent(storage: StorageLike | undefined, expected: WebPushOwnerRecord): boolean {
  if (!resolveStorage(storage)) return true;
  const current = readWebPushOwner(storage);
  return current !== null && sameWebPushOwner(current, expected);
}

async function runBoundedOldHostCleanup(
  owner: WebPushOwnerRecord,
  cleanup: ((owner: WebPushOwnerRecord) => Promise<void> | void) | undefined,
  timeoutMs: number,
): Promise<void> {
  if (!cleanup) return;
  await runBounded(Promise.resolve().then(() => cleanup(owner)), timeoutMs);
}

function ownerMatchesProfile(owner: WebPushOwnerRecord, entryId: string, profile: ConnectionProfile): boolean {
  return owner.entryId === entryId
    && owner.hostId === profile.hostId
    && owner.deviceId === profile.deviceId
    && owner.clientPublicKey === (profile.clientPublicKey ?? '')
    && owner.keyEpoch === (profile.keyEpoch ?? 1);
}

export async function getExistingSubscription(registration: PushRegistrationLike | null): Promise<PushSubscriptionLike | null> {
  if (!registration) return null;
  try {
    return await registration.pushManager.getSubscription();
  } catch {
    return null;
  }
}

export async function safeUnsubscribe(sub: PushSubscriptionLike | null): Promise<boolean> {
  if (!sub || typeof sub.unsubscribe !== 'function') return false;
  try {
    return (await sub.unsubscribe()) === true;
  } catch {
    return false;
  }
}

function encodeKeyBuffer(buffer: ArrayBuffer | null): string {
  return buffer ? toBase64Url(new Uint8Array(buffer)) : '';
}

function subscriptionPayload(sub: PushSubscriptionLike): { endpoint: string; keys: { p256dh: string; auth: string } } {
  const json = typeof sub.toJSON === 'function' ? sub.toJSON() : null;
  const p256dh = json?.keys?.p256dh ?? (sub.getKey ? encodeKeyBuffer(sub.getKey('p256dh')) : '');
  const auth = json?.keys?.auth ?? (sub.getKey ? encodeKeyBuffer(sub.getKey('auth')) : '');
  return { endpoint: sub.endpoint, keys: { p256dh, auth } };
}

async function resolveVapidKey(transport: RemoteTransport): Promise<string | null> {
  let res: { status: number; body: unknown };
  try {
    res = await transport.request('GET', WEBPUSH_VAPID_KEY_PATH);
  } catch {
    return null;
  }
  if (res.status !== 200 || !res.body || typeof res.body !== 'object' || Array.isArray(res.body)) return null;
  const body = res.body as { enabled?: unknown; public_key?: unknown };
  if (body.enabled !== true || typeof body.public_key !== 'string' || !body.public_key) return null;
  return urlBase64ToUint8Array(body.public_key).length > 0 ? body.public_key : null;
}

async function ensureNotificationGranted(): Promise<boolean> {
  const notification = (globalThis as unknown as {
    Notification?: { permission?: string; requestPermission?: () => Promise<string> };
  }).Notification;
  if (!notification || typeof notification.requestPermission !== 'function') return false;
  let permission = notification.permission;
  if (permission === 'default') {
    try {
      permission = await notification.requestPermission();
    } catch {
      return false;
    }
  }
  return permission === 'granted';
}

async function postSubscribe(transport: RemoteTransport, sub: PushSubscriptionLike): Promise<boolean> {
  try {
    const res = await transport.request('POST', WEBPUSH_SUBSCRIBE_PATH, { body: subscriptionPayload(sub) });
    return res.status >= 200 && res.status <= 299;
  } catch {
    return false;
  }
}

async function postUnsubscribe(transport: RemoteTransport | null | undefined, endpoint: string): Promise<void> {
  if (!transport) return;
  try {
    await transport.request('POST', WEBPUSH_UNSUBSCRIBE_PATH, { body: { endpoint } });
  } catch {
    // Best-effort cleanup when the old host is offline or removed.
  }
}

function buildOwnerRecord(
  args: EnableWebPushArgs,
  sub: PushSubscriptionLike,
  applicationServerKey: string,
): WebPushOwnerRecord {
  return {
    entryId: args.entryId,
    hostId: args.profile.hostId,
    deviceId: args.profile.deviceId,
    clientPublicKey: args.profile.clientPublicKey ?? '',
    keyEpoch: args.profile.keyEpoch ?? 1,
    applicationServerKey,
    endpoint: sub.endpoint,
  };
}

function isInvalidStateError(err: unknown): boolean {
  if (err instanceof Error && err.name === 'InvalidStateError') return true;
  return (err as { name?: unknown } | null)?.name === 'InvalidStateError';
}

function subscribeWithVapid(
  registration: PushRegistrationLike,
  vapidBytes: Uint8Array,
): Promise<PushSubscriptionLike> {
  return registration.pushManager.subscribe({
    userVisibleOnly: true, applicationServerKey: vapidBytes,
  });
}

function clearOwnerWhenExistingGone(
  initialOwner: WebPushOwnerRecord | null,
  existing: PushSubscriptionLike | null,
  existingUnsubscribed: boolean,
  storage: EnableWebPushArgs['storage'],
): void {
  if (initialOwner && (existing === null || existingUnsubscribed)) {
    clearWebPushOwnerIfMatching(initialOwner, storage);
  }
}

type ConfirmUnsubscribeOutcome =
  | { status: 'absent' }
  | { status: 'replaced'; replacementEndpoint: string }
  | { status: 'still_active' };

async function confirmExistingUnsubscribed(
  registration: PushRegistrationLike,
  existing: PushSubscriptionLike,
): Promise<ConfirmUnsubscribeOutcome> {
  if (await safeUnsubscribe(existing)) return { status: 'absent' };
  try {
    const current = await registration.pushManager.getSubscription();
    if (current === null) return { status: 'absent' };
    if (current.endpoint !== existing.endpoint) {
      return { status: 'replaced', replacementEndpoint: current.endpoint };
    }
    return { status: 'still_active' };
  } catch {
    return { status: 'still_active' };
  }
}

async function rollbackTakeover(
  args: EnableWebPushArgs,
  active: PushSubscriptionLike,
  existing: PushSubscriptionLike | null,
  existingUnsubscribed: boolean,
  initialOwner: WebPushOwnerRecord | null,
  timeoutMs: number,
  error: 'operation_aborted' | 'subscribe_failed' | 'owner_persist_failed',
  reusedExisting: boolean,
  compensateRemote: boolean,
): Promise<EnableWebPushResult> {
  if (compensateRemote) {
    await runBounded(postUnsubscribe(args.transport, active.endpoint), timeoutMs);
  }
  if (!reusedExisting) {
    await safeUnsubscribe(active);
  }
  clearOwnerWhenExistingGone(initialOwner, existing, existingUnsubscribed, args.storage);
  return { ok: false, error };
}

async function acquireTakeoverSubscription(
  registration: PushRegistrationLike,
  existing: PushSubscriptionLike | null,
  initialOwner: WebPushOwnerRecord | null,
  vapidBytes: Uint8Array,
  canMutate: () => boolean,
  storage: EnableWebPushArgs['storage'],
): Promise<
  | { active: PushSubscriptionLike; existingUnsubscribed: boolean; preservedEndpoint: string | null }
  | Extract<EnableWebPushResult, { ok: false }>
> {
  if (!canMutate()) return { ok: false, error: 'operation_aborted' };
  try {
    return {
      active: await subscribeWithVapid(registration, vapidBytes),
      existingUnsubscribed: false,
      preservedEndpoint: null,
    };
  } catch (err) {
    if (existing === null || !isInvalidStateError(err)) {
      clearOwnerWhenExistingGone(initialOwner, existing, false, storage);
      return { ok: false, error: 'subscribe_failed' };
    }
    if (!canMutate()) return { ok: false, error: 'operation_aborted' };
    const confirmed = await confirmExistingUnsubscribed(registration, existing);
    if (confirmed.status === 'still_active') {
      return { ok: false, error: !canMutate() ? 'operation_aborted' : 'subscribe_failed' };
    }
    const preservedEndpoint = confirmed.status === 'replaced' ? confirmed.replacementEndpoint : null;
    if (!canMutate()) {
      clearOwnerWhenExistingGone(initialOwner, existing, true, storage);
      return { ok: false, error: 'operation_aborted' };
    }
    try {
      return {
        active: await subscribeWithVapid(registration, vapidBytes),
        existingUnsubscribed: true,
        preservedEndpoint,
      };
    } catch {
      clearOwnerWhenExistingGone(initialOwner, existing, true, storage);
      return { ok: false, error: 'subscribe_failed' };
    }
  }
}

async function runTakeoverEnable(
  args: EnableWebPushArgs,
  registration: PushRegistrationLike,
  initialOwner: WebPushOwnerRecord | null,
  existing: PushSubscriptionLike | null,
  publicKey: string,
  vapidBytes: Uint8Array,
  canMutate: () => boolean,
): Promise<EnableWebPushResult> {
  const timeoutMs = args.oldHostCleanupTimeoutMs ?? 1500;
  const acquired = await acquireTakeoverSubscription(
    registration, existing, initialOwner, vapidBytes, canMutate, args.storage,
  );
  if ('error' in acquired) return acquired;
  const { active, existingUnsubscribed, preservedEndpoint } = acquired;
  const reusedExisting = (existing !== null && !existingUnsubscribed && active.endpoint === existing.endpoint)
    || (preservedEndpoint !== null && active.endpoint === preservedEndpoint);
  const sameHostPreexistingEndpoint = initialOwner !== null
    && ownerMatchesProfile(initialOwner, args.entryId, args.profile)
    && initialOwner.endpoint === active.endpoint;
  if (!canMutate()) {
    return rollbackTakeover(
      args, active, existing, existingUnsubscribed, initialOwner, timeoutMs,
      'operation_aborted', reusedExisting, false,
    );
  }
  const posted = await postSubscribe(args.transport, active);
  const mutable = canMutate();
  const nextOwner = buildOwnerRecord(args, active, publicKey);
  if (!posted || !mutable || !saveWebPushOwner(nextOwner, args.storage)) {
    const error = !mutable ? 'operation_aborted' : (!posted ? 'subscribe_failed' : 'owner_persist_failed');
    const compensateRemote = (posted || !reusedExisting) && !sameHostPreexistingEndpoint;
    return rollbackTakeover(
      args, active, existing, existingUnsubscribed, initialOwner, timeoutMs,
      error, reusedExisting, compensateRemote,
    );
  }
  if (initialOwner) await runBoundedOldHostCleanup(initialOwner, args.unsubscribeOldHost, timeoutMs);
  if (existing && !existingUnsubscribed && !reusedExisting) await safeUnsubscribe(existing);
  return { ok: true, owner: nextOwner };
}

async function doEnableWebPushForProfile(args: EnableWebPushArgs): Promise<EnableWebPushResult> {
  if (args.transport.capabilities?.webPushManagement !== true) {
    return { ok: false, error: 'webpush_unsupported_in_direct_mode' };
  }
  const registration = args.registration;
  if (!registration) return { ok: false, error: 'registration_unavailable' };
  const aborted = () => args.shouldAbort?.() === true;
  if (aborted()) return { ok: false, error: 'operation_aborted' };
  const initialOwner = readWebPushOwner(args.storage);
  const canMutate = () => !aborted() && sameOwnerOrNull(readWebPushOwner(args.storage), initialOwner);
  const publicKey = await resolveVapidKey(args.transport);
  if (aborted()) return { ok: false, error: 'operation_aborted' };
  if (!publicKey) return { ok: false, error: 'vapid_key_unavailable' };
  if (!(await ensureNotificationGranted())) return { ok: false, error: 'notification_permission_denied' };
  if (!canMutate()) return { ok: false, error: 'operation_aborted' };
  const existing = await getExistingSubscription(registration);
  if (!canMutate()) return { ok: false, error: 'operation_aborted' };
  const vapidBytes = urlBase64ToUint8Array(publicKey);
  const existingKey = existing?.options?.applicationServerKey;
  const keyMatches = existingKey != null
    ? bytesEqual(existingKey, vapidBytes)
    : (initialOwner !== null && initialOwner.applicationServerKey === publicKey);
  const alreadyOwned = initialOwner !== null
    && ownerMatchesProfile(initialOwner, args.entryId, args.profile)
    && existing !== null
    && existing.endpoint === initialOwner.endpoint
    && keyMatches;
  if (!alreadyOwned) {
    return runTakeoverEnable(args, registration, initialOwner, existing, publicKey, vapidBytes, canMutate);
  }
  const posted = await postSubscribe(args.transport, existing);
  const mutable = canMutate();
  if (!posted || !mutable) return { ok: false, error: mutable ? 'subscribe_failed' : 'operation_aborted' };
  const nextOwner = buildOwnerRecord(args, existing, publicKey);
  if (!saveWebPushOwner(nextOwner, args.storage)) return { ok: false, error: 'owner_persist_failed' };
  return { ok: true, owner: nextOwner };
}

export function enableWebPushForProfile(args: EnableWebPushArgs): Promise<EnableWebPushResult> {
  return withWebPushStorageLock(args.storage, () => doEnableWebPushForProfile(args));
}

async function doReconcileWebPushOwnerOnLoad(args: ReconcileWebPushOwnerArgs): Promise<WebPushCleanupResult> {
  const owner = readWebPushOwner(args.storage);
  if (!owner) return { cleared: false, unsubscribed: false };
  const entry = args.hostBook.hosts.find((h) => h.id === owner.entryId);
  const existing = await getExistingSubscription(args.registration);
  if (!ownerStillCurrent(args.storage, owner)) return { cleared: false, unsubscribed: false };
  const identityMatch = entry !== undefined && ownerMatchesProfile(owner, entry.id, entry.profile);
  const endpointMatch = existing !== null && existing.endpoint === owner.endpoint;
  const existingKey = existing?.options?.applicationServerKey;
  const keyMatch = existing !== null && (
    existingKey != null
      ? bytesEqual(existingKey, urlBase64ToUint8Array(owner.applicationServerKey))
      : true
  );
  if (identityMatch && endpointMatch && keyMatch) return { cleared: false, unsubscribed: false };
  const unsubscribed = !entry && existing !== null && existing.endpoint === owner.endpoint
    ? await safeUnsubscribe(existing)
    : false;
  return cleanupOutcome(clearWebPushOwnerIfMatching(owner, args.storage), unsubscribed);
}

export function reconcileWebPushOwnerOnLoad(args: ReconcileWebPushOwnerArgs): Promise<WebPushCleanupResult> {
  return withWebPushStorageLock(args.storage, () => doReconcileWebPushOwnerOnLoad(args));
}

async function cleanupWebPushOwner(args: WebPushCleanupArgs, owner: WebPushOwnerRecord): Promise<WebPushCleanupResult> {
  const existing = await getExistingSubscription(args.registration);
  if (!ownerStillCurrent(args.storage, owner)) return { cleared: false, unsubscribed: false };
  await postUnsubscribe(args.transport, owner.endpoint);
  if (!ownerStillCurrent(args.storage, owner)) return { cleared: false, unsubscribed: false };
  const unsubscribed = existing !== null && existing.endpoint === owner.endpoint
    ? await safeUnsubscribe(existing)
    : false;
  return cleanupOutcome(clearWebPushOwnerIfMatching(owner, args.storage), unsubscribed);
}

function doDisableWebPushForProfile(args: WebPushCleanupArgs): Promise<WebPushCleanupResult> {
  const owner = args.owner ?? readWebPushOwner(args.storage);
  if (!owner) return Promise.resolve({ cleared: false, unsubscribed: false });
  if (args.entryId !== undefined && owner.entryId !== args.entryId) {
    return Promise.resolve({ cleared: false, unsubscribed: false });
  }
  if (args.profile && !ownerMatchesProfile(owner, args.entryId ?? owner.entryId, args.profile)) {
    return Promise.resolve({ cleared: false, unsubscribed: false });
  }
  return cleanupWebPushOwner(args, owner);
}

export function disableWebPushForProfile(args: WebPushCleanupArgs): Promise<WebPushCleanupResult> {
  return withWebPushStorageLock(args.storage, () => doDisableWebPushForProfile(args));
}

function doCleanupWebPushOnHostRemoval(
  args: WebPushCleanupArgs & { entryId: string },
): Promise<WebPushCleanupResult> {
  const owner = args.owner ?? readWebPushOwner(args.storage);
  if (!owner || owner.entryId !== args.entryId) return Promise.resolve({ cleared: false, unsubscribed: false });
  return cleanupWebPushOwner(args, owner);
}

export function cleanupWebPushOnHostRemoval(
  args: WebPushCleanupArgs & { entryId: string },
): Promise<WebPushCleanupResult> {
  return withWebPushStorageLock(args.storage, () => doCleanupWebPushOnHostRemoval(args));
}
