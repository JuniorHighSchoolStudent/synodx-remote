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
        | 'owner_persist_failed';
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

export function clearWebPushOwner(storage?: StorageLike): void {
  const target = resolveStorage(storage);
  if (!target) return;
  try {
    target.removeItem(WEBPUSH_OWNER_STORAGE_KEY);
  } catch {
    // Ignore storage failures.
  }
}

export function clearWebPushOwnerIfMatching(
  expected: WebPushOwnerRecord,
  storage?: StorageLike,
): boolean {
  if (!resolveStorage(storage)) return false;
  const current = readWebPushOwner(storage);
  if (current === null || !sameWebPushOwner(current, expected)) return false;
  clearWebPushOwner(storage);
  return true;
}

function ownerStillCurrent(storage: StorageLike | undefined, expected: WebPushOwnerRecord): boolean {
  if (!resolveStorage(storage)) return true;
  const current = readWebPushOwner(storage);
  return current !== null && sameWebPushOwner(current, expected);
}

function casClearOwner(expected: WebPushOwnerRecord, storage?: StorageLike): boolean {
  if (!resolveStorage(storage)) return true;
  return clearWebPushOwnerIfMatching(expected, storage);
}

async function runBoundedOldHostCleanup(
  owner: WebPushOwnerRecord,
  cleanup: ((owner: WebPushOwnerRecord) => Promise<void> | void) | undefined,
  timeoutMs: number,
): Promise<void> {
  if (!cleanup) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      Promise.resolve().then(() => cleanup(owner)),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, timeoutMs);
      }),
    ]);
  } catch {
    // Best-effort cleanup on an offline or removed old host.
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function ownerMatchesProfile(owner: WebPushOwnerRecord, entryId: string, profile: ConnectionProfile): boolean {
  return owner.entryId === entryId
    && owner.hostId === profile.hostId
    && owner.deviceId === profile.deviceId
    && owner.clientPublicKey === (profile.clientPublicKey ?? '')
    && owner.keyEpoch === (profile.keyEpoch ?? 1);
}

async function getExistingSubscription(registration: PushRegistrationLike | null): Promise<PushSubscriptionLike | null> {
  if (!registration) return null;
  try {
    return await registration.pushManager.getSubscription();
  } catch {
    return null;
  }
}

async function safeUnsubscribe(sub: PushSubscriptionLike | null): Promise<boolean> {
  if (!sub || typeof sub.unsubscribe !== 'function') return false;
  try {
    await sub.unsubscribe();
    return true;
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

export async function enableWebPushForProfile(args: EnableWebPushArgs): Promise<EnableWebPushResult> {
  if (args.transport.capabilities?.webPushManagement !== true) {
    return { ok: false, error: 'webpush_unsupported_in_direct_mode' };
  }
  const registration = args.registration;
  if (!registration) return { ok: false, error: 'registration_unavailable' };
  const publicKey = await resolveVapidKey(args.transport);
  if (!publicKey) return { ok: false, error: 'vapid_key_unavailable' };
  if (!(await ensureNotificationGranted())) return { ok: false, error: 'notification_permission_denied' };
  const existing = await getExistingSubscription(registration);
  const owner = readWebPushOwner(args.storage);
  const vapidBytes = urlBase64ToUint8Array(publicKey);
  const alreadyOwned = owner !== null
    && ownerMatchesProfile(owner, args.entryId, args.profile)
    && existing !== null
    && existing.endpoint === owner.endpoint
    && bytesEqual(existing.options?.applicationServerKey, vapidBytes);
  let active = existing;
  const tookOver = !alreadyOwned;
  if (alreadyOwned && existing) {
    if (!(await postSubscribe(args.transport, existing))) return { ok: false, error: 'subscribe_failed' };
  } else {
    if (owner) {
      await runBoundedOldHostCleanup(
        owner, args.unsubscribeOldHost, args.oldHostCleanupTimeoutMs ?? 1500,
      );
    }
    await safeUnsubscribe(existing);
    try {
      active = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: vapidBytes });
    } catch {
      return { ok: false, error: 'subscribe_failed' };
    }
    if (!(await postSubscribe(args.transport, active))) return { ok: false, error: 'subscribe_failed' };
  }
  if (!active) return { ok: false, error: 'subscribe_failed' };
  const nextOwner = buildOwnerRecord(args, active, publicKey);
  if (!saveWebPushOwner(nextOwner, args.storage)) {
    if (tookOver) {
      await postUnsubscribe(args.transport, active.endpoint);
      await safeUnsubscribe(active);
    }
    return { ok: false, error: 'owner_persist_failed' };
  }
  return { ok: true, owner: nextOwner };
}

export async function reconcileWebPushOwnerOnLoad(args: ReconcileWebPushOwnerArgs): Promise<WebPushCleanupResult> {
  const owner = readWebPushOwner(args.storage);
  if (!owner) return { cleared: false, unsubscribed: false };
  const entry = args.hostBook.hosts.find((h) => h.id === owner.entryId);
  const existing = await getExistingSubscription(args.registration);
  if (!ownerStillCurrent(args.storage, owner)) return { cleared: false, unsubscribed: false };
  const identityMatch = entry !== undefined && ownerMatchesProfile(owner, entry.id, entry.profile);
  const endpointMatch = existing !== null && existing.endpoint === owner.endpoint;
  const keyMatch = existing !== null
    && bytesEqual(existing.options?.applicationServerKey, urlBase64ToUint8Array(owner.applicationServerKey));
  if (identityMatch && endpointMatch && keyMatch) return { cleared: false, unsubscribed: false };
  const unsubscribed = !entry && existing !== null && existing.endpoint === owner.endpoint
    ? await safeUnsubscribe(existing)
    : false;
  const cleared = casClearOwner(owner, args.storage);
  return cleared ? { cleared: true, unsubscribed } : { cleared: false, unsubscribed: false };
}

async function cleanupWebPushOwner(args: WebPushCleanupArgs, owner: WebPushOwnerRecord): Promise<WebPushCleanupResult> {
  const existing = await getExistingSubscription(args.registration);
  if (!ownerStillCurrent(args.storage, owner)) return { cleared: false, unsubscribed: false };
  await postUnsubscribe(args.transport, owner.endpoint);
  if (!ownerStillCurrent(args.storage, owner)) return { cleared: false, unsubscribed: false };
  const unsubscribed = existing !== null && existing.endpoint === owner.endpoint
    ? await safeUnsubscribe(existing)
    : false;
  const cleared = casClearOwner(owner, args.storage);
  return cleared ? { cleared: true, unsubscribed } : { cleared: false, unsubscribed: false };
}

export async function disableWebPushForProfile(args: WebPushCleanupArgs): Promise<WebPushCleanupResult> {
  const owner = args.owner ?? readWebPushOwner(args.storage);
  if (!owner) return { cleared: false, unsubscribed: false };
  if (args.entryId !== undefined && owner.entryId !== args.entryId) return { cleared: false, unsubscribed: false };
  if (args.profile && !ownerMatchesProfile(owner, args.entryId ?? owner.entryId, args.profile)) {
    return { cleared: false, unsubscribed: false };
  }
  return cleanupWebPushOwner(args, owner);
}

export async function cleanupWebPushOnHostRemoval(
  args: WebPushCleanupArgs & { entryId: string },
): Promise<WebPushCleanupResult> {
  const owner = args.owner ?? readWebPushOwner(args.storage);
  if (!owner || owner.entryId !== args.entryId) return { cleared: false, unsubscribed: false };
  return cleanupWebPushOwner(args, owner);
}
