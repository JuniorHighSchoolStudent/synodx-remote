import {
  assertUsableX25519PublicKey,
  assertValidRelayWsUrl,
  decodeRelayTicketPayloadUnsafe,
  verifyHostRotationProof,
  type DeviceRole,
  type ExportedX25519KeyPair,
  type PairingBundleV1,
} from '@synodx/protocol';
import { getDefaultStorage, loadSavedProfile, type StorageLike } from './keyStore.js';
import type { ConnectionProfile, LockManagerLike, TransportIdentityKey } from './transport.js';

export const HOST_BOOK_STORAGE_KEY = 'synodx_remote_hosts_v1';
export const HOST_BOOK_SCHEMA = 'synodx-host-book/1';
export const MAX_SAVED_HOSTS = 20;
export const HOST_BOOK_LOCK_NAME = 'synodx-remote-host-book';

const LEGACY_PROFILE_STORAGE_KEY = 'synodx_remote_profile_v1';
const VALID_ROLES = new Set<DeviceRole>(['viewer', 'operator', 'owner']);
const inProcessHostBookLocks = new Map<unknown, Promise<void>>();

export interface HostBookMutationOptions {
  storage?: StorageLike;
  locks?: LockManagerLike;
  beforePersistHook?: () => Promise<void>;
  shouldCommit?: () => boolean;
}

export async function withHostBookLock<T>(
  storage: StorageLike | null,
  locks: LockManagerLike | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  const injected = locks ?? (globalThis as unknown as { navigator?: { locks?: LockManagerLike } }).navigator?.locks;
  if (injected && typeof injected.request === 'function') {
    return injected.request(HOST_BOOK_LOCK_NAME, fn);
  }
  const key = storage ?? globalThis;
  const previous = inProcessHostBookLocks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const tail = previous.then(() => current);
  inProcessHostBookLocks.set(key, tail);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (inProcessHostBookLocks.get(key) === tail) inProcessHostBookLocks.delete(key);
  }
}

export class HostBookStorageError extends Error {
  readonly code = 'host_book_storage_error';

  constructor(message = 'host_book_storage_error') {
    super(message);
    this.name = 'HostBookStorageError';
  }
}

export interface SavedHostEntry {
  id: string;
  label: string;
  profile: ConnectionProfile;
  lastUsedAt: number;
}

export interface HostProfileBook {
  schema: typeof HOST_BOOK_SCHEMA;
  revision: number;
  activeId: string | null;
  hosts: SavedHostEntry[];
}

type StoredHostProfileBook = Omit<HostProfileBook, 'revision'> & { revision?: number };

function emptyHostProfileBook(): HostProfileBook {
  return { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: null, hosts: [] };
}

export function deriveHostEntryId(profile: ConnectionProfile): string {
  if (profile.mode === 'direct_http') {
    return `direct:${profile.hostId}:${profile.directBaseUrl}`;
  }
  return `relay:${profile.hostId}:${profile.hostPublicKey || profile.relayWsUrl}`;
}

export function transportIdentityOf(profile: ConnectionProfile): TransportIdentityKey {
  return {
    hostId: profile.hostId,
    deviceId: profile.deviceId,
    hostPublicKey: profile.hostPublicKey,
    keyEpoch: profile.keyEpoch ?? 1,
  };
}

export function sameTransportIdentity(
  a: Pick<ConnectionProfile, 'hostId' | 'deviceId' | 'hostPublicKey' | 'keyEpoch'>,
  b: Pick<ConnectionProfile, 'hostId' | 'deviceId' | 'hostPublicKey' | 'keyEpoch'>,
): boolean {
  return a.hostId === b.hostId
    && a.deviceId === b.deviceId
    && a.hostPublicKey === b.hostPublicKey
    && (a.keyEpoch ?? 1) === (b.keyEpoch ?? 1);
}

function isValidOptionalS7Fields(record: Record<string, unknown>): boolean {
  if (record.hostKeyEpoch !== undefined && (!Number.isSafeInteger(record.hostKeyEpoch) || (record.hostKeyEpoch as number) < 1)) {
    return false;
  }
  if (record.issuedTtlSec !== undefined && (!Number.isSafeInteger(record.issuedTtlSec) || (record.issuedTtlSec as number) < 1)) {
    return false;
  }
  if (record.role !== undefined && !VALID_ROLES.has(record.role as DeviceRole)) return false;
  if (record.allowedProjects !== undefined && record.allowedProjects !== null) {
    if (!Array.isArray(record.allowedProjects) || !record.allowedProjects.every((v) => typeof v === 'string' && v.trim().length > 0)) {
      return false;
    }
  }
  if (record.accessRevision !== undefined && (!Number.isSafeInteger(record.accessRevision) || (record.accessRevision as number) < 0)) {
    return false;
  }
  return true;
}

function isConnectionProfile(value: unknown): value is ConnectionProfile {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  if (record.mode !== 'relay_e2ee' && record.mode !== 'direct_http') return false;
  const requiredStrings = [
    'hostId',
    'deviceId',
    'relayWsUrl',
    'relayTicket',
    'hostPublicKey',
    'clientPrivateKeyPkcs8',
    'directBaseUrl',
    'directToken',
  ];
  for (const key of requiredStrings) {
    if (typeof record[key] !== 'string') return false;
  }
  if (record.clientPublicKey !== undefined && typeof record.clientPublicKey !== 'string') return false;
  if (record.keyEpoch !== undefined && (typeof record.keyEpoch !== 'number' || !Number.isFinite(record.keyEpoch))) {
    return false;
  }
  return isValidOptionalS7Fields(record);
}

function isSavedHostEntry(value: unknown): value is SavedHostEntry {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  if (typeof record.id !== 'string' || record.id.length === 0) return false;
  if (typeof record.label !== 'string') return false;
  if (typeof record.lastUsedAt !== 'number' || !Number.isFinite(record.lastUsedAt)) return false;
  return isConnectionProfile(record.profile);
}

function isHostProfileBook(value: unknown): value is StoredHostProfileBook {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  if (record.schema !== HOST_BOOK_SCHEMA) return false;
  if (record.revision !== undefined && (typeof record.revision !== 'number' || !Number.isFinite(record.revision) || record.revision < 0)) {
    return false;
  }
  if (record.activeId !== null && typeof record.activeId !== 'string') return false;
  if (!Array.isArray(record.hosts) || !record.hosts.every(isSavedHostEntry)) return false;
  if (record.activeId !== null && !record.hosts.some((entry) => entry.id === record.activeId)) return false;
  return true;
}

function loadLegacyHostBook(storage: StorageLike): HostProfileBook {
  const legacy = loadSavedProfile(storage);
  if (!legacy) return emptyHostProfileBook();
  const profile = { ...legacy };
  const entry: SavedHostEntry = {
    id: deriveHostEntryId(profile),
    label: profile.hostId || 'default',
    profile,
    lastUsedAt: Date.now(),
  };
  return { schema: HOST_BOOK_SCHEMA, revision: 0, activeId: entry.id, hosts: [entry] };
}

export function loadHostProfileBook(storage?: StorageLike): HostProfileBook {
  const target = storage ?? getDefaultStorage();
  if (!target) return emptyHostProfileBook();
  let raw: string | null;
  try {
    raw = target.getItem(HOST_BOOK_STORAGE_KEY);
  } catch {
    return emptyHostProfileBook();
  }
  if (raw === null) return loadLegacyHostBook(target);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return emptyHostProfileBook();
  }
  return isHostProfileBook(parsed) ? { ...parsed, revision: parsed.revision ?? 0 } : emptyHostProfileBook();
}

export function assertFreshBookRevision(expectedRevision: number, storage?: StorageLike): void {
  const target = storage ?? getDefaultStorage();
  if (!target) return;
  let raw: string | null;
  try {
    raw = target.getItem(HOST_BOOK_STORAGE_KEY);
  } catch {
    return;
  }
  if (raw === null) return;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;
  const stored = parsed as Record<string, unknown>;
  if (typeof stored.revision !== 'number' || !Number.isFinite(stored.revision)) return;
  if (stored.revision !== expectedRevision) {
    throw new HostBookStorageError('host_book_stale_revision');
  }
}

export function saveHostProfileBook(book: HostProfileBook, storage?: StorageLike): void {
  const target = storage ?? getDefaultStorage();
  if (!target) throw new HostBookStorageError('host_book_storage_unavailable');
  let serialized: string;
  try {
    serialized = JSON.stringify(book);
  } catch {
    throw new HostBookStorageError('host_book_storage_write_failed');
  }
  try {
    target.setItem(HOST_BOOK_STORAGE_KEY, serialized);
  } catch {
    throw new HostBookStorageError('host_book_storage_write_failed');
  }
}

export function getActiveHostProfile(book: HostProfileBook): ConnectionProfile | null {
  if (book.activeId === null) return null;
  return book.hosts.find((entry) => entry.id === book.activeId)?.profile ?? null;
}

function evictHostOverflow(
  hosts: SavedHostEntry[],
  protectedIds: string | ReadonlySet<string>,
): { hosts: SavedHostEntry[]; overflowed: boolean } {
  const keep = typeof protectedIds === 'string' ? new Set([protectedIds]) : protectedIds;
  const result = [...hosts].sort((a, b) => b.lastUsedAt - a.lastUsedAt);
  while (result.length > MAX_SAVED_HOSTS) {
    let evictIndex = -1;
    let evictTime = Infinity;
    for (let index = 0; index < result.length; index += 1) {
      const candidate = result[index]!;
      if (keep.has(candidate.id)) continue;
      if (candidate.lastUsedAt < evictTime) {
        evictTime = candidate.lastUsedAt;
        evictIndex = index;
      }
    }
    if (evictIndex < 0) return { hosts: result, overflowed: true };
    result.splice(evictIndex, 1);
  }
  return { hosts: result, overflowed: false };
}

function computeUpsertedHostBook(
  book: HostProfileBook,
  profile: ConnectionProfile,
  options: { label?: string; nowMs?: number; protectedIds?: ReadonlySet<string> } = {},
): { book: HostProfileBook; overflowed: boolean } {
  const id = deriveHostEntryId(profile);
  const nowMs = options.nowMs ?? Date.now();
  const existing = book.hosts.find((entry) => entry.id === id);
  const label = options.label ?? existing?.label ?? (profile.hostId || 'host');
  const entry: SavedHostEntry = { id, label, profile: { ...profile }, lastUsedAt: nowMs };
  const merged = existing
    ? book.hosts.map((item) => (item.id === id ? entry : item))
    : [...book.hosts, entry];
  const keep = new Set<string>(options.protectedIds ?? []);
  keep.add(id);
  const evicted = evictHostOverflow(merged, keep);
  return {
    book: {
      schema: HOST_BOOK_SCHEMA,
      revision: book.revision + 1,
      activeId: id,
      hosts: evicted.hosts,
    },
    overflowed: evicted.overflowed,
  };
}

function computeSwitchedHostBook(book: HostProfileBook, entryId: string): HostProfileBook {
  const targetEntry = book.hosts.find((entry) => entry.id === entryId);
  if (!targetEntry) throw new HostBookStorageError('host_entry_not_found');
  const nowMs = Date.now();
  const hosts = book.hosts.map((entry) => (entry.id === entryId ? { ...entry, lastUsedAt: nowMs } : entry));
  return { schema: HOST_BOOK_SCHEMA, revision: book.revision + 1, activeId: entryId, hosts };
}

function computeRemovedHostBook(book: HostProfileBook, entryId: string): HostProfileBook {
  const hosts = book.hosts.filter((entry) => entry.id !== entryId);
  let activeId = book.activeId;
  if (activeId === entryId) {
    let mostRecent: SavedHostEntry | null = null;
    for (const entry of hosts) {
      if (!mostRecent || entry.lastUsedAt > mostRecent.lastUsedAt) mostRecent = entry;
    }
    activeId = mostRecent ? mostRecent.id : null;
  }
  return { schema: HOST_BOOK_SCHEMA, revision: book.revision + 1, activeId, hosts };
}

async function persistLockedHostBook(
  book: HostProfileBook,
  options: HostBookMutationOptions,
  compute: (stored: HostProfileBook) => HostProfileBook,
): Promise<HostProfileBook> {
  const target = options.storage ?? getDefaultStorage();
  return withHostBookLock(target, options.locks, async () => {
    const stored = loadHostProfileBook(target ?? undefined);
    if (stored.revision !== book.revision) throw new HostBookStorageError('host_book_stale_revision');
    assertFreshBookRevision(book.revision, target ?? undefined);
    if (options.beforePersistHook) await options.beforePersistHook();
    const current = loadHostProfileBook(target ?? undefined);
    if (current.revision !== stored.revision) throw new HostBookStorageError('host_book_stale_revision');
    const computed = compute(current);
    const next: HostProfileBook = { ...computed, revision: current.revision + 1 };
    if (options?.shouldCommit && !options.shouldCommit()) {
      throw new HostBookStorageError('host_book_mutation_aborted');
    }
    saveHostProfileBook(next, target ?? undefined);
    return next;
  });
}

export function upsertHostProfile(
  book: HostProfileBook,
  profile: ConnectionProfile,
  options: { label?: string; storage?: StorageLike; nowMs?: number } = {},
): HostProfileBook {
  assertFreshBookRevision(book.revision, options.storage);
  const next = computeUpsertedHostBook(book, profile, options).book;
  saveHostProfileBook(next, options.storage);
  return next;
}

export async function upsertHostProfileLocked(
  book: HostProfileBook,
  profile: ConnectionProfile,
  options: HostBookMutationOptions & { label?: string; nowMs?: number } = {},
): Promise<HostProfileBook> {
  return persistLockedHostBook(book, options, (stored) => computeUpsertedHostBook(stored, profile, options).book);
}

export function switchActiveHost(book: HostProfileBook, entryId: string, storage?: StorageLike): HostProfileBook {
  assertFreshBookRevision(book.revision, storage);
  const next = computeSwitchedHostBook(book, entryId);
  saveHostProfileBook(next, storage);
  return next;
}

export async function switchActiveHostLocked(
  book: HostProfileBook,
  entryId: string,
  options: HostBookMutationOptions = {},
): Promise<HostProfileBook> {
  return persistLockedHostBook(book, options, (stored) => computeSwitchedHostBook(stored, entryId));
}

export function removeHostProfile(book: HostProfileBook, entryId: string, storage?: StorageLike): HostProfileBook {
  assertFreshBookRevision(book.revision, storage);
  const next = computeRemovedHostBook(book, entryId);
  saveHostProfileBook(next, storage);
  return next;
}

export async function removeHostProfileLocked(
  book: HostProfileBook,
  entryId: string,
  options: HostBookMutationOptions = {},
): Promise<HostProfileBook> {
  return persistLockedHostBook(book, options, (stored) => computeRemovedHostBook(stored, entryId));
}

export function clearHostProfileBook(storage?: StorageLike): HostProfileBook {
  const target = storage ?? getDefaultStorage();
  const currentRev = loadHostProfileBook(target ?? undefined).revision;
  const cleared: HostProfileBook = {
    schema: HOST_BOOK_SCHEMA,
    revision: currentRev + 1,
    activeId: null,
    hosts: [],
  };
  saveHostProfileBook(cleared, target ?? undefined);
  try {
    target?.removeItem(LEGACY_PROFILE_STORAGE_KEY);
  } catch {
    // The authoritative empty book already guarantees legacy profiles cannot resurrect.
  }
  return cleared;
}

export async function clearHostProfileBookLocked(
  options: HostBookMutationOptions = {},
): Promise<HostProfileBook> {
  const target = options.storage ?? getDefaultStorage();
  return withHostBookLock(target, options.locks, async () => {
    if (options.beforePersistHook) await options.beforePersistHook();
    const currentRev = loadHostProfileBook(target ?? undefined).revision;
    const cleared: HostProfileBook = {
      schema: HOST_BOOK_SCHEMA,
      revision: currentRev + 1,
      activeId: null,
      hosts: [],
    };
    if (options.shouldCommit && !options.shouldCommit()) {
      throw new HostBookStorageError('host_book_mutation_aborted');
    }
    saveHostProfileBook(cleared, target ?? undefined);
    try {
      target?.removeItem(LEGACY_PROFILE_STORAGE_KEY);
    } catch {
      // The authoritative empty book already guarantees legacy profiles cannot resurrect.
    }
    return cleared;
  });
}

export interface RenewedTicketMergePatch {
  identity: TransportIdentityKey;
  relayTicket?: string;
  issuedTtlSec?: number;
  role?: DeviceRole;
  allowedProjects?: string[] | null;
  accessRevision?: number;
  hostKeyEpoch?: number;
}

export interface RenewedTicketMergeResult {
  updated: boolean;
  reason?: 'identity_not_found' | 'stale_access_revision';
  book: HostProfileBook;
  profile: ConnectionProfile | null;
}

export function mergeRenewedTicket(
  book: HostProfileBook,
  patch: RenewedTicketMergePatch,
): RenewedTicketMergeResult {
  const idx = book.hosts.findIndex(
    (entry) => entry.profile.mode === 'relay_e2ee' && sameTransportIdentity(entry.profile, patch.identity),
  );
  if (idx < 0) return { updated: false, reason: 'identity_not_found', book, profile: null };
  const target = book.hosts[idx]!;
  const prevRev = target.profile.accessRevision;
  if (prevRev !== undefined && patch.accessRevision !== undefined && patch.accessRevision < prevRev) {
    return { updated: false, reason: 'stale_access_revision', book, profile: target.profile };
  }
  const nextProfile: ConnectionProfile = {
    ...target.profile,
    ...(patch.relayTicket !== undefined ? { relayTicket: patch.relayTicket } : {}),
    ...(patch.issuedTtlSec !== undefined ? { issuedTtlSec: patch.issuedTtlSec } : {}),
    ...(patch.role !== undefined ? { role: patch.role } : {}),
    ...(patch.allowedProjects !== undefined ? { allowedProjects: patch.allowedProjects } : {}),
    ...(patch.accessRevision !== undefined ? { accessRevision: patch.accessRevision } : {}),
    ...(patch.hostKeyEpoch !== undefined ? { hostKeyEpoch: patch.hostKeyEpoch } : {}),
  };
  const hosts = book.hosts.map((entry, i) => (i === idx ? { ...entry, profile: nextProfile } : entry));
  return {
    updated: true,
    book: { ...book, revision: book.revision + 1, hosts },
    profile: nextProfile,
  };
}

export async function mergeRenewedTicketLocked(
  patch: RenewedTicketMergePatch,
  options: HostBookMutationOptions = {},
): Promise<RenewedTicketMergeResult> {
  const target = options.storage ?? getDefaultStorage();
  return withHostBookLock(target, options.locks, async () => {
    if (options.beforePersistHook) await options.beforePersistHook();
    const current = loadHostProfileBook(target ?? undefined);
    const merged = mergeRenewedTicket(current, patch);
    if (!merged.updated) return merged;
    if (options.shouldCommit && !options.shouldCommit()) {
      throw new HostBookStorageError('host_book_mutation_aborted');
    }
    saveHostProfileBook(merged.book, target ?? undefined);
    return merged;
  });
}

export interface ImportPairingContinuityOptions extends HostBookMutationOptions {
  bundle: PairingBundleV1;
  deviceKeys: ExportedX25519KeyPair;
  nowMs?: number;
}

export type ImportPairingContinuityResult =
  | {
      ok: true;
      mode: 'verified_rotation_replaced';
      profile: ConnectionProfile;
      book: HostProfileBook;
      replacedEntryId: string;
      replacedProfile: ConnectionProfile;
      unresolvedPredecessors: [];
    }
  | {
      ok: true;
      mode: 'fresh_recovery_pending_retirement' | 'upserted';
      profile: ConnectionProfile;
      book: HostProfileBook;
      replacedEntryId: null;
      replacedProfile: null;
      unresolvedPredecessors: SavedHostEntry[];
    }
  | {
      ok: false;
      error:
        | 'invalid_rotation_proof'
        | 'rotation_destination_collision'
        | 'host_book_capacity_full'
        | 'host_book_mutation_aborted';
      unresolvedPredecessors?: SavedHostEntry[];
    };

async function buildImportedRelayProfile(
  bundle: PairingBundleV1,
  deviceKeys: ExportedX25519KeyPair,
  existing: ConnectionProfile | null,
): Promise<ConnectionProfile> {
  const normalizedRelayUrl = assertValidRelayWsUrl(bundle.relay_ws_url);
  await assertUsableX25519PublicKey(deviceKeys.privateKeyPkcs8, bundle.host_pubkey);
  const ticketPayload = decodeRelayTicketPayloadUnsafe(bundle.relay_ticket);
  const derivedIssuedTtl = ticketPayload?.iat !== undefined && ticketPayload.exp > ticketPayload.iat
    ? ticketPayload.exp - ticketPayload.iat
    : undefined;
  return {
    mode: 'relay_e2ee',
    hostId: bundle.host_id,
    deviceId: bundle.device_id,
    keyEpoch: bundle.key_epoch,
    ...(bundle.host_key_epoch !== undefined ? { hostKeyEpoch: bundle.host_key_epoch } : {}),
    ...(derivedIssuedTtl !== undefined ? { issuedTtlSec: derivedIssuedTtl } : {}),
    ...(ticketPayload?.role ? { role: ticketPayload.role } : {}),
    relayWsUrl: normalizedRelayUrl,
    hostPublicKey: bundle.host_pubkey,
    relayTicket: bundle.relay_ticket,
    clientPrivateKeyPkcs8: deviceKeys.privateKeyPkcs8,
    clientPublicKey: deviceKeys.publicKey,
    directBaseUrl: existing?.directBaseUrl ?? '',
    directToken: existing?.directToken ?? '',
  };
}

function findRotationPredecessors(book: HostProfileBook, bundle: PairingBundleV1): SavedHostEntry[] {
  return book.hosts.filter(
    (entry) =>
      entry.profile.mode === 'relay_e2ee'
      && entry.profile.hostId === bundle.host_id
      && entry.profile.deviceId === bundle.device_id
      && entry.profile.hostPublicKey === bundle.previous_host_pubkey,
  );
}

function replaceHostEntryInBook(
  book: HostProfileBook,
  prev: SavedHostEntry,
  imported: ConnectionProfile,
  nowMs: number,
): HostProfileBook {
  const nextId = deriveHostEntryId(imported);
  const nextEntry: SavedHostEntry = {
    id: nextId,
    label: prev.label,
    profile: { ...imported },
    lastUsedAt: nowMs,
  };
  const remaining = book.hosts.filter((entry) => entry.id !== prev.id && entry.id !== nextId);
  return {
    schema: HOST_BOOK_SCHEMA,
    revision: book.revision + 1,
    activeId: nextId,
    hosts: evictHostOverflow([...remaining, nextEntry], nextId).hosts,
  };
}

export async function importPairingBundleWithContinuity(
  options: ImportPairingContinuityOptions,
): Promise<ImportPairingContinuityResult> {
  const target = options.storage ?? getDefaultStorage();
  const preExisting = getActiveHostProfile(loadHostProfileBook(target ?? undefined));
  const imported = await buildImportedRelayProfile(options.bundle, options.deviceKeys, preExisting);
  const nextId = deriveHostEntryId(imported);
  const nowMs = options.nowMs ?? Date.now();
  return withHostBookLock(target, options.locks, async () => {
    if (options.beforePersistHook) await options.beforePersistHook();
    const current = loadHostProfileBook(target ?? undefined);
    const hasProof = Boolean(
      options.bundle.rotation_proof && options.bundle.previous_host_pubkey && options.bundle.host_key_epoch !== undefined,
    );
    if (hasProof) {
      const matching = findRotationPredecessors(current, options.bundle);
      if (matching.length === 1) {
        const prev = matching[0]!;
        const prevHostEpoch = prev.profile.hostKeyEpoch ?? 1;
        const prevDeviceEpoch = prev.profile.keyEpoch ?? 1;
        if (options.bundle.host_key_epoch! <= prevHostEpoch || options.bundle.key_epoch <= prevDeviceEpoch) {
          return { ok: false, error: 'invalid_rotation_proof' };
        }
        if (current.hosts.some((entry) => entry.id === nextId && entry.id !== prev.id)) {
          return { ok: false, error: 'rotation_destination_collision' };
        }
        const verified = await verifyHostRotationProof({
          clientPrivateKeyPkcs8: options.deviceKeys.privateKeyPkcs8,
          previousHostPubkey: prev.profile.hostPublicKey,
          bundle: options.bundle,
        });
        if (!verified) return { ok: false, error: 'invalid_rotation_proof' };
        const nextBook = replaceHostEntryInBook(current, prev, imported, nowMs);
        if (options.shouldCommit && !options.shouldCommit()) {
          return { ok: false, error: 'host_book_mutation_aborted' };
        }
        saveHostProfileBook(nextBook, target ?? undefined);
        return {
          ok: true,
          mode: 'verified_rotation_replaced',
          profile: imported,
          book: nextBook,
          replacedEntryId: prev.id,
          replacedProfile: prev.profile,
          unresolvedPredecessors: [],
        };
      }
    }
    const unresolvedPredecessors = current.hosts.filter(
      (entry) =>
        entry.profile.mode === 'relay_e2ee'
        && entry.id !== nextId
        && entry.profile.hostId === options.bundle.host_id,
    );
    const protectedIds = new Set<string>([nextId, ...unresolvedPredecessors.map((entry) => entry.id)]);
    const upserted = computeUpsertedHostBook(current, imported, { nowMs, protectedIds });
    if (upserted.overflowed) {
      return { ok: false, error: 'host_book_capacity_full', unresolvedPredecessors };
    }
    if (options.shouldCommit && !options.shouldCommit()) {
      return { ok: false, error: 'host_book_mutation_aborted' };
    }
    saveHostProfileBook(upserted.book, target ?? undefined);
    return {
      ok: true,
      mode: unresolvedPredecessors.length > 0 ? 'fresh_recovery_pending_retirement' : 'upserted',
      profile: imported,
      book: upserted.book,
      replacedEntryId: null,
      replacedProfile: null,
      unresolvedPredecessors,
    };
  });
}
