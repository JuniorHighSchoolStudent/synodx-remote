import { getDefaultStorage, loadSavedProfile, type StorageLike } from './keyStore.js';
import type { ConnectionProfile, LockManagerLike } from './transport.js';

export const HOST_BOOK_STORAGE_KEY = 'synodx_remote_hosts_v1';
export const HOST_BOOK_SCHEMA = 'synodx-host-book/1';
export const MAX_SAVED_HOSTS = 20;
export const HOST_BOOK_LOCK_NAME = 'synodx-remote-host-book';

const LEGACY_PROFILE_STORAGE_KEY = 'synodx_remote_profile_v1';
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
  return true;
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

function computeUpsertedHostBook(
  book: HostProfileBook,
  profile: ConnectionProfile,
  options: { label?: string; nowMs?: number } = {},
): HostProfileBook {
  const id = deriveHostEntryId(profile);
  const nowMs = options.nowMs ?? Date.now();
  const existing = book.hosts.find((entry) => entry.id === id);
  const label = options.label ?? existing?.label ?? (profile.hostId || 'host');
  const entry: SavedHostEntry = { id, label, profile: { ...profile }, lastUsedAt: nowMs };
  let hosts = book.hosts.map((item) => (item.id === id ? entry : item));
  if (!existing) hosts = [...hosts, entry];
  hosts.sort((a, b) => b.lastUsedAt - a.lastUsedAt);
  while (hosts.length > MAX_SAVED_HOSTS) {
    let evictIndex = -1;
    let evictTime = Infinity;
    for (let index = 0; index < hosts.length; index += 1) {
      const candidate = hosts[index]!;
      if (candidate.id === id) continue;
      if (candidate.lastUsedAt < evictTime) {
        evictTime = candidate.lastUsedAt;
        evictIndex = index;
      }
    }
    if (evictIndex < 0) break;
    hosts.splice(evictIndex, 1);
  }
  return { schema: HOST_BOOK_SCHEMA, revision: book.revision + 1, activeId: id, hosts };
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
  const next = computeUpsertedHostBook(book, profile, options);
  saveHostProfileBook(next, options.storage);
  return next;
}

export async function upsertHostProfileLocked(
  book: HostProfileBook,
  profile: ConnectionProfile,
  options: HostBookMutationOptions & { label?: string; nowMs?: number } = {},
): Promise<HostProfileBook> {
  return persistLockedHostBook(book, options, (stored) => computeUpsertedHostBook(stored, profile, options));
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
