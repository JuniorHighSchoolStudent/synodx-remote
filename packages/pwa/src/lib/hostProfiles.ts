import { getDefaultStorage, loadSavedProfile, type StorageLike } from './keyStore.js';
import type { ConnectionProfile } from './transport.js';

export const HOST_BOOK_STORAGE_KEY = 'synodx_remote_hosts_v1';
export const HOST_BOOK_SCHEMA = 'synodx-host-book/1';
export const MAX_SAVED_HOSTS = 20;

const LEGACY_PROFILE_STORAGE_KEY = 'synodx_remote_profile_v1';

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
  activeId: string | null;
  hosts: SavedHostEntry[];
}

function emptyHostProfileBook(): HostProfileBook {
  return { schema: HOST_BOOK_SCHEMA, activeId: null, hosts: [] };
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

function isHostProfileBook(value: unknown): value is HostProfileBook {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  if (record.schema !== HOST_BOOK_SCHEMA) return false;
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
  return { schema: HOST_BOOK_SCHEMA, activeId: entry.id, hosts: [entry] };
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
  return isHostProfileBook(parsed) ? parsed : emptyHostProfileBook();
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

export function upsertHostProfile(
  book: HostProfileBook,
  profile: ConnectionProfile,
  options: { label?: string; storage?: StorageLike; nowMs?: number } = {},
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
  const next: HostProfileBook = { schema: HOST_BOOK_SCHEMA, activeId: id, hosts };
  saveHostProfileBook(next, options.storage);
  return next;
}

export function switchActiveHost(book: HostProfileBook, entryId: string, storage?: StorageLike): HostProfileBook {
  const targetEntry = book.hosts.find((entry) => entry.id === entryId);
  if (!targetEntry) throw new HostBookStorageError('host_entry_not_found');
  const nowMs = Date.now();
  const hosts = book.hosts.map((entry) => (entry.id === entryId ? { ...entry, lastUsedAt: nowMs } : entry));
  const next: HostProfileBook = { schema: HOST_BOOK_SCHEMA, activeId: entryId, hosts };
  saveHostProfileBook(next, storage);
  return next;
}

export function removeHostProfile(book: HostProfileBook, entryId: string, storage?: StorageLike): HostProfileBook {
  const hosts = book.hosts.filter((entry) => entry.id !== entryId);
  let activeId = book.activeId;
  if (activeId === entryId) {
    let mostRecent: SavedHostEntry | null = null;
    for (const entry of hosts) {
      if (!mostRecent || entry.lastUsedAt > mostRecent.lastUsedAt) mostRecent = entry;
    }
    activeId = mostRecent ? mostRecent.id : null;
  }
  const next: HostProfileBook = { schema: HOST_BOOK_SCHEMA, activeId, hosts };
  saveHostProfileBook(next, storage);
  return next;
}

export function clearHostProfileBook(storage?: StorageLike): HostProfileBook {
  const target = storage ?? getDefaultStorage();
  const empty = emptyHostProfileBook();
  saveHostProfileBook(empty, target ?? undefined);
  try {
    target?.removeItem(LEGACY_PROFILE_STORAGE_KEY);
  } catch {
    // The authoritative empty book already guarantees legacy profiles cannot resurrect.
  }
  return empty;
}
