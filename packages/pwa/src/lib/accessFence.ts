import type { DeviceRole } from '@synodx/protocol';
import { getDefaultStorage, type StorageLike } from './keyStore.js';
import type { LockManagerLike } from './transport.js';

export const ACCESS_FENCE_STORAGE_KEY = 'synodx_remote_access_fence_v1';
export const ACCESS_FENCE_SCHEMA = 'synodx-access-fence/1';
export const ACCESS_FENCE_LOCK_NAME = 'synodx-remote-access-fence';
export const ACCESS_FENCE_CHANNEL_NAME = 'synodx-remote-access-fence';
export const MAX_ACCESS_FENCE_ENTRIES = 64;

export type TerminalAccessFenceKind = 'revoked' | 'key_rotation_required';
export type NonTerminalAccessFenceKind = 'project_forbidden' | 'role_downgraded';
export type AccessFenceKind = TerminalAccessFenceKind | NonTerminalAccessFenceKind;

export interface AccessFenceEntry {
  key: string;
  kind: AccessFenceKind;
  clearScreen: true;
  pendingReconcile: boolean;
  forbiddenProjects: string[];
  role?: DeviceRole;
  allowedProjects?: string[] | null;
  accessRevision?: number;
  updatedAt: number;
  reason?: string;
}

export interface AccessFenceStore {
  schema: typeof ACCESS_FENCE_SCHEMA;
  entries: Record<string, AccessFenceEntry>;
}

export interface AccessFenceIdentity {
  hostId: string;
  deviceId: string;
  hostPublicKey: string;
  keyEpoch?: number;
}

export interface BroadcastChannelLike {
  postMessage(message: unknown): void;
  addEventListener?(type: 'message', listener: (ev: { data: unknown }) => void): void;
  removeEventListener?(type: 'message', listener: (ev: { data: unknown }) => void): void;
  onmessage?: ((ev: { data: unknown }) => void) | null;
  close(): void;
}

export type BroadcastChannelFactory = (name: string) => BroadcastChannelLike | null;

export interface AccessFenceReadResult {
  store: AccessFenceStore;
  corruptOrUnreadable: boolean;
}

export interface AccessFenceWriteResult {
  entry: AccessFenceEntry;
  storageWriteFailed: boolean;
  broadcastSent: boolean;
}

export interface RecordAccessFenceInput {
  key: string;
  kind: AccessFenceKind;
  projectId?: string | null;
  forbiddenProjects?: readonly string[];
  role?: DeviceRole;
  allowedProjects?: string[] | null;
  accessRevision?: number;
  pendingReconcile?: boolean;
  reason?: string;
  nowMs?: number;
}

export type AccessFenceOrigin = 'local' | 'broadcast';

export interface AccessFenceCoordinator {
  readonly hasWebLocks: boolean;
  recordFence(input: RecordAccessFenceInput, activeKey?: string | null): Promise<AccessFenceWriteResult>;
  reconcileAuthoritativeSession(
    key: string,
    session: { role: DeviceRole; allowedProjects: string[] | null; accessRevision: number },
    activeKey?: string | null,
  ): Promise<{ fence: AccessFenceEntry | null; storageWriteFailed: boolean }>;
  removeFence(key: string): Promise<{ removed: boolean; storageWriteFailed: boolean }>;
  readEffectiveFence(key: string): {
    fence: AccessFenceEntry | null;
    storageWriteFailed: boolean;
    corruptOrUnreadable: boolean;
  };
  subscribe(listener: (key: string, entry: AccessFenceEntry | null, origin: AccessFenceOrigin) => void): () => void;
  dispose(): void;
}

export interface CreateAccessFenceCoordinatorOptions {
  storage?: StorageLike;
  locks?: LockManagerLike | null;
  broadcastChannelFactory?: BroadcastChannelFactory;
  nowMs?: () => number;
}

const FENCE_RANK: Record<AccessFenceKind, number> = {
  revoked: 4,
  key_rotation_required: 3,
  project_forbidden: 2,
  role_downgraded: 1,
};

const VALID_KINDS = new Set<AccessFenceKind>([
  'revoked',
  'key_rotation_required',
  'project_forbidden',
  'role_downgraded',
]);
const VALID_ROLES = new Set<DeviceRole>(['viewer', 'operator', 'owner']);

interface FenceBroadcastMessage {
  schema: typeof ACCESS_FENCE_SCHEMA;
  op: 'upsert' | 'remove';
  key: string;
  entry?: AccessFenceEntry;
}

export function isTerminalAccessFence(kind: AccessFenceKind): kind is TerminalAccessFenceKind {
  return kind === 'revoked' || kind === 'key_rotation_required';
}

export function accessFenceKey(identity: AccessFenceIdentity): string {
  return `${identity.hostId}::${identity.deviceId}::${identity.hostPublicKey || 'none'}::${identity.keyEpoch ?? 1}`;
}

function emptyFenceStore(): AccessFenceStore {
  return { schema: ACCESS_FENCE_SCHEMA, entries: {} };
}

function normalizeProjectList(items?: readonly string[]): string[] {
  if (!items || items.length === 0) return [];
  return Array.from(new Set(items.map((item) => item.trim()).filter(Boolean))).sort();
}

function parseAccessFenceEntry(raw: unknown): AccessFenceEntry | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  if (typeof rec.key !== 'string' || !rec.key) return null;
  if (!VALID_KINDS.has(rec.kind as AccessFenceKind)) return null;
  if (typeof rec.updatedAt !== 'number' || !Number.isFinite(rec.updatedAt)) return null;
  if (rec.role !== undefined && !VALID_ROLES.has(rec.role as DeviceRole)) return null;
  if (rec.accessRevision !== undefined && (!Number.isSafeInteger(rec.accessRevision) || (rec.accessRevision as number) < 0)) {
    return null;
  }
  const forbiddenProjects = Array.isArray(rec.forbiddenProjects)
    ? normalizeProjectList(rec.forbiddenProjects.filter((v): v is string => typeof v === 'string'))
    : [];
  let allowedProjects: string[] | null | undefined;
  if (rec.allowedProjects === null) allowedProjects = null;
  else if (Array.isArray(rec.allowedProjects)) {
    allowedProjects = normalizeProjectList(rec.allowedProjects.filter((v): v is string => typeof v === 'string'));
  }
  return {
    key: rec.key,
    kind: rec.kind as AccessFenceKind,
    clearScreen: true,
    pendingReconcile: Boolean(rec.pendingReconcile),
    forbiddenProjects,
    ...(rec.role !== undefined ? { role: rec.role as DeviceRole } : {}),
    ...(allowedProjects !== undefined ? { allowedProjects } : {}),
    ...(rec.accessRevision !== undefined ? { accessRevision: rec.accessRevision as number } : {}),
    updatedAt: rec.updatedAt,
    ...(typeof rec.reason === 'string' && rec.reason ? { reason: rec.reason } : {}),
  };
}

export function readAccessFenceStoreSync(storage?: StorageLike | null): AccessFenceReadResult {
  const target = storage ?? getDefaultStorage();
  if (!target) return { store: emptyFenceStore(), corruptOrUnreadable: false };
  let raw: string | null;
  try {
    raw = target.getItem(ACCESS_FENCE_STORAGE_KEY);
  } catch {
    return { store: emptyFenceStore(), corruptOrUnreadable: true };
  }
  if (raw === null) return { store: emptyFenceStore(), corruptOrUnreadable: false };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { store: emptyFenceStore(), corruptOrUnreadable: true };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { store: emptyFenceStore(), corruptOrUnreadable: true };
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.schema !== ACCESS_FENCE_SCHEMA || !obj.entries || typeof obj.entries !== 'object' || Array.isArray(obj.entries)) {
    return { store: emptyFenceStore(), corruptOrUnreadable: true };
  }
  const entries: Record<string, AccessFenceEntry> = {};
  for (const [k, v] of Object.entries(obj.entries as Record<string, unknown>)) {
    const entry = parseAccessFenceEntry(v);
    if (!entry || entry.key !== k) return { store: emptyFenceStore(), corruptOrUnreadable: true };
    entries[k] = entry;
  }
  return { store: { schema: ACCESS_FENCE_SCHEMA, entries }, corruptOrUnreadable: false };
}

export function mergeAccessFenceEntry(
  existing: AccessFenceEntry | undefined,
  incoming: AccessFenceEntry,
): AccessFenceEntry {
  if (!existing) return { ...incoming, clearScreen: true };
  const existingTerminal = isTerminalAccessFence(existing.kind);
  const incomingTerminal = isTerminalAccessFence(incoming.kind);
  if (existingTerminal && !incomingTerminal) return { ...existing, clearScreen: true };
  if (incomingTerminal) {
    if (existingTerminal && FENCE_RANK[existing.kind] > FENCE_RANK[incoming.kind]) {
      return { ...existing, clearScreen: true };
    }
    return {
      ...incoming,
      clearScreen: true,
      pendingReconcile: false,
      forbiddenProjects: normalizeProjectList([...existing.forbiddenProjects, ...incoming.forbiddenProjects]),
      updatedAt: Math.max(existing.updatedAt, incoming.updatedAt),
    };
  }
  if (existing.accessRevision !== undefined && incoming.accessRevision !== undefined
    && incoming.accessRevision < existing.accessRevision) {
    return { ...existing, clearScreen: true };
  }
  const mergedForbidden = normalizeProjectList([...existing.forbiddenProjects, ...incoming.forbiddenProjects]);
  const nextKind: AccessFenceKind = incoming.kind === 'project_forbidden' || mergedForbidden.length > 0
    ? (incoming.kind === 'role_downgraded' && existing.kind !== 'project_forbidden' ? 'role_downgraded' : incoming.kind)
    : incoming.kind;
  return {
    key: incoming.key,
    kind: nextKind,
    clearScreen: true,
    pendingReconcile: incoming.pendingReconcile || (existing.pendingReconcile && incoming.accessRevision === undefined),
    forbiddenProjects: mergedForbidden,
    role: incoming.role ?? existing.role,
    allowedProjects: incoming.allowedProjects !== undefined ? incoming.allowedProjects : existing.allowedProjects,
    accessRevision: incoming.accessRevision !== undefined ? incoming.accessRevision : existing.accessRevision,
    updatedAt: Math.max(existing.updatedAt, incoming.updatedAt),
    reason: incoming.reason ?? existing.reason,
  };
}

export function enforceAccessFenceCap(
  entries: Record<string, AccessFenceEntry>,
  activeKey?: string | null,
  maxEntries = MAX_ACCESS_FENCE_ENTRIES,
): Record<string, AccessFenceEntry> {
  const next: Record<string, AccessFenceEntry> = { ...entries };
  const keys = Object.keys(next);
  if (keys.length <= maxEntries) return next;
  const nonActiveNonTerminal = keys
    .filter((k) => k !== activeKey && !isTerminalAccessFence(next[k]!.kind))
    .sort((a, b) => next[a]!.updatedAt - next[b]!.updatedAt);
  const nonActiveTerminal = keys
    .filter((k) => k !== activeKey && isTerminalAccessFence(next[k]!.kind))
    .sort((a, b) => next[a]!.updatedAt - next[b]!.updatedAt);
  let remaining = keys.length;
  for (const key of [...nonActiveNonTerminal, ...nonActiveTerminal]) {
    if (remaining <= maxEntries) break;
    delete next[key];
    remaining -= 1;
  }
  return next;
}

function buildEntryFromInput(input: RecordAccessFenceInput): AccessFenceEntry {
  const projects = [...(input.forbiddenProjects ?? []), ...(input.projectId ? [input.projectId] : [])];
  return {
    key: input.key,
    kind: input.kind,
    clearScreen: true,
    pendingReconcile: isTerminalAccessFence(input.kind) ? false : Boolean(input.pendingReconcile),
    forbiddenProjects: normalizeProjectList(projects),
    ...(input.role !== undefined ? { role: input.role } : {}),
    ...(input.allowedProjects !== undefined ? { allowedProjects: input.allowedProjects } : {}),
    ...(input.accessRevision !== undefined ? { accessRevision: input.accessRevision } : {}),
    updatedAt: input.nowMs ?? Date.now(),
    ...(input.reason ? { reason: input.reason } : {}),
  };
}

function writeFenceStore(store: AccessFenceStore, storage?: StorageLike | null): boolean {
  const target = storage ?? getDefaultStorage();
  if (!target) return false;
  try {
    target.setItem(ACCESS_FENCE_STORAGE_KEY, JSON.stringify(store));
    return true;
  } catch {
    return false;
  }
}

function openBroadcastChannel(factory?: BroadcastChannelFactory): BroadcastChannelLike | null {
  if (factory) return factory(ACCESS_FENCE_CHANNEL_NAME);
  const Ctor = (globalThis as unknown as {
    BroadcastChannel?: new (name: string) => BroadcastChannelLike;
  }).BroadcastChannel;
  if (typeof Ctor !== 'function') return null;
  try {
    return new Ctor(ACCESS_FENCE_CHANNEL_NAME);
  } catch {
    return null;
  }
}

function resolveFenceLocks(explicit?: LockManagerLike | null): LockManagerLike | null {
  if (explicit !== undefined) return explicit;
  try {
    const nav = (globalThis as unknown as { navigator?: { locks?: LockManagerLike } }).navigator?.locks;
    return nav && typeof nav.request === 'function' ? nav : null;
  } catch {
    return null;
  }
}

class AccessFenceCoordinatorImpl implements AccessFenceCoordinator {
  readonly hasWebLocks: boolean;
  private readonly storage?: StorageLike;
  private readonly lockManager: LockManagerLike | null;
  private readonly nowFn: () => number;
  private readonly channel: BroadcastChannelLike | null;
  private readonly memoryEntries = new Map<string, AccessFenceEntry>();
  private readonly listeners = new Set<(key: string, entry: AccessFenceEntry | null, origin: AccessFenceOrigin) => void>();
  private storageWriteFailed = false;
  private readonly boundBroadcast: (ev: { data: unknown }) => void;

  constructor(options: CreateAccessFenceCoordinatorOptions) {
    this.storage = options.storage;
    this.lockManager = resolveFenceLocks(options.locks);
    this.hasWebLocks = this.lockManager !== null;
    this.nowFn = options.nowMs ?? (() => Date.now());
    this.channel = openBroadcastChannel(options.broadcastChannelFactory);
    this.boundBroadcast = (ev) => this.handleBroadcast(ev);
    if (this.channel) {
      if (typeof this.channel.addEventListener === 'function') {
        this.channel.addEventListener('message', this.boundBroadcast);
      } else {
        this.channel.onmessage = this.boundBroadcast;
      }
    }
  }

  private notify(key: string, entry: AccessFenceEntry | null, origin: AccessFenceOrigin): void {
    for (const listener of [...this.listeners]) listener(key, entry, origin);
  }

  private handleBroadcast(ev: { data: unknown }): void {
    const msg = ev?.data as Partial<FenceBroadcastMessage> | null | undefined;
    if (!msg || typeof msg !== 'object' || msg.schema !== ACCESS_FENCE_SCHEMA || typeof msg.key !== 'string') {
      return;
    }
    if (msg.op === 'remove') {
      this.memoryEntries.delete(msg.key);
      this.notify(msg.key, null, 'broadcast');
      return;
    }
    if (msg.op === 'upsert') {
      const parsed = parseAccessFenceEntry(msg.entry);
      if (!parsed || parsed.key !== msg.key) return;
      const merged = mergeAccessFenceEntry(this.memoryEntries.get(msg.key), parsed);
      this.memoryEntries.set(msg.key, merged);
      this.notify(msg.key, merged, 'broadcast');
    }
  }

  private withFenceLock<T>(fn: () => Promise<T>): Promise<T> {
    return this.lockManager ? this.lockManager.request(ACCESS_FENCE_LOCK_NAME, fn) : fn();
  }

  private postBroadcast(msg: FenceBroadcastMessage): boolean {
    if (!this.channel) return false;
    try {
      this.channel.postMessage(msg);
      return true;
    } catch {
      return false;
    }
  }

  private loadCombinedEntries(): Record<string, AccessFenceEntry> {
    const read = readAccessFenceStoreSync(this.storage);
    return read.corruptOrUnreadable
      ? Object.fromEntries(this.memoryEntries.entries())
      : { ...read.store.entries };
  }

  recordFence(input: RecordAccessFenceInput, activeKey?: string | null): Promise<AccessFenceWriteResult> {
    return this.withFenceLock(async () => {
      const incoming = buildEntryFromInput({ ...input, nowMs: input.nowMs ?? this.nowFn() });
      const baseEntries = this.loadCombinedEntries();
      const prevStorage = baseEntries[input.key];
      const prevMem = this.memoryEntries.get(input.key);
      const prev = prevStorage && prevMem ? mergeAccessFenceEntry(prevStorage, prevMem) : (prevStorage ?? prevMem);
      const merged = mergeAccessFenceEntry(prev, incoming);
      baseEntries[input.key] = merged;
      const capped = enforceAccessFenceCap(baseEntries, activeKey ?? input.key);
      this.memoryEntries.set(input.key, merged);
      const persisted = writeFenceStore({ schema: ACCESS_FENCE_SCHEMA, entries: capped }, this.storage);
      if (!persisted) this.storageWriteFailed = true;
      const broadcastSent = this.postBroadcast({
        schema: ACCESS_FENCE_SCHEMA, op: 'upsert', key: input.key, entry: merged,
      });
      this.notify(input.key, merged, 'local');
      return { entry: merged, storageWriteFailed: !persisted, broadcastSent };
    });
  }

  reconcileAuthoritativeSession(
    key: string,
    session: { role: DeviceRole; allowedProjects: string[] | null; accessRevision: number },
    activeKey?: string | null,
  ): Promise<{ fence: AccessFenceEntry | null; storageWriteFailed: boolean }> {
    return this.withFenceLock(async () => {
      const entries = this.loadCombinedEntries();
      const stored = entries[key];
      const mem = this.memoryEntries.get(key);
      const current = stored && mem ? mergeAccessFenceEntry(stored, mem) : (stored ?? mem ?? null);
      if (!current || isTerminalAccessFence(current.kind)) {
        return { fence: current, storageWriteFailed: this.storageWriteFailed };
      }
      if (current.accessRevision !== undefined && session.accessRevision < current.accessRevision) {
        return { fence: current, storageWriteFailed: this.storageWriteFailed };
      }
      const remainingForbidden = session.allowedProjects === null
        ? []
        : current.forbiddenProjects.filter((p) => !session.allowedProjects!.includes(p));
      const stillRoleDowngraded = current.kind === 'role_downgraded' && session.role === 'viewer';
      if (remainingForbidden.length === 0 && !stillRoleDowngraded) {
        delete entries[key];
        this.memoryEntries.delete(key);
        const persisted = writeFenceStore(
          { schema: ACCESS_FENCE_SCHEMA, entries: enforceAccessFenceCap(entries, activeKey) },
          this.storage,
        );
        if (!persisted) this.storageWriteFailed = true;
        this.postBroadcast({ schema: ACCESS_FENCE_SCHEMA, op: 'remove', key });
        this.notify(key, null, 'local');
        return { fence: null, storageWriteFailed: !persisted };
      }
      const updated: AccessFenceEntry = {
        ...current,
        kind: remainingForbidden.length > 0 ? 'project_forbidden' : 'role_downgraded',
        clearScreen: true,
        pendingReconcile: false,
        forbiddenProjects: remainingForbidden,
        role: session.role,
        allowedProjects: session.allowedProjects,
        accessRevision: session.accessRevision,
        updatedAt: this.nowFn(),
      };
      entries[key] = updated;
      this.memoryEntries.set(key, updated);
      const persisted = writeFenceStore(
        { schema: ACCESS_FENCE_SCHEMA, entries: enforceAccessFenceCap(entries, activeKey ?? key) },
        this.storage,
      );
      if (!persisted) this.storageWriteFailed = true;
      this.postBroadcast({ schema: ACCESS_FENCE_SCHEMA, op: 'upsert', key, entry: updated });
      this.notify(key, updated, 'local');
      return { fence: updated, storageWriteFailed: !persisted };
    });
  }

  removeFence(key: string): Promise<{ removed: boolean; storageWriteFailed: boolean }> {
    return this.withFenceLock(async () => {
      const entries = this.loadCombinedEntries();
      const existed = Boolean(entries[key] || this.memoryEntries.has(key));
      delete entries[key];
      this.memoryEntries.delete(key);
      const persisted = writeFenceStore({ schema: ACCESS_FENCE_SCHEMA, entries }, this.storage);
      if (!persisted) this.storageWriteFailed = true;
      this.postBroadcast({ schema: ACCESS_FENCE_SCHEMA, op: 'remove', key });
      this.notify(key, null, 'local');
      return { removed: existed, storageWriteFailed: !persisted };
    });
  }

  readEffectiveFence(key: string) {
    const read = readAccessFenceStoreSync(this.storage);
    const fromStorage = read.corruptOrUnreadable ? undefined : read.store.entries[key];
    const fromMem = this.memoryEntries.get(key);
    const fence = fromStorage && fromMem
      ? mergeAccessFenceEntry(fromStorage, fromMem)
      : (fromStorage ?? fromMem ?? null);
    if (fence) this.memoryEntries.set(key, fence);
    return {
      fence,
      storageWriteFailed: this.storageWriteFailed,
      corruptOrUnreadable: read.corruptOrUnreadable,
    };
  }

  subscribe(listener: (key: string, entry: AccessFenceEntry | null, origin: AccessFenceOrigin) => void): () => void {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  }

  dispose(): void {
    this.listeners.clear();
    if (!this.channel) return;
    if (typeof this.channel.removeEventListener === 'function') {
      this.channel.removeEventListener('message', this.boundBroadcast);
    } else {
      this.channel.onmessage = null;
    }
    try {
      this.channel.close();
    } catch {
      // Ignore close errors.
    }
  }
}

export function createAccessFenceCoordinator(
  options: CreateAccessFenceCoordinatorOptions = {},
): AccessFenceCoordinator {
  return new AccessFenceCoordinatorImpl(options);
}
