import {
  isSafeProjectScopeId,
  type AccessUpdatedEventPayload,
  type DeviceRole,
  type MobileApprovalItem,
  type MobileFeedSnapshot,
  type RpcEventEnvelope,
} from '@synodx/protocol';

export type ConnectionPhase =
  | 'connecting'
  | 'connected'
  | 'disconnected'
  | 'revoked'
  | 'key_rotation_required'
  | 'replaced'
  | 'ticket_expired'
  | 'standby_other_tab';

export type ConnectionStatus = {
  connected: boolean;
  hostOnline: boolean;
  note?: string;
  phase?: ConnectionPhase;
  closeCode?: number;
};

export type AutoRefreshDecision = { shouldRefresh: boolean; nextAlreadyRefreshed: boolean };

export function evaluateAutoRefresh(
  prev: ConnectionStatus | null,
  next: ConnectionStatus,
  alreadyRefreshed: boolean,
): AutoRefreshDecision {
  const online = next.connected && next.hostOnline;
  if (!online) return { shouldRefresh: false, nextAlreadyRefreshed: false };
  if (alreadyRefreshed) return { shouldRefresh: false, nextAlreadyRefreshed: true };
  return { shouldRefresh: true, nextAlreadyRefreshed: true };
}

export interface AutoRefreshTracker {
  onStatus(next: ConnectionStatus): boolean;
  reset(): void;
}

export function createAutoRefreshTracker(): AutoRefreshTracker {
  let prev: ConnectionStatus | null = null;
  let alreadyRefreshed = false;
  return {
    onStatus(next: ConnectionStatus): boolean {
      const decision = evaluateAutoRefresh(prev, next, alreadyRefreshed);
      prev = next;
      alreadyRefreshed = decision.nextAlreadyRefreshed;
      return decision.shouldRefresh;
    },
    reset(): void {
      prev = null;
      alreadyRefreshed = false;
    },
  };
}

export interface ProfileGenerationGuard {
  current(): number;
  advance(): number;
  isCurrent(gen: number): boolean;
}

export function createProfileGenerationGuard(): ProfileGenerationGuard {
  let generation = 0;
  return {
    current: () => generation,
    advance: () => {
      generation += 1;
      return generation;
    },
    isCurrent: (gen: number) => gen === generation,
  };
}

export async function runGuardedFeedRefresh<T>(
  guard: ProfileGenerationGuard,
  gen: number,
  requestFn: () => Promise<{ status: number; body: T }>,
  onApply: (body: T) => void,
  onError?: (err: unknown) => void,
): Promise<boolean> {
  try {
    const res = await requestFn();
    if (guard.isCurrent(gen) && res.status === 200 && res.body) {
      onApply(res.body);
      return true;
    }
    return false;
  } catch (err) {
    if (guard.isCurrent(gen) && onError) onError(err);
    return false;
  }
}

export type ApprovalRequest = {
  method: 'POST';
  path: '/api/v1/intents';
  body: {
    intent_type: 'resolve_help_request';
    idempotency_key: string;
    expected_revision: number;
    payload: { help_id: string; decision: 'approve' | 'reject'; note: string };
  };
};

export function buildApprovalRequest(
  item: MobileApprovalItem,
  decision: 'approve' | 'reject',
  fallbackRevision: number,
  idempotencyKey: string,
): ApprovalRequest | null {
  if (item.kind !== 'help_request') return null;
  const helpId = item.id.trim();
  if (!helpId) return null;
  return {
    method: 'POST' as const,
    path: '/api/v1/intents',
    body: {
      intent_type: 'resolve_help_request',
      idempotency_key: idempotencyKey,
      expected_revision: item.expected_revision ?? fallbackRevision,
      payload: {
        help_id: helpId,
        decision,
        note: decision === 'approve' ? '移动端批准' : '移动端打回',
      },
    },
  };
}

const VALID_ROLES = new Set<DeviceRole>(['viewer', 'operator', 'owner']);

export function isAccessUpdatedEvent(
  evt: RpcEventEnvelope,
): evt is RpcEventEnvelope & { payload: AccessUpdatedEventPayload } {
  if (evt.kind !== 'event' || evt.event_type !== 'access_updated') return false;
  const payload = evt.payload as Record<string, unknown> | null | undefined;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
  if (!VALID_ROLES.has(payload.role as DeviceRole)) return false;
  if (typeof payload.access_revision !== 'number' || !Number.isSafeInteger(payload.access_revision) || payload.access_revision < 0) {
    return false;
  }
  if (typeof payload.host_key_epoch !== 'number' || !Number.isSafeInteger(payload.host_key_epoch) || payload.host_key_epoch < 1) {
    return false;
  }
  if (payload.allowed_projects !== null) {
    if (!Array.isArray(payload.allowed_projects)) return false;
    if (!payload.allowed_projects.every((item) => typeof item === 'string' && isSafeProjectScopeId(item))) {
      return false;
    }
  }
  return true;
}

export type ExtractedProjectsList =
  | { ok: true; projectIds: string[]; activeProjectId: string | null }
  | { ok: false };

function extractIdsFromProjectArray(items: unknown[]): string[] {
  const unique = new Set<string>();
  for (const item of items) {
    if (typeof item === 'string' && isSafeProjectScopeId(item)) {
      unique.add(item.trim());
    } else if (item && typeof item === 'object' && !Array.isArray(item)) {
      const rec = item as Record<string, unknown>;
      const candidate = rec.project_id ?? rec.id;
      if (typeof candidate === 'string' && isSafeProjectScopeId(candidate)) {
        unique.add(candidate.trim());
      }
    }
  }
  return Array.from(unique).sort();
}

export function extractVisibleProjectIds(body: unknown): ExtractedProjectsList {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return { ok: false };
  const record = body as Record<string, unknown>;
  if (
    record.ok === true
    && record.schema === 'synodx-projects-list/2'
    && record.data
    && typeof record.data === 'object'
    && !Array.isArray(record.data)
  ) {
    const data = record.data as Record<string, unknown>;
    if (!Array.isArray(data.projects)) return { ok: false };
    const projectIds = extractIdsFromProjectArray(data.projects);
    const activeRaw = typeof data.active_project_id === 'string' ? data.active_project_id.trim() : '';
    const activeProjectId = activeRaw && projectIds.includes(activeRaw) ? activeRaw : null;
    return { ok: true, projectIds, activeProjectId };
  }
  if (Array.isArray(record.projects)) {
    const projectIds = extractIdsFromProjectArray(record.projects);
    const activeRaw = typeof record.active_project_id === 'string' ? record.active_project_id.trim() : '';
    const activeProjectId = activeRaw && projectIds.includes(activeRaw) ? activeRaw : null;
    return { ok: true, projectIds, activeProjectId };
  }
  return { ok: false };
}

export function computeEffectiveVisibleProjects(
  visibleCoreProjectIds: readonly string[],
  allowedProjects: readonly string[] | null | undefined,
): string[] {
  const uniqueCore = Array.from(new Set(visibleCoreProjectIds.map((id) => id.trim()).filter(Boolean))).sort();
  if (allowedProjects === null || allowedProjects === undefined) return uniqueCore;
  const allowedSet = new Set(allowedProjects.map((id) => id.trim()).filter(Boolean));
  return uniqueCore.filter((id) => allowedSet.has(id));
}

export interface RestrictedProjectSelectionResult {
  nextProjectId: string | null;
  activeRemoved: boolean;
  emptyIntersection: boolean;
}

export function selectRestrictedActiveProject(args: {
  currentActiveProjectId: string | null;
  coreActiveProjectId: string | null;
  effectiveVisibleProjects: readonly string[];
}): RestrictedProjectSelectionResult {
  const { currentActiveProjectId, coreActiveProjectId, effectiveVisibleProjects } = args;
  if (effectiveVisibleProjects.length === 0) {
    return {
      nextProjectId: null,
      activeRemoved: currentActiveProjectId !== null,
      emptyIntersection: true,
    };
  }
  if (currentActiveProjectId !== null) {
    if (effectiveVisibleProjects.includes(currentActiveProjectId)) {
      return { nextProjectId: currentActiveProjectId, activeRemoved: false, emptyIntersection: false };
    }
    return { nextProjectId: null, activeRemoved: true, emptyIntersection: false };
  }
  const preferred = coreActiveProjectId && effectiveVisibleProjects.includes(coreActiveProjectId)
    ? coreActiveProjectId
    : effectiveVisibleProjects[0]!;
  return { nextProjectId: preferred, activeRemoved: false, emptyIntersection: false };
}

export interface ScopedFeedCache {
  get(entryId: string, projectId: string | null): MobileFeedSnapshot | null;
  set(entryId: string, projectId: string | null, feed: MobileFeedSnapshot): void;
  clearEntry(entryId: string): void;
  clearAll(): void;
}

export function createScopedFeedCache(): ScopedFeedCache {
  const map = new Map<string, MobileFeedSnapshot>();
  const keyFor = (entryId: string, projectId: string | null) => `${entryId}\0${projectId ?? ''}`;
  return {
    get(entryId, projectId) {
      return map.get(keyFor(entryId, projectId)) ?? null;
    },
    set(entryId, projectId, feed) {
      map.set(keyFor(entryId, projectId), feed);
    },
    clearEntry(entryId) {
      const prefix = `${entryId}\0`;
      for (const key of [...map.keys()]) {
        if (key.startsWith(prefix)) map.delete(key);
      }
    },
    clearAll() {
      map.clear();
    },
  };
}
