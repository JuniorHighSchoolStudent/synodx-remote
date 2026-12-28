import {
  isSafeTargetId,
  MOBILE_FEED_SCHEMA,
  type MobileApprovalItem,
  type MobileFeedSnapshot,
} from '@synodx/protocol';
import type { JsonFetchResult } from './localClient.js';

export type AdapterFetchJson = (
  path: string,
  query?: Record<string, string>,
) => Promise<JsonFetchResult>;

export interface MobileFeedAdapterParams {
  fetchJson: AdapterFetchJson;
  hostId: string;
  projectId: string;
  latestCursor: string;
  /** Independent feed revision to match against `/api/v1/inbox` for resolved_help_ids. */
  expectedFeedRevision?: number;
  /** Non-empty project scope required for restricted devices; fails closed if upstream omits provenance. */
  requiredProjectScope?: string;
}

const ACTIVE_TASK_STATUSES = new Set(['queued', 'running', 'awaiting_approval']);
const MAX_RESOLVED_HELP_IDS = 256;

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function nonEmptyString(value: unknown): string {
  return typeof value === 'string' && value.trim() ? value : '';
}

function trimmedNonEmptyString(value: unknown): string {
  return typeof value === 'string' && value.trim() ? value.trim() : '';
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

function optionalCreatedAt(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function optionalFieldMatchesScope(raw: unknown, scope: string): boolean {
  if (raw === undefined) return true;
  return typeof raw === 'string' && raw.trim() === scope;
}

/** Verifies explicit scope provenance for `/api/v1/inbox` responses on restricted devices. */
export function verifyInboxScopeProvenance(body: unknown, requiredProjectScope: string): boolean {
  if (!isRecord(body)) return false;
  if (typeof body.project_id !== 'string' || body.project_id.trim() !== requiredProjectScope) {
    return false;
  }
  if (body.help_requests !== undefined) {
    if (!Array.isArray(body.help_requests)) return false;
    for (const entry of body.help_requests) {
      if (!isRecord(entry)) continue;
      if (!optionalFieldMatchesScope(entry.project_id, requiredProjectScope)) return false;
      if (!optionalFieldMatchesScope(entry.project, requiredProjectScope)) return false;
    }
  }
  return true;
}

/** Verifies explicit scope provenance for `/api/v1/turns` responses on restricted devices. */
export function verifyTurnsScopeProvenance(body: unknown, requiredProjectScope: string): boolean {
  if (!isRecord(body)) return false;
  if (!optionalFieldMatchesScope(body.project_id, requiredProjectScope)) return false;
  for (const field of ['turns', 'pending_approvals'] as const) {
    const raw = body[field];
    if (raw === undefined) continue;
    if (!Array.isArray(raw)) return false;
    for (const item of raw) {
      if (!isRecord(item)) return false;
      if (typeof item.project_id !== 'string' || item.project_id.trim() !== requiredProjectScope) {
        return false;
      }
    }
  }
  if (body.key_lookup !== undefined) {
    if (!isRecord(body.key_lookup)) return false;
    for (const val of Object.values(body.key_lookup)) {
      if (!isRecord(val)) continue;
      if (typeof val.project_id !== 'string' || val.project_id.trim() !== requiredProjectScope) {
        return false;
      }
    }
  }
  return true;
}

/** Verifies explicit scope provenance for `/api/v1/mobile/feed` responses on restricted devices. */
export function verifyMobileFeedScopeProvenance(body: unknown, requiredProjectScope: string): boolean {
  if (!isRecord(body)) return false;
  if (typeof body.project_id !== 'string' || body.project_id.trim() !== requiredProjectScope) {
    return false;
  }
  for (const field of ['pending_approvals', 'active_tasks'] as const) {
    const raw = body[field];
    if (raw === undefined) continue;
    if (!Array.isArray(raw)) return false;
    for (const item of raw) {
      if (!isRecord(item)) continue;
      if (!optionalFieldMatchesScope(item.project_id, requiredProjectScope)) return false;
      if (!optionalFieldMatchesScope(item.project, requiredProjectScope)) return false;
    }
  }
  return true;
}

/**
 * Positive, per-item `resolved_help_ids` extraction. Only emits safe `help_id`
 * strings explicitly observed with `status === 'resolved'` at an exact matching
 * revision; never infers resolution from empty or filtered arrays.
 */
export function extractPositiveResolvedHelpIds(
  rawHelpRequests: unknown,
  inboxRevision: unknown,
  expectedFeedRevision: number,
  pendingApprovalIds: ReadonlySet<string>,
  effectiveProjectId?: string,
): string[] | undefined {
  if (
    !isPositiveSafeInt(inboxRevision) ||
    !isPositiveSafeInt(expectedFeedRevision) ||
    inboxRevision !== expectedFeedRevision ||
    !Array.isArray(rawHelpRequests)
  ) {
    return undefined;
  }
  const resolved: string[] = [];
  const seen = new Set<string>();
  for (const entry of rawHelpRequests) {
    if (resolved.length >= MAX_RESOLVED_HELP_IDS) break;
    if (!isRecord(entry) || entry.status !== 'resolved') continue;
    if (!isSafeTargetId(entry.help_id)) continue;
    if (
      effectiveProjectId !== undefined &&
      (!validateProjectScopeForResolved(entry.project_id, effectiveProjectId) ||
        !validateProjectScopeForResolved(entry.project, effectiveProjectId))
    ) continue;
    const helpId = entry.help_id.trim();
    if (!helpId || seen.has(helpId) || pendingApprovalIds.has(helpId)) continue;
    seen.add(helpId);
    resolved.push(helpId);
  }
  return resolved;
}

/** Omitted legacy `project_id` is allowed; any explicit value must be a non-empty string matching scope. */
export function validateProjectScopeForResolved(
  rawProjectId: unknown,
  effectiveProjectId: string,
): boolean {
  if (rawProjectId === undefined) return true;
  if (typeof rawProjectId !== 'string') return false;
  return rawProjectId.trim() === effectiveProjectId;
}

function computeResolvedHelpIds(
  params: MobileFeedAdapterParams,
  inbox: Record<string, unknown>,
  turns: Record<string, unknown>,
  inboxRevision: number,
  pendingIds: ReadonlySet<string>,
): string[] | undefined {
  if (inboxRevision < 1) return undefined;
  if (params.expectedFeedRevision !== undefined && params.expectedFeedRevision !== inboxRevision) {
    return undefined;
  }
  if (turns.inbox_revision !== undefined && turns.inbox_revision !== inboxRevision) {
    return undefined;
  }
  const effectiveProjectId = params.projectId.trim() || 'default';
  if (!validateProjectScopeForResolved(inbox.project_id, effectiveProjectId)) return undefined;
  if (!validateProjectScopeForResolved(turns.project_id, effectiveProjectId)) return undefined;
  if (inbox.help_requests !== undefined && !Array.isArray(inbox.help_requests)) return undefined;
  if (turns.pending_approvals !== undefined && !Array.isArray(turns.pending_approvals)) return undefined;
  return extractPositiveResolvedHelpIds(
    inbox.help_requests,
    inboxRevision,
    inboxRevision,
    pendingIds,
    effectiveProjectId,
  );
}

function mapHelpRequests(raw: unknown, inboxRevision: number): MobileApprovalItem[] {
  if (!Array.isArray(raw)) return [];
  const items: MobileApprovalItem[] = [];
  for (const entry of raw) {
    if (!isRecord(entry) || entry.status !== 'open') continue;
    const helpId = trimmedNonEmptyString(entry.help_id);
    if (!helpId) continue;
    items.push({
      id: helpId,
      kind: 'help_request',
      title: nonEmptyString(entry.title) || '待处理求助',
      summary: typeof entry.question === 'string' ? entry.question : '',
      status: 'open',
      expected_revision: inboxRevision,
      created_at: optionalCreatedAt(entry.created_at),
    });
  }
  return items;
}

function mapTurnApprovals(raw: unknown): MobileApprovalItem[] {
  if (!Array.isArray(raw)) return [];
  const items: MobileApprovalItem[] = [];
  for (const entry of raw) {
    if (!isRecord(entry)) continue;
    const turnId = trimmedNonEmptyString(entry.turn_id);
    if (!turnId) continue;
    items.push({
      id: turnId,
      kind: 'turn_approval',
      title: nonEmptyString(entry.prompt) || '待审批回合',
      summary: typeof entry.prompt === 'string' ? entry.prompt : '',
      status: nonEmptyString(entry.status) || 'awaiting_approval',
      approval_digest: typeof entry.approval_digest === 'string' ? entry.approval_digest : undefined,
      created_at: optionalCreatedAt(entry.created_at),
    });
  }
  return items;
}

function mapActiveTasks(raw: unknown): MobileFeedSnapshot['active_tasks'] {
  if (!Array.isArray(raw)) return [];
  const tasks: MobileFeedSnapshot['active_tasks'] = [];
  for (const entry of raw) {
    if (!isRecord(entry)) continue;
    const turnId = trimmedNonEmptyString(entry.turn_id);
    const status = nonEmptyString(entry.status);
    if (!turnId || !ACTIVE_TASK_STATUSES.has(status)) continue;
    tasks.push({
      id: turnId,
      title: nonEmptyString(entry.prompt) || turnId,
      stage: nonEmptyString(entry.mode) || 'ask',
      status,
    });
  }
  return tasks;
}

function buildSnapshot(
  params: MobileFeedAdapterParams,
  inbox: Record<string, unknown>,
  turns: Record<string, unknown>,
): MobileFeedSnapshot {
  const inboxRevision = isPositiveSafeInt(inbox.inbox_revision) ? inbox.inbox_revision : 0;
  const helpRequestsValid = inbox.help_requests === undefined || Array.isArray(inbox.help_requests);
  const pendingApprovalsValid = turns.pending_approvals === undefined || Array.isArray(turns.pending_approvals);
  const pendingApprovals: MobileApprovalItem[] = [
    ...mapHelpRequests(helpRequestsValid ? inbox.help_requests : undefined, inboxRevision),
    ...mapTurnApprovals(pendingApprovalsValid ? turns.pending_approvals : undefined),
  ];
  const pendingIds = new Set(pendingApprovals.map((a) => a.id.trim()));
  const resolvedHelpIds = computeResolvedHelpIds(
    params, inbox, turns, inboxRevision, pendingIds,
  );
  const snapshot: MobileFeedSnapshot = {
    schema: MOBILE_FEED_SCHEMA,
    host_id: params.hostId || 'local-host',
    project_id: params.projectId.trim() || 'default',
    dispatch_state: typeof inbox.dispatch_state === 'string' ? inbox.dispatch_state : 'unknown',
    inbox_revision: inboxRevision,
    pending_approvals: pendingApprovals,
    active_tasks: mapActiveTasks(turns.turns),
    latest_cursor: params.latestCursor || '',
  };
  if (resolvedHelpIds !== undefined && resolvedHelpIds.length > 0) {
    snapshot.resolved_help_ids = resolvedHelpIds;
  }
  return snapshot;
}

function isSuccessStatus(status: number): boolean {
  return status >= 200 && status < 300;
}

/** Aggregate live agent-coop /api/v1/inbox + /api/v1/turns when native mobile feed is 404. */
export async function fetchAggregatedMobileFeed(
  params: MobileFeedAdapterParams,
): Promise<JsonFetchResult> {
  const scope = params.requiredProjectScope?.trim() || undefined;
  const effectiveProject = scope ?? params.projectId.trim();
  const projectQuery = effectiveProject ? { project: effectiveProject } : undefined;
  const inboxRes = await params.fetchJson('/api/v1/inbox', projectQuery);
  if (!isSuccessStatus(inboxRes.status)) return { status: inboxRes.status, body: inboxRes.body };
  if (scope && !verifyInboxScopeProvenance(inboxRes.body, scope)) {
    return { status: 403, body: { error: 'project_scope_forbidden' } };
  }
  const turnsRes = await params.fetchJson('/api/v1/turns', { ...projectQuery, limit: '20' });
  if (!isSuccessStatus(turnsRes.status)) return { status: turnsRes.status, body: turnsRes.body };
  if (scope && !verifyTurnsScopeProvenance(turnsRes.body, scope)) {
    return { status: 403, body: { error: 'project_scope_forbidden' } };
  }
  const inbox = isRecord(inboxRes.body) ? inboxRes.body : {};
  const turns = isRecord(turnsRes.body) ? turnsRes.body : {};
  return { status: 200, body: buildSnapshot({ ...params, projectId: effectiveProject }, inbox, turns) };
}
