import {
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
}

const ACTIVE_TASK_STATUSES = new Set(['queued', 'running', 'awaiting_approval']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}

function nonEmptyString(value: unknown): string {
  return typeof value === 'string' && value.trim() ? value : '';
}

function optionalCreatedAt(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function mapHelpRequests(raw: unknown, inboxRevision: number): MobileApprovalItem[] {
  if (!Array.isArray(raw)) return [];
  const items: MobileApprovalItem[] = [];
  for (const entry of raw) {
    if (!isRecord(entry) || entry.status !== 'open') continue;
    const helpId = nonEmptyString(entry.help_id);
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
    const turnId = nonEmptyString(entry.turn_id);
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
    const turnId = nonEmptyString(entry.turn_id);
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
  const inboxRevision = Number.isInteger(inbox.inbox_revision) ? (inbox.inbox_revision as number) : 0;
  return {
    schema: MOBILE_FEED_SCHEMA,
    host_id: params.hostId || 'local-host',
    project_id: params.projectId.trim() || 'default',
    dispatch_state: typeof inbox.dispatch_state === 'string' ? inbox.dispatch_state : 'unknown',
    inbox_revision: inboxRevision,
    pending_approvals: [
      ...mapHelpRequests(inbox.help_requests, inboxRevision),
      ...mapTurnApprovals(turns.pending_approvals),
    ],
    active_tasks: mapActiveTasks(turns.turns),
    latest_cursor: params.latestCursor || '',
  };
}

/** Aggregate live agent-coop /api/v1/inbox + /api/v1/turns when native mobile feed is 404. */
export async function fetchAggregatedMobileFeed(
  params: MobileFeedAdapterParams,
): Promise<JsonFetchResult> {
  const projectQuery = params.projectId.trim() ? { project: params.projectId.trim() } : undefined;
  const inboxRes = await params.fetchJson('/api/v1/inbox', projectQuery);
  if (inboxRes.status !== 200) return { status: inboxRes.status, body: inboxRes.body };
  const turnsRes = await params.fetchJson('/api/v1/turns', { ...projectQuery, limit: '20' });
  if (turnsRes.status !== 200) return { status: turnsRes.status, body: turnsRes.body };
  const inbox = isRecord(inboxRes.body) ? inboxRes.body : {};
  const turns = isRecord(turnsRes.body) ? turnsRes.body : {};
  return { status: 200, body: buildSnapshot(params, inbox, turns) };
}
