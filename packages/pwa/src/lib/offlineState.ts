import {
  MOBILE_FEED_SCHEMA,
  type DeviceRole,
  type MobileApprovalItem,
  type MobileFeedSnapshot,
} from '@synodx/protocol';
import type { AccessFenceKind } from './accessFence.js';
import type { ConnectionStatus } from './feedState.js';

export interface WriteFreezeInput {
  isBrowserOnline: boolean;
  connState: ConnectionStatus;
  feedIsStale: boolean;
  authBlocked: boolean;
  hasProfile: boolean;
  role?: DeviceRole | null;
  accessFenceKind?: AccessFenceKind | null;
  activeProjectId?: string | null;
  forbiddenProjects?: readonly string[] | null;
  projectScopeBlocked?: boolean;
  standbyOtherTab?: boolean;
}

export type WriteFreezeReason =
  | 'no_profile'
  | 'browser_offline'
  | 'device_revoked'
  | 'key_rotation_required'
  | 'ticket_expired'
  | 'standby_other_tab'
  | 'disconnected'
  | 'host_offline'
  | 'project_scope_blocked'
  | 'viewer_read_only'
  | 'auth_blocked'
  | 'syncing_stale'
  | 'ready';

export interface WriteFreezeState {
  frozen: boolean;
  stale: boolean;
  reason: WriteFreezeReason;
  banner: string | null;
}

function isActiveProjectFenced(input: WriteFreezeInput): boolean {
  if (input.projectScopeBlocked) return true;
  if (input.accessFenceKind !== 'project_forbidden') return false;
  if (input.forbiddenProjects === undefined) return true;
  const active = typeof input.activeProjectId === 'string' ? input.activeProjectId.trim() : '';
  if (!active) return true;
  if (!input.forbiddenProjects || input.forbiddenProjects.length === 0) return false;
  return input.forbiddenProjects.includes(active);
}

export function deriveWriteFreezeState(input: WriteFreezeInput): WriteFreezeState {
  const stale = input.feedIsStale;
  if (!input.hasProfile) return { frozen: true, stale, reason: 'no_profile', banner: null };
  if (!input.isBrowserOnline) {
    return { frozen: true, stale, reason: 'browser_offline', banner: '浏览器离线，当前为只读快照，禁止审批与派活' };
  }
  if (input.connState.phase === 'revoked' || input.accessFenceKind === 'revoked') {
    return { frozen: true, stale, reason: 'device_revoked', banner: '设备已被吊销，已冻结写操作' };
  }
  if (input.connState.phase === 'key_rotation_required' || input.accessFenceKind === 'key_rotation_required') {
    return { frozen: true, stale, reason: 'key_rotation_required', banner: '宿主机密钥已轮换（4004），请重新导入配对链接' };
  }
  if (input.connState.phase === 'ticket_expired') {
    return { frozen: true, stale, reason: 'ticket_expired', banner: '中继凭证已过期，请重新配对' };
  }
  if (input.standbyOtherTab || input.connState.phase === 'standby_other_tab' || input.connState.phase === 'replaced') {
    return { frozen: true, stale, reason: 'standby_other_tab', banner: '连接由其他标签页保持，当前为只读待机状态' };
  }
  if (!input.connState.connected) {
    return { frozen: true, stale, reason: 'disconnected', banner: '连接已断开，当前为只读快照，禁止审批与派活' };
  }
  if (!input.connState.hostOnline) {
    return { frozen: true, stale, reason: 'host_offline', banner: '宿主机离线，只读冻结中' };
  }
  if (isActiveProjectFenced(input)) {
    return { frozen: true, stale, reason: 'project_scope_blocked', banner: '当前项目无访问权限或无可用授权项目，已冻结写操作' };
  }
  if (input.role === 'viewer' || input.accessFenceKind === 'role_downgraded') {
    return { frozen: true, stale, reason: 'viewer_read_only', banner: '当前设备为访客只读权限（viewer），禁止审批与派活' };
  }
  if (input.authBlocked) {
    return { frozen: true, stale, reason: 'auth_blocked', banner: '等待主机/项目确认，只读冻结中' };
  }
  if (stale) {
    return { frozen: true, stale, reason: 'syncing_stale', banner: '连接已恢复，正在同步最新状态…' };
  }
  return { frozen: false, stale: false, reason: 'ready', banner: null };
}

export interface RefreshGenerationToken {
  profileGen: number;
  connGen: number;
  refreshSeq: number;
}

export interface RefreshGenerationGuard {
  advanceProfile(): number;
  advanceConn(): number;
  beginRefresh(): RefreshGenerationToken;
  isCurrent(token: RefreshGenerationToken): boolean;
}

export function createRefreshGenerationGuard(): RefreshGenerationGuard {
  let profileGen = 0;
  let connGen = 0;
  let refreshSeq = 0;
  return {
    advanceProfile() {
      profileGen += 1;
      connGen = 0;
      refreshSeq = 0;
      return profileGen;
    },
    advanceConn() {
      connGen += 1;
      refreshSeq = 0;
      return connGen;
    },
    beginRefresh() {
      refreshSeq += 1;
      return { profileGen, connGen, refreshSeq };
    },
    isCurrent(token) {
      return token.profileGen === profileGen
        && token.connGen === connGen
        && token.refreshSeq === refreshSeq;
    },
  };
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function isValidApprovalItem(value: unknown, feedRevision: number): value is MobileApprovalItem {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  if (!isNonEmptyString(item.id)) return false;
  if (item.kind !== 'help_request' && item.kind !== 'turn_approval') return false;
  if (!isNonEmptyString(item.status)) return false;
  if (item.expected_revision !== undefined) {
    if (!Number.isSafeInteger(item.expected_revision) || item.expected_revision !== feedRevision) return false;
  }
  return true;
}

export function isStructurallyValidFeed(
  feed: unknown,
  expectedHostId: string,
  expectedProjectId: string,
): feed is MobileFeedSnapshot {
  if (!feed || typeof feed !== 'object' || Array.isArray(feed)) return false;
  const snap = feed as Record<string, unknown>;
  if (snap.schema !== MOBILE_FEED_SCHEMA) return false;
  if (snap.host_id !== expectedHostId || snap.project_id !== expectedProjectId) return false;
  if (!Number.isSafeInteger(snap.inbox_revision) || (snap.inbox_revision as number) < 1) return false;
  if (!Array.isArray(snap.pending_approvals)) return false;
  return snap.pending_approvals.every((item) => isValidApprovalItem(item, snap.inbox_revision as number));
}

export function effectiveItemRevision(item: MobileApprovalItem, feed: MobileFeedSnapshot): number {
  return item.expected_revision ?? feed.inbox_revision;
}

export function hasPositiveResolvedConfirmation(
  feed: MobileFeedSnapshot,
  itemId: string,
  itemKind: MobileApprovalItem['kind'],
): boolean {
  return itemKind === 'help_request'
    && Array.isArray(feed.resolved_help_ids)
    && feed.resolved_help_ids.includes(itemId);
}

export type ApprovalSubmissionState =
  | 'idle'
  | 'submitting'
  | 'confirmed_success_pending_refresh'
  | 'unknown_outcome_reconciling'
  | 'retry_eligible_same_decision'
  | 'conflict_blocked'
  | 'terminal_blocked';

export type SubmissionConflictReason = 'revision_conflict' | 'fenced_or_unknown';
export type SubmissionTerminalReason = 'already_resolved' | 'idempotency_mismatch' | 'terminal_http_error';
export type ApprovalDecision = 'approve' | 'reject';

export interface ApprovalSubmissionSnapshot {
  state: ApprovalSubmissionState;
  decision?: ApprovalDecision;
  idempotencyKey?: string;
  submittedRevision?: number;
  acknowledgedRevision?: number;
  notice?: string;
  conflictReason?: SubmissionConflictReason;
  terminalReason?: SubmissionTerminalReason;
  needsAutoRefresh?: boolean;
}

export interface ApprovalSubmissionKeyParts {
  entryId: string;
  hostId: string;
  projectId: string;
  itemId: string;
  kind: MobileApprovalItem['kind'];
}

export interface BeginSubmitArgs extends ApprovalSubmissionKeyParts {
  decision: ApprovalDecision;
  expectedRevision: number;
}

export type BeginSubmitResult =
  | { ok: true; key: string; idempotencyKey: string; decision: ApprovalDecision }
  | { ok: false; error: 'opposite_decision_blocked' | 'submission_locked'; notice: string };

export type RecordResultInput =
  | { ok: true; status: number; body?: unknown }
  | { ok: false; error: unknown };

export interface ReconcileFeedOptions {
  manual?: boolean;
  refreshOk?: boolean;
}

export interface ReconcileNotice {
  key: string;
  notice?: string;
}

interface SubmissionRecord extends ApprovalSubmissionSnapshot {
  state: Exclude<ApprovalSubmissionState, 'idle'>;
  entryId: string;
  submittedHostId: string;
  submittedProjectId: string;
  itemId: string;
  kind: MobileApprovalItem['kind'];
  decision: ApprovalDecision;
  idempotencyKey?: string;
  submittedRevision: number;
}

export interface ApprovalSubmissionTracker {
  getState(key: string): ApprovalSubmissionSnapshot;
  beginSubmit(args: BeginSubmitArgs): BeginSubmitResult;
  recordResult(key: string, result: RecordResultInput): ApprovalSubmissionSnapshot;
  abandonSubmitting(key: string): boolean;
  reconcileWithFeed(entryId: string, feed: unknown, options?: ReconcileFeedOptions): ReconcileNotice[];
  resetAll(): void;
}

export function submissionKey(parts: {
  entryId: string;
  projectId: string;
  itemId: string;
  kind: MobileApprovalItem['kind'];
}): string {
  return `${parts.entryId}\0${parts.projectId}\0${parts.itemId}\0${parts.kind}`;
}

function toSnapshot(record: SubmissionRecord | undefined): ApprovalSubmissionSnapshot {
  if (!record) return { state: 'idle' };
  const snapshot: ApprovalSubmissionSnapshot = { state: record.state };
  if (record.decision !== undefined) snapshot.decision = record.decision;
  if (record.idempotencyKey !== undefined) snapshot.idempotencyKey = record.idempotencyKey;
  if (record.submittedRevision !== undefined) snapshot.submittedRevision = record.submittedRevision;
  if (record.acknowledgedRevision !== undefined) snapshot.acknowledgedRevision = record.acknowledgedRevision;
  if (record.notice !== undefined) snapshot.notice = record.notice;
  if (record.conflictReason !== undefined) snapshot.conflictReason = record.conflictReason;
  if (record.terminalReason !== undefined) snapshot.terminalReason = record.terminalReason;
  if (record.needsAutoRefresh !== undefined) snapshot.needsAutoRefresh = record.needsAutoRefresh;
  return snapshot;
}

function lockedNotice(state: ApprovalSubmissionState): string {
  if (state === 'confirmed_success_pending_refresh') return '已提交成功，正在同步最新状态…';
  if (state === 'unknown_outcome_reconciling') return '提交结果未确认，请等待同步…';
  if (state === 'conflict_blocked') return '状态已变更，请刷新后重试';
  return '该审批已不可操作，请刷新';
}

function extractBodyRevision(body: unknown): number | undefined {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return undefined;
  const value = (body as Record<string, unknown>).inbox_revision;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 1) return value;
  return undefined;
}

function applySuccessResult(record: SubmissionRecord, body: unknown): void {
  const bodyRev = extractBodyRevision(body);
  const ack = typeof bodyRev === 'number' && bodyRev > record.submittedRevision
    ? bodyRev
    : record.submittedRevision + 1;
  record.state = 'confirmed_success_pending_refresh';
  record.acknowledgedRevision = ack;
  record.needsAutoRefresh = true;
  record.notice = '已提交，正在同步最新状态…';
}

function applyConflict409(record: SubmissionRecord, body: unknown): void {
  const payload = body && typeof body === 'object' && !Array.isArray(body)
    ? body as Record<string, unknown>
    : null;
  const code = payload?.error ?? payload?.code;
  record.idempotencyKey = undefined;
  record.state = 'conflict_blocked';
  if (code === 'inbox_revision_conflict' || code === 'revision_conflict') {
    record.conflictReason = 'revision_conflict';
    record.needsAutoRefresh = true;
    record.notice = '状态已变更，正在同步最新状态…';
    return;
  }
  if (code === 'help_request_already_resolved') {
    record.state = 'terminal_blocked';
    record.terminalReason = 'already_resolved';
    record.needsAutoRefresh = true;
    record.notice = '该审批已处理';
    return;
  }
  if (code === 'idempotency_payload_mismatch') {
    record.state = 'terminal_blocked';
    record.terminalReason = 'idempotency_mismatch';
    record.needsAutoRefresh = false;
    record.notice = '提交参数与上次不一致，请手动刷新';
    return;
  }
  record.conflictReason = 'fenced_or_unknown';
  record.needsAutoRefresh = false;
  record.notice = '提交被拒绝，请手动刷新或检查宿主机控制台';
}

function applyUnknownOutcome(record: SubmissionRecord, notice: string): void {
  record.state = 'unknown_outcome_reconciling';
  record.needsAutoRefresh = true;
  record.notice = notice;
}

function applyRecordResult(record: SubmissionRecord, result: RecordResultInput): void {
  if (!result.ok) {
    applyUnknownOutcome(record, '网络异常，提交结果未确认，正在同步…');
    return;
  }
  const status = result.status;
  if (status === 200) {
    applySuccessResult(record, result.body);
    return;
  }
  if (status === 409) {
    applyConflict409(record, result.body);
    return;
  }
  if (status === 400 || status === 403 || status === 404) {
    record.idempotencyKey = undefined;
    record.state = 'terminal_blocked';
    record.terminalReason = 'terminal_http_error';
    record.needsAutoRefresh = false;
    record.notice = '提交被拒绝，请刷新后重试';
    return;
  }
  applyUnknownOutcome(record, '提交结果未确认，正在同步…');
}

type ReconcileDecision =
  | { release: true; notice?: string; purgeKey?: boolean }
  | { release: false; notice?: string; nextState?: Exclude<ApprovalSubmissionState, 'idle'>; purgeKey?: boolean };

const STAY: ReconcileDecision = { release: false };

interface ReconcileContext {
  feed: MobileFeedSnapshot;
  presentItem?: MobileApprovalItem;
  positiveResolved: boolean;
  itemRevision?: number;
  options: ReconcileFeedOptions;
}

function reconcileState3(record: SubmissionRecord, ctx: ReconcileContext): ReconcileDecision {
  const ack = record.acknowledgedRevision ?? record.submittedRevision + 1;
  const itemRev = ctx.itemRevision;
  if (!ctx.presentItem && ctx.positiveResolved) return { release: true };
  if (ctx.presentItem && itemRev !== undefined && itemRev >= ack && itemRev > record.submittedRevision) {
    return { release: true };
  }
  return STAY;
}

function reconcileState4(record: SubmissionRecord, ctx: ReconcileContext): ReconcileDecision {
  const itemRev = ctx.itemRevision;
  if (ctx.presentItem && itemRev !== undefined && itemRev > record.submittedRevision) {
    return { release: true, purgeKey: true, notice: '待办已更新，请核对后重新确认' };
  }
  if (ctx.presentItem && itemRev === record.submittedRevision) {
    return { release: false, nextState: 'retry_eligible_same_decision' };
  }
  if (!ctx.presentItem && ctx.positiveResolved) {
    return { release: true, notice: '审批已生效或已由其他终端处理' };
  }
  return { release: false, notice: '无法确认审批结果，请手动刷新或检查宿主机控制台' };
}

function reconcileState5(record: SubmissionRecord, ctx: ReconcileContext): ReconcileDecision {
  const itemRev = ctx.itemRevision;
  if (ctx.presentItem && itemRev !== undefined && itemRev > record.submittedRevision) {
    return { release: true, purgeKey: true };
  }
  if (ctx.presentItem && itemRev === record.submittedRevision) return STAY;
  if (!ctx.presentItem && ctx.positiveResolved) return { release: true };
  return STAY;
}

function reconcileState6(record: SubmissionRecord, ctx: ReconcileContext): ReconcileDecision {
  const itemRev = ctx.itemRevision;
  if (record.conflictReason === 'fenced_or_unknown' && !ctx.options.manual) return STAY;
  if (ctx.presentItem && itemRev !== undefined && itemRev > record.submittedRevision) return { release: true };
  if (!ctx.presentItem && ctx.positiveResolved) {
    return { release: true, notice: '该审批已由其他终端处理' };
  }
  return STAY;
}

function reconcileState7(record: SubmissionRecord, ctx: ReconcileContext): ReconcileDecision {
  const itemRev = ctx.itemRevision;
  if (record.terminalReason === 'already_resolved') {
    if (!ctx.presentItem && ctx.positiveResolved) return { release: true, notice: '该审批已处理' };
    return STAY;
  }
  if (!ctx.options.manual) return STAY;
  if (ctx.presentItem && itemRev !== undefined && itemRev > record.submittedRevision) return { release: true };
  if (!ctx.presentItem && ctx.positiveResolved) return { release: true };
  return STAY;
}

function reconcileRecord(
  record: SubmissionRecord,
  rawFeed: unknown,
  options: ReconcileFeedOptions,
): ReconcileDecision | null {
  if (!isStructurallyValidFeed(rawFeed, record.submittedHostId, record.submittedProjectId)) return null;
  const feed = rawFeed;
  if (feed.inbox_revision < record.submittedRevision) return null;
  if (record.state === 'confirmed_success_pending_refresh') {
    const ack = record.acknowledgedRevision ?? record.submittedRevision + 1;
    if (feed.inbox_revision < ack) return null;
  }
  const presentItem = feed.pending_approvals.find((a) => a.id === record.itemId && a.kind === record.kind);
  const ctx: ReconcileContext = {
    feed,
    presentItem,
    positiveResolved: hasPositiveResolvedConfirmation(feed, record.itemId, record.kind),
    itemRevision: presentItem ? effectiveItemRevision(presentItem, feed) : undefined,
    options,
  };
  switch (record.state) {
    case 'confirmed_success_pending_refresh': return reconcileState3(record, ctx);
    case 'unknown_outcome_reconciling': return reconcileState4(record, ctx);
    case 'retry_eligible_same_decision': return reconcileState5(record, ctx);
    case 'conflict_blocked': return reconcileState6(record, ctx);
    case 'terminal_blocked': return reconcileState7(record, ctx);
    default: return null;
  }
}

export function createApprovalSubmissionTracker(options: { keyGenerator?: () => string } = {}): ApprovalSubmissionTracker {
  const records = new Map<string, SubmissionRecord>();
  const keyGenerator = options.keyGenerator ?? (() => `idem-${Date.now()}-${Math.random().toString(36).slice(2)}`);
  return {
    getState(key) {
      return toSnapshot(records.get(key));
    },
    beginSubmit(args) {
      const key = submissionKey(args);
      const existing = records.get(key);
      if (!existing) {
        const idempotencyKey = keyGenerator();
        records.set(key, {
          state: 'submitting',
          entryId: args.entryId,
          submittedHostId: args.hostId,
          submittedProjectId: args.projectId,
          itemId: args.itemId,
          kind: args.kind,
          decision: args.decision,
          idempotencyKey,
          submittedRevision: args.expectedRevision,
          needsAutoRefresh: false,
        });
        return { ok: true, key, idempotencyKey, decision: args.decision };
      }
      if (existing.state === 'retry_eligible_same_decision') {
        if (existing.decision !== args.decision) {
          return {
            ok: false,
            error: 'opposite_decision_blocked',
            notice: '上次提交结果未确认，仅允许使用原决策重试或手动刷新',
          };
        }
        if (
          args.hostId !== existing.submittedHostId
          || args.projectId !== existing.submittedProjectId
          || args.expectedRevision !== existing.submittedRevision
        ) {
          return {
            ok: false,
            error: 'submission_locked',
            notice: '当前待办版本与上次提交不一致，请刷新后重试',
          };
        }
        const reusedKey = existing.idempotencyKey ?? keyGenerator();
        existing.idempotencyKey = reusedKey;
        existing.state = 'submitting';
        return { ok: true, key, idempotencyKey: reusedKey, decision: existing.decision };
      }
      return { ok: false, error: 'submission_locked', notice: lockedNotice(existing.state) };
    },
    recordResult(key, result) {
      const record = records.get(key);
      if (!record || record.state !== 'submitting') return toSnapshot(record);
      applyRecordResult(record, result);
      return toSnapshot(record);
    },
    abandonSubmitting(key) {
      const record = records.get(key);
      if (!record || record.state !== 'submitting') return false;
      records.delete(key);
      return true;
    },
    reconcileWithFeed(entryId, feed, opts = {}) {
      const notices: ReconcileNotice[] = [];
      if (opts.refreshOk === false) return notices;
      for (const [key, record] of [...records.entries()]) {
        if (record.entryId !== entryId) continue;
        const decision = reconcileRecord(record, feed, opts);
        if (!decision) continue;
        if (decision.release) {
          records.delete(key);
        } else {
          if (decision.nextState) record.state = decision.nextState;
          if (decision.purgeKey) record.idempotencyKey = undefined;
          if (decision.notice !== undefined) record.notice = decision.notice;
        }
        notices.push(decision.notice !== undefined ? { key, notice: decision.notice } : { key });
      }
      return notices;
    },
    resetAll() {
      records.clear();
    },
  };
}
