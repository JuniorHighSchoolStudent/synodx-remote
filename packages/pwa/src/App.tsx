import React, { useEffect, useRef, useState } from 'react';
import {
  parsePairingInput,
  type ExportedX25519KeyPair,
  type MobileApprovalItem,
  type MobileFeedSnapshot,
} from '@synodx/protocol';
import { VoiceBar } from './components/VoiceBar.js';
import {
  bindProfileToDeviceKeys,
  buildDefaultProfileForKeys,
  createDefaultProfile,
  DEVICE_KEYPAIR_STORAGE_KEY,
  executeResetDeviceKeys,
  loadOrCreateDeviceKeyPair,
  prepareProfileForSave,
  reconcileProfileWithDeviceKeys,
  type StorageLike,
} from './lib/keyStore.js';
import {
  deriveHostEntryId,
  getActiveHostProfile,
  HOST_BOOK_STORAGE_KEY,
  loadHostProfileBook,
  removeHostProfileLocked,
  switchActiveHostLocked,
  upsertHostProfileLocked,
  type HostProfileBook,
  type SavedHostEntry,
} from './lib/hostProfiles.js';
import {
  parseDeepLinkHash,
  resolveDeepLinkForHostBook,
  type ResolvedDeepLink,
} from './lib/deepLink.js';
import {
  consumePairingHash,
  importPairingBundle,
  type ConsumePairingHashResult,
} from './lib/pairingImport.js';
import {
  buildApprovalRequest,
  createAutoRefreshTracker,
  createProfileGenerationGuard,
  runGuardedFeedRefresh,
  type ConnectionStatus,
  type ProfileGenerationGuard,
} from './lib/feedState.js';
import {
  DirectHttpTransport,
  E2eeWssTransport,
  type ConnectionProfile,
  type LockManagerLike,
  type RemoteTransport,
} from './lib/transport.js';

export type Tab = 'feed' | 'approvals' | 'connect';

export type AmbiguousDeepLink = Extract<ResolvedDeepLink, { kind: 'ambiguous_host' }> & {
  explicitHostId?: string;
};

export interface WindowStorageEventLike {
  type: string;
  key?: string | null;
}

export interface WindowLike {
  location?: {
    hash?: string;
    pathname?: string;
    search?: string;
    protocol?: string;
    host?: string;
    origin?: string;
  };
  history?: { replaceState?: (data: unknown, title: string, url?: string) => void };
  addEventListener?: (type: string, listener: (event: WindowStorageEventLike) => void) => void;
  removeEventListener?: (type: string, listener: (event: WindowStorageEventLike) => void) => void;
}

export interface DecisionAuthState {
  blocked: boolean;
  generation: number;
  feedGeneration: number | null;
  entryId: string | null;
  hostId: string | null;
  projectId: string | null;
}

const BLOCKED_DECISION_AUTH: DecisionAuthState = {
  blocked: true,
  generation: -1,
  feedGeneration: null,
  entryId: null,
  hostId: null,
  projectId: null,
};

const MISSING_HOST_NOTICE = '目标主机已移除，请重新选择或配对';

const INITIAL_CONN_STATE: ConnectionStatus = { connected: false, hostOnline: false, note: '未配对' };

function resolveWindowTarget(explicit?: WindowLike): WindowLike | undefined {
  if (explicit) return explicit;
  return typeof globalThis.window !== 'undefined'
    ? (globalThis.window as unknown as WindowLike)
    : undefined;
}

function hashForWindow(target: WindowLike | undefined): string {
  return typeof target?.location?.hash === 'string' ? target.location.hash : '';
}

export function projectQueryFor(projectId: string | null): { query: { project: string } } | undefined {
  return projectId ? { query: { project: projectId } } : undefined;
}

export function canSubmitDecisionForProject(
  activeProjectId: string | null,
  feed: Pick<MobileFeedSnapshot, 'project_id'> | null,
): boolean;
export function canSubmitDecisionForProject(
  feed: Pick<MobileFeedSnapshot, 'project_id'> | null,
  activeProjectId: string | null,
): boolean;
export function canSubmitDecisionForProject(
  first: string | null | Pick<MobileFeedSnapshot, 'project_id'>,
  second: string | null | Pick<MobileFeedSnapshot, 'project_id'>,
): boolean {
  let activeProjectId: string | null;
  let feedArg: Pick<MobileFeedSnapshot, 'project_id'> | null;
  if (first !== null && typeof first === 'object') {
    activeProjectId = second as string | null;
    feedArg = first;
  } else if (second !== null && typeof second === 'object') {
    activeProjectId = first as string | null;
    feedArg = second;
  } else if (typeof second === 'string') {
    activeProjectId = second;
    feedArg = null;
  } else {
    activeProjectId = first as string | null;
    feedArg = null;
  }
  if (activeProjectId === null) return true;
  return feedArg !== null && feedArg.project_id === activeProjectId;
}

export function decisionRequestOptions(
  activeProjectId: string | null,
  body: Record<string, unknown>,
): { query: { project: string } | undefined; body: Record<string, unknown> } {
  return { query: projectQueryFor(activeProjectId)?.query, body };
}

export type FeedProvenanceResult =
  | { ok: true }
  | { ok: false; reason: 'missing_feed' | 'host_mismatch' | 'project_mismatch' };

export function validateFeedProvenance(
  feed: MobileFeedSnapshot | null,
  profile: ConnectionProfile | null,
  activeProjectId: string | null,
): FeedProvenanceResult {
  if (!feed || !profile) return { ok: false, reason: 'missing_feed' };
  if (feed.host_id !== profile.hostId) return { ok: false, reason: 'host_mismatch' };
  if (activeProjectId !== null && feed.project_id !== activeProjectId) return { ok: false, reason: 'project_mismatch' };
  return { ok: true };
}

export type ApprovalDecisionBlockReason = 'ambiguous_host' | 'missing_feed' | 'host_mismatch' | 'project_mismatch';

export function canSubmitApprovalDecision(args: {
  ambiguousDeepLink: AmbiguousDeepLink | null;
  feed: MobileFeedSnapshot | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
}): { ok: true } | { ok: false; reason: ApprovalDecisionBlockReason } {
  if (args.ambiguousDeepLink) return { ok: false, reason: 'ambiguous_host' };
  const provenance = validateFeedProvenance(args.feed, args.profile, args.activeProjectId);
  return provenance.ok ? { ok: true } : { ok: false, reason: provenance.reason };
}

function noticeForDecisionBlock(reason: ApprovalDecisionBlockReason): string {
  if (reason === 'ambiguous_host') return '请先选择目标主机后再审批';
  if (reason === 'missing_feed') return '当前无有效进度，已阻止审批';
  if (reason === 'host_mismatch') return '主机来源不匹配，已阻止审批';
  return '项目不匹配，已阻止审批';
}

export interface BoundFeedState {
  feed: MobileFeedSnapshot;
  generation: number;
  hostId: string;
  entryId: string | null;
  projectId: string | null;
}

export interface AppStateSetters {
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setLocalActiveEntryId?: (entryId: string | null) => void;
  setDecisionsBlocked?: (blocked: boolean) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (link: AmbiguousDeepLink | null) => void;
  advanceGeneration: () => void;
  clearFeedState?: () => void;
}

export async function applyDeepLinkHashForBook(
  rawHash: string,
  book: HostProfileBook,
  actions: AppStateSetters,
  storage?: StorageLike,
  locks?: LockManagerLike,
): Promise<void> {
  const trimmed = typeof rawHash === 'string' ? rawHash.trim() : '';
  if (!trimmed || trimmed.startsWith('#pair=')) return;
  const route = parseDeepLinkHash(trimmed);
  if (!route) return;
  const resolved = resolveDeepLinkForHostBook(route, book);
  if (resolved.kind === 'switch_and_highlight') {
    // Same active host entry + unchanged project scope: preserve live session & generation.
    if (book.activeId !== resolved.entryId) {
      try {
        const nextBook = await switchActiveHostLocked(book, resolved.entryId, { storage, locks });
        const nextProfile = getActiveHostProfile(nextBook);
        actions.setHostBook(nextBook);
        actions.setProfile(nextProfile);
        actions.setDraft(nextProfile);
      } catch {
        actions.setNotice('切换主机失败：本地存储不可用');
        return;
      }
    } else {
      actions.setProfile(getActiveHostProfile(book));
    }
    actions.setActiveProjectId(resolved.projectId ?? null);
    actions.setHighlightedApprovalId(resolved.targetId ?? null);
    actions.setAmbiguousDeepLink(null);
    actions.setDecisionsBlocked?.(false);
    actions.setTab(resolved.tab);
    return;
  }
  if (resolved.kind === 'host_not_found') {
    actions.setNotice(`未找到目标主机：${resolved.hostId}`);
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setAmbiguousDeepLink(null);
    actions.setDecisionsBlocked?.(true);
    return;
  }
  if (resolved.kind === 'ambiguous_host') {
    actions.setAmbiguousDeepLink({ ...resolved, explicitHostId: route.hostId });
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setTab(resolved.tab);
    actions.setNotice('检测到多个主机，请选择要打开的主机');
    actions.setDecisionsBlocked?.(true);
    return;
  }
  actions.setAmbiguousDeepLink(null);
  actions.setActiveProjectId(resolved.projectId ?? null);
  actions.setHighlightedApprovalId(resolved.targetId ?? null);
  actions.setDecisionsBlocked?.(false);
  actions.setTab(resolved.tab);
}

export interface HostBookStorageSyncContext {
  activeEntryId?: string | null;
  activeProjectId?: string | null;
  ambiguousDeepLink?: AmbiguousDeepLink | null;
  locationHash?: string;
}

function reresolveAmbiguousDeepLink(
  prev: AmbiguousDeepLink,
  reloaded: HostProfileBook,
  currentHash: string,
): AmbiguousDeepLink | { kind: 'host_not_found'; hostId: string } {
  const explicitHostId = prev.explicitHostId ?? parseDeepLinkHash(currentHash)?.hostId;
  if (explicitHostId !== undefined) {
    const matching = reloaded.hosts.filter((host) => host.profile.hostId === explicitHostId);
    if (matching.length === 0) return { kind: 'host_not_found', hostId: explicitHostId };
    return { ...prev, explicitHostId, candidates: matching };
  }
  const byId = new Map(reloaded.hosts.map((entry) => [entry.id, entry]));
  const candidates = prev.candidates
    .map((candidate) => byId.get(candidate.id))
    .filter((entry): entry is SavedHostEntry => Boolean(entry));
  return { ...prev, candidates: candidates.length > 0 ? candidates : reloaded.hosts };
}

function clearMissingHostSync(actions: AppStateSetters, reloaded: HostProfileBook, notice: string): void {
  actions.setHostBook(reloaded);
  actions.setProfile(null);
  actions.setLocalActiveEntryId?.(null);
  actions.setActiveProjectId(null);
  actions.setHighlightedApprovalId(null);
  actions.setAmbiguousDeepLink(null);
  actions.setDecisionsBlocked?.(true);
  actions.clearFeedState?.();
  actions.setNotice(notice);
  actions.advanceGeneration();
}

export function applyHostBookStorageSync(
  actions: AppStateSetters,
  storage?: StorageLike,
  context: HostBookStorageSyncContext = {},
): void {
  const reloaded = loadHostProfileBook(storage);
  const hash = context.locationHash ?? hashForWindow(resolveWindowTarget());
  const route = parseDeepLinkHash(hash);
  const hashResolution = route ? resolveDeepLinkForHostBook(route, reloaded) : null;
  const localAmbiguous = context.ambiguousDeepLink ?? null;

  if (reloaded.hosts.length === 0) {
    clearMissingHostSync(actions, reloaded, '当前主机已在其他标签页移除，已阻止审批');
    return;
  }
  if (localAmbiguous || hashResolution?.kind === 'ambiguous_host') {
    const preserved = hashResolution?.kind === 'ambiguous_host'
      ? { ...hashResolution, explicitHostId: route?.hostId }
      : reresolveAmbiguousDeepLink(localAmbiguous!, reloaded, hash);
    if (preserved.kind === 'host_not_found') {
      clearMissingHostSync(actions, reloaded, MISSING_HOST_NOTICE);
      return;
    }
    actions.setHostBook(reloaded);
    actions.setAmbiguousDeepLink(preserved);
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setDecisionsBlocked?.(true);
    actions.clearFeedState?.();
    return;
  }
  const hasLocalScope = (context.activeProjectId !== null && context.activeProjectId !== undefined)
    || Boolean(context.activeEntryId);
  if (hasLocalScope) {
    const retainedLocalEntryId = context.activeEntryId ?? null;
    const entry = retainedLocalEntryId
      ? reloaded.hosts.find((host) => host.id === retainedLocalEntryId) ?? null
      : null;
    if (entry) {
      // Reconcile with the locally selected entry, never the foreign persisted activeId.
      actions.setHostBook({ ...reloaded, activeId: retainedLocalEntryId });
      actions.setProfile(entry.profile);
      actions.setLocalActiveEntryId?.(retainedLocalEntryId);
      actions.setDecisionsBlocked?.(false);
      actions.setAmbiguousDeepLink(null);
      return;
    }
    clearMissingHostSync(actions, { ...reloaded, activeId: null }, '当前主机已在其他标签页移除，已阻止审批');
    return;
  }
  const active = getActiveHostProfile(reloaded);
  actions.setHostBook(reloaded);
  actions.setProfile(active);
  actions.setLocalActiveEntryId?.(reloaded.activeId);
  actions.setDraft(active);
  actions.setDecisionsBlocked?.(false);
  actions.advanceGeneration();
}

export async function applyManualHostSwitch(
  entryId: string,
  book: HostProfileBook,
  actions: AppStateSetters,
  storage?: StorageLike,
  locks?: LockManagerLike,
): Promise<boolean> {
  try {
    const nextBook = await switchActiveHostLocked(book, entryId, { storage, locks });
    const nextProfile = getActiveHostProfile(nextBook);
    actions.setHostBook(nextBook);
    actions.setProfile(nextProfile);
    actions.setDraft(nextProfile);
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setAmbiguousDeepLink(null);
    const entry = nextBook.hosts.find((host) => host.id === entryId);
    actions.setNotice(`已切换到主机：${entry?.label ?? entryId}`);
    return true;
  } catch {
    actions.setNotice('切换主机失败：本地存储不可用');
    return false;
  }
}

export interface GuardedFeedRefreshArgs {
  transport: RemoteTransport;
  guard: ProfileGenerationGuard;
  gen: number;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  onApply: (feed: MobileFeedSnapshot) => void;
  onClear: () => void;
  onNotice: (notice: string) => void;
}

export async function executeGuardedFeedRefresh(args: GuardedFeedRefreshArgs): Promise<boolean> {
  let provenanceOk = false;
  const applied = await runGuardedFeedRefresh<MobileFeedSnapshot>(
    args.guard,
    args.gen,
    () => args.transport.request<MobileFeedSnapshot>('GET', '/api/v1/mobile/feed', projectQueryFor(args.activeProjectId)),
    (body) => {
      const check = validateFeedProvenance(body, args.profile, args.activeProjectId);
      if (!check.ok) {
        args.onClear();
        args.onNotice(check.reason === 'host_mismatch' ? '主机来源不匹配，已拒绝显示进度' : '进度来源不匹配，已拒绝显示进度');
        return;
      }
      provenanceOk = true;
      args.onApply(body);
    },
    (err) => args.onNotice(err instanceof Error ? err.message : '拉取进度失败'),
  );
  return applied && provenanceOk;
}

export function isLiveDecisionAuthorized(args: {
  live: DecisionAuthState;
  guard: ProfileGenerationGuard;
  gen: number;
  entryId: string | null;
  hostId: string | null;
  projectId: string | null;
  feedState: BoundFeedState | null;
  feed: MobileFeedSnapshot | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
}): boolean {
  const { live } = args;
  if (live.blocked) return false;
  if (!args.guard.isCurrent(args.gen) || live.generation !== args.gen) return false;
  if (live.feedGeneration !== args.gen) return false;
  if (live.entryId !== args.entryId || live.hostId !== args.hostId || live.projectId !== args.projectId) return false;
  const bound = args.feedState;
  return bound !== null
    && bound.generation === args.gen
    && bound.feed === args.feed
    && bound.feed.host_id === args.profile?.hostId
    && (args.activeProjectId === null || bound.feed.project_id === args.activeProjectId);
}

export interface GuardedApprovalDecisionArgs {
  transport: RemoteTransport;
  guard: ProfileGenerationGuard;
  gen: number;
  item: MobileApprovalItem;
  decision: 'approve' | 'reject';
  feed: MobileFeedSnapshot | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  onNotice: (notice: string) => void;
  onRefresh: () => Promise<boolean>;
  feedState?: BoundFeedState | null;
  hasAmbiguousDeepLink?: boolean;
  liveAuth?: {
    live: DecisionAuthState;
    entryId: string | null;
    hostId: string | null;
    projectId: string | null;
  };
}

export async function executeGuardedApprovalDecision(args: GuardedApprovalDecisionArgs): Promise<boolean> {
  // Generation must already be current before any dispatch or side effect.
  if (!args.guard.isCurrent(args.gen)) return false;
  const eligibility = canSubmitApprovalDecision({
    ambiguousDeepLink: args.ambiguousDeepLink,
    feed: args.feed,
    profile: args.profile,
    activeProjectId: args.activeProjectId,
  });
  if (!eligibility.ok) {
    args.onNotice(noticeForDecisionBlock(eligibility.reason));
    return false;
  }
  if (args.hasAmbiguousDeepLink) return false;
  if (args.feedState !== undefined) {
    const bound = args.feedState;
    const boundOk = bound !== null
      && bound.generation === args.gen
      && bound.feed === args.feed
      && bound.feed.host_id === args.profile?.hostId
      && (args.activeProjectId === null || bound.feed.project_id === args.activeProjectId);
    if (!boundOk) return false;
  }
  if (args.liveAuth && !isLiveDecisionAuthorized({
    ...args.liveAuth,
    guard: args.guard,
    gen: args.gen,
    feedState: args.feedState ?? null,
    feed: args.feed,
    profile: args.profile,
    activeProjectId: args.activeProjectId,
  })) return false;
  const req = buildApprovalRequest(args.item, args.decision, args.feed!.inbox_revision ?? 1, `pwa-${args.item.id}-${Date.now()}`);
  if (!req) return false;
  try {
    const res = await args.transport.request(req.method, req.path, decisionRequestOptions(args.activeProjectId, req.body));
    if (!args.guard.isCurrent(args.gen)) return false;
    args.onNotice(res.status === 200 ? `已提交：${args.decision === 'approve' ? '批准' : '打回'}` : `审批失败 (${res.status})`);
    await args.onRefresh();
    return res.status === 200;
  } catch (err) {
    if (args.guard.isCurrent(args.gen)) args.onNotice(err instanceof Error ? err.message : '审批失败');
    return false;
  }
}

function FeedPanel({ feed, approvalsCount, onRefresh }: {
  feed: MobileFeedSnapshot | null;
  approvalsCount: number;
  onRefresh: () => void;
}) {
  const tasks = feed?.active_tasks ?? [];
  return (
    <div className="card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <strong>活跃进度</strong>
        <button className="btn" onClick={onRefresh}>刷新</button>
      </div>
      <div style={{ fontSize: 13, color: 'var(--muted)' }}>
        调度状态：{feed?.dispatch_state ?? '未知'} · 待审批：{approvalsCount}
      </div>
      {tasks.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--muted)' }}>暂无活跃任务，可在底部语音或文字派活。</div>
      ) : (
        tasks.map((t) => (
          <div key={t.id} style={{ padding: 10, borderRadius: 10, background: 'var(--surface-alt)' }}>
            <div style={{ fontWeight: 600, fontSize: 14 }}>{t.title}</div>
            <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 4 }}>阶段：{t.stage} · {t.status}</div>
          </div>
        ))
      )}
    </div>
  );
}

function ApprovalsPanel({ approvals, highlightedApprovalId, onDecision }: {
  approvals: MobileApprovalItem[];
  highlightedApprovalId?: string | null;
  onDecision: (item: MobileApprovalItem, decision: 'approve' | 'reject') => void;
}) {
  return (
    <div className="card">
      <strong>待办与审批（{approvals.length}）</strong>
      {approvals.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--muted)' }}>当前无待审批事项。</div>
      ) : (
        approvals.map((item) => (
          <div
            key={item.id}
            style={{
              padding: 12,
              borderRadius: 10,
              background: 'var(--surface-alt)',
              border: item.id === highlightedApprovalId ? '1px solid var(--accent)' : '1px solid transparent',
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <div style={{ fontWeight: 600 }}>{item.title}</div>
            <div style={{ fontSize: 13, color: 'var(--muted)' }}>{item.summary}</div>
            {item.kind === 'help_request' && (
              <div style={{ display: 'flex', gap: 8 }}>
                <button className="btn btn-primary" onClick={() => onDecision(item, 'approve')}>批准</button>
                <button className="btn btn-danger" onClick={() => onDecision(item, 'reject')}>打回</button>
              </div>
            )}
            {item.kind === 'turn_approval' && (
              <div style={{ fontSize: 12, color: 'var(--muted)' }}>请在宿主机控制台确认执行</div>
            )}
          </div>
        ))
      )}
    </div>
  );
}

function DeviceKeyRow({ deviceKey, onCopy }: { deviceKey: string; onCopy: () => void }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <strong style={{ fontSize: 13 }}>设备 X25519 公钥（只读）</strong>
      <div className="input" style={{ fontFamily: 'monospace', fontSize: 11, wordBreak: 'break-all', userSelect: 'all' }}>
        {deviceKey || '尚未生成'}
      </div>
      <button className="btn" disabled={!deviceKey} onClick={onCopy}>复制公钥</button>
    </div>
  );
}

function PairingImportBox({ onImport }: { onImport: (raw: string) => Promise<void> }) {
  const [pairInput, setPairInput] = useState('');
  const [importing, setImporting] = useState(false);
  const handleImport = async () => {
    if (!pairInput.trim() || importing) return;
    setImporting(true);
    try {
      await onImport(pairInput);
    } finally {
      setImporting(false);
    }
  };
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <input
        className="input"
        placeholder="一键导入配对链接 / 二维码内容"
        value={pairInput}
        disabled={importing}
        onChange={(e) => setPairInput(e.target.value)}
      />
      <button className="btn btn-primary" disabled={importing || !pairInput.trim()} onClick={() => void handleImport()}>
        导入配对
      </button>
    </div>
  );
}

function SavedHostsPanel({ hosts, activeId, onSwitch, onRemove, onAddHost }: {
  hosts: SavedHostEntry[];
  activeId: string | null;
  onSwitch: (entryId: string) => void;
  onRemove: (entryId: string) => void;
  onAddHost: () => void;
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <strong style={{ fontSize: 13 }}>已保存主机（{hosts.length}）</strong>
        <button className="btn" onClick={onAddHost}>添加主机</button>
      </div>
      {hosts.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--muted)' }}>暂无已保存主机。</div>
      ) : (
        hosts.map((host) => (
          <div key={host.id} style={{ display: 'flex', gap: 8, alignItems: 'center', padding: 8, borderRadius: 10, background: 'var(--surface-alt)' }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{host.label}{host.id === activeId ? '（当前）' : ''}</div>
              <div style={{ fontSize: 11, color: 'var(--muted)' }}>{host.profile.mode} · {host.profile.hostId}</div>
            </div>
            <button className="btn" disabled={host.id === activeId} onClick={() => onSwitch(host.id)}>切换</button>
            <button className="btn btn-danger" onClick={() => onRemove(host.id)}>移除</button>
          </div>
        ))
      )}
    </div>
  );
}

function ConnectPanel({ draft, deviceKey, savedHosts, activeHostId, onDraftChange, onApply, onImportPairing, onCopyPublicKey, onResetKeys, onSwitchHost, onRemoveHost, onAddHost }: {
  draft: ConnectionProfile;
  deviceKey: string;
  savedHosts: SavedHostEntry[];
  activeHostId: string | null;
  onDraftChange: (next: ConnectionProfile) => void;
  onApply: () => void;
  onImportPairing: (raw: string) => Promise<void>;
  onCopyPublicKey: () => void;
  onResetKeys: () => void;
  onSwitchHost: (entryId: string) => void;
  onRemoveHost: (entryId: string) => void;
  onAddHost: () => void;
}) {
  return (
    <div className="card">
      <strong>连接与 E2EE 配对</strong>
      <SavedHostsPanel
        hosts={savedHosts}
        activeId={activeHostId}
        onSwitch={onSwitchHost}
        onRemove={onRemoveHost}
        onAddHost={onAddHost}
      />
      <DeviceKeyRow deviceKey={deviceKey} onCopy={onCopyPublicKey} />
      <PairingImportBox onImport={onImportPairing} />
      <select
        className="input"
        value={draft.mode}
        onChange={(e) => onDraftChange({ ...draft, mode: e.target.value as ConnectionProfile['mode'] })}
      >
        <option value="relay_e2ee">公网零知识 E2EE WSS 中继</option>
        <option value="direct_http">局域网 / Tailscale 直连</option>
      </select>
      {draft.mode === 'relay_e2ee' ? (
        <>
          <input className="input" placeholder="Relay WSS URL" value={draft.relayWsUrl} onChange={(e) => onDraftChange({ ...draft, relayWsUrl: e.target.value })} />
          <input className="input" placeholder="Host ID" value={draft.hostId} onChange={(e) => onDraftChange({ ...draft, hostId: e.target.value })} />
          <input className="input" placeholder="Device ID" value={draft.deviceId} onChange={(e) => onDraftChange({ ...draft, deviceId: e.target.value })} />
          <input className="input" placeholder="Host X25519 公钥" value={draft.hostPublicKey} onChange={(e) => onDraftChange({ ...draft, hostPublicKey: e.target.value })} />
          <input className="input" placeholder="Relay Ticket" value={draft.relayTicket} onChange={(e) => onDraftChange({ ...draft, relayTicket: e.target.value })} />
        </>
      ) : (
        <>
          <input className="input" placeholder="直连基地址 (如 https://host.ts.net)" value={draft.directBaseUrl} onChange={(e) => onDraftChange({ ...draft, directBaseUrl: e.target.value })} />
          <input className="input" placeholder="Device Bearer Token" value={draft.directToken} onChange={(e) => onDraftChange({ ...draft, directToken: e.target.value })} />
        </>
      )}
      <div style={{ display: 'flex', gap: 8 }}>
        <button className="btn btn-primary" onClick={onApply}>保存并连接</button>
        <button className="btn btn-danger" onClick={onResetKeys}>重置密钥</button>
      </div>
    </div>
  );
}

function TopbarHostSwitcher({ hosts, activeId, onSwitch }: {
  hosts: SavedHostEntry[];
  activeId: string | null;
  onSwitch: (entryId: string) => void;
}) {
  if (hosts.length <= 1) return null;
  return (
    <select
      className="input"
      aria-label="切换主机"
      value={activeId ?? ''}
      style={{ maxWidth: 150, fontSize: 12 }}
      onChange={(e) => onSwitch(e.target.value)}
    >
      {hosts.map((host) => (
        <option key={host.id} value={host.id}>{host.label} ({host.profile.hostId})</option>
      ))}
    </select>
  );
}

function ambiguousCandidateLabel(host: SavedHostEntry): string {
  const endpoint = host.profile.mode === 'direct_http' ? host.profile.directBaseUrl : host.profile.relayWsUrl;
  const fingerprint = host.profile.hostPublicKey ? host.profile.hostPublicKey.slice(0, 8) : '无公钥';
  return `${host.label} · ${host.profile.hostId} · ${host.profile.mode} · ${endpoint} · ${fingerprint}`;
}

function AmbiguousHostPicker({ ambiguous, onPick }: {
  ambiguous: AmbiguousDeepLink;
  onPick: (entryId: string) => void;
}) {
  return (
    <div className="card" style={{ borderColor: 'var(--warn)', padding: '8px 12px', display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ fontSize: 13 }}>检测到多个主机，请选择要打开的主机（需手动确认，不会自动审批）</div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
        {ambiguous.candidates.map((host) => (
          <button key={host.id} className="btn" onClick={() => onPick(host.id)}>
            {ambiguousCandidateLabel(host)}
          </button>
        ))}
      </div>
    </div>
  );
}

interface AppViewProps {
  tab: Tab;
  setTab: (tab: Tab) => void;
  localActiveEntryId: string | null;
  title: string;
  connState: ConnectionStatus;
  notice: string | null;
  feed: MobileFeedSnapshot | null;
  approvalsCount: number;
  onRefresh: () => void;
  onDecision: (item: MobileApprovalItem, decision: 'approve' | 'reject') => void;
  draft: ConnectionProfile | null;
  onDraftChange: (next: ConnectionProfile) => void;
  onApply: () => void;
  deviceKey: string;
  onCopyPublicKey: () => void;
  onImportPairing: (raw: string) => Promise<void>;
  onResetKeys: () => void;
  transport: RemoteTransport | null;
  onNotice: (notice: string) => void;
  hostBook: HostProfileBook;
  highlightedApprovalId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  onPickAmbiguousHost: (entryId: string) => void;
  onSwitchHost: (entryId: string) => void;
  onRemoveHost: (entryId: string) => void;
  onAddHost: () => void;
}

function AppView(props: AppViewProps) {
  const { tab, setTab, title, connState, notice, feed, approvalsCount } = props;
  return (
    <div className="app-shell" data-active-entry-id={props.localActiveEntryId ?? ''}>
      <header className="topbar">
        <div>
          <strong style={{ fontSize: 16 }}>SynodX Remote</strong>
          <div style={{ fontSize: 11, color: 'var(--muted)' }}>{title}</div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <TopbarHostSwitcher hosts={props.hostBook.hosts} activeId={props.hostBook.activeId} onSwitch={props.onSwitchHost} />
          <span className="badge">
            <span style={{ color: connState.connected && connState.hostOnline ? 'var(--success)' : 'var(--warn)' }}>●</span>
            {connState.note}
          </span>
        </div>
      </header>
      <main style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 12 }}>
        {notice && (
          <div className="card" style={{ borderColor: 'var(--accent)', padding: '8px 12px', fontSize: 13 }}>
            {notice}
          </div>
        )}
        {props.ambiguousDeepLink && (
          <AmbiguousHostPicker ambiguous={props.ambiguousDeepLink} onPick={props.onPickAmbiguousHost} />
        )}
        {tab === 'feed' && (
          <FeedPanel feed={feed} approvalsCount={approvalsCount} onRefresh={props.onRefresh} />
        )}
        {tab === 'approvals' && !props.ambiguousDeepLink && (
          <ApprovalsPanel
            approvals={feed?.pending_approvals ?? []}
            highlightedApprovalId={props.highlightedApprovalId}
            onDecision={props.onDecision}
          />
        )}
        {tab === 'connect' && props.draft && (
          <ConnectPanel
            draft={props.draft}
            deviceKey={props.deviceKey}
            savedHosts={props.hostBook.hosts}
            activeHostId={props.hostBook.activeId}
            onDraftChange={props.onDraftChange}
            onApply={props.onApply}
            onImportPairing={props.onImportPairing}
            onCopyPublicKey={props.onCopyPublicKey}
            onResetKeys={props.onResetKeys}
            onSwitchHost={props.onSwitchHost}
            onRemoveHost={props.onRemoveHost}
            onAddHost={props.onAddHost}
          />
        )}
      </main>
      <VoiceBar transport={props.transport} projectId={feed?.project_id ?? 'default'} onDispatched={props.onNotice} />
      <nav className="bottom-nav">
        <div className="bottom-nav-inner">
          <button className={`nav-tab ${tab === 'feed' ? 'active' : ''}`} onClick={() => setTab('feed')}>进度</button>
          <button className={`nav-tab ${tab === 'approvals' ? 'active' : ''}`} onClick={() => setTab('approvals')}>
            审批{approvalsCount > 0 ? ` (${approvalsCount})` : ''}
          </button>
          <button className={`nav-tab ${tab === 'connect' ? 'active' : ''}`} onClick={() => setTab('connect')}>连接</button>
        </div>
      </nav>
    </div>
  );
}

interface RemoteSessionOptions {
  transportFactory?: (profile: ConnectionProfile) => RemoteTransport;
  storage?: StorageLike;
  locks?: LockManagerLike;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  onDecisionHandlerChange?: (handler: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null) => void;
}

function createSessionTransport(profile: ConnectionProfile, options: RemoteSessionOptions): RemoteTransport {
  if (options.transportFactory) return options.transportFactory(profile);
  return profile.mode === 'direct_http'
    ? new DirectHttpTransport(profile.directBaseUrl, profile.directToken)
    : new E2eeWssTransport(profile, { storage: options.storage, locks: options.locks });
}

function syncSessionDecisionAuth(
  decisionAuthRef: React.RefObject<DecisionAuthState>,
  profile: ConnectionProfile | null,
  activeProjectId: string | null,
  gen: number,
): void {
  decisionAuthRef.current = {
    blocked: decisionAuthRef.current.blocked,
    generation: gen,
    feedGeneration: null,
    entryId: profile ? deriveHostEntryId(profile) : null,
    hostId: profile?.hostId ?? null,
    projectId: activeProjectId,
  };
}

function subscribeSessionTransport(args: {
  transport: RemoteTransport;
  gen: number;
  guard: ProfileGenerationGuard;
  refresh: () => void;
  setConnState: (state: ConnectionStatus) => void;
}): () => void {
  const tracker = createAutoRefreshTracker();
  let disposed = false;
  const triggerRefresh = () => {
    if (!disposed && args.guard.isCurrent(args.gen)) args.refresh();
  };
  const unStatus = args.transport.onStatus((st) => {
    if (!args.guard.isCurrent(args.gen)) return;
    args.setConnState(st);
    if (tracker.onStatus(st)) triggerRefresh();
  });
  const unEvent = args.transport.onEvent(() => {
    if (args.guard.isCurrent(args.gen)) triggerRefresh();
  });
  return () => {
    disposed = true;
    unStatus();
    unEvent();
  };
}

function dispatchSessionDecision(args: {
  active: RemoteTransport;
  capturedGen: number;
  guard: ProfileGenerationGuard;
  item: MobileApprovalItem;
  decision: 'approve' | 'reject';
  feedState: BoundFeedState | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  onNotice: (text: string) => void;
  onRefresh: () => Promise<boolean>;
}): Promise<boolean> {
  return executeGuardedApprovalDecision({
    transport: args.active,
    guard: args.guard,
    gen: args.capturedGen,
    item: args.item,
    decision: args.decision,
    feed: args.feedState?.feed ?? null,
    profile: args.profile,
    activeProjectId: args.activeProjectId,
    ambiguousDeepLink: args.ambiguousDeepLink,
    feedState: args.feedState,
    hasAmbiguousDeepLink: Boolean(args.ambiguousDeepLink),
    liveAuth: {
      live: args.decisionAuthRef.current,
      entryId: args.profile ? deriveHostEntryId(args.profile) : null,
      hostId: args.profile?.hostId ?? null,
      projectId: args.activeProjectId,
    },
    onNotice: args.onNotice,
    onRefresh: args.onRefresh,
  });
}

function useRemoteSession(
  profile: ConnectionProfile | null,
  activeProjectId: string | null,
  sessionEpoch: number,
  ambiguousDeepLink: AmbiguousDeepLink | null,
  options: RemoteSessionOptions,
  setTab: (tab: Tab) => void,
  setDraft: (profile: ConnectionProfile | null) => void,
) {
  const [sessionBinding, setSessionBinding] = useState<{ transport: RemoteTransport; gen: number } | null>(null);
  const [connState, setConnState] = useState<ConnectionStatus>(INITIAL_CONN_STATE);
  const [feedState, setFeedState] = useState<BoundFeedState | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const generationRef = options.generationRef;
  const transport = sessionBinding?.transport ?? null;
  const sessionGen = sessionBinding?.gen ?? 0;
  const refreshFeed = async (
    active: RemoteTransport | null = transport,
    gen = generationRef.current.current(),
    projectId: string | null = activeProjectId,
  ) => {
    if (!active) return false;
    return executeGuardedFeedRefresh({
      transport: active,
      guard: generationRef.current,
      gen,
      profile,
      activeProjectId: projectId,
      onApply: (body) => {
        setFeedState({
          feed: body, generation: gen, hostId: profile?.hostId ?? body.host_id,
          entryId: profile ? deriveHostEntryId(profile) : null, projectId,
        });
        if (options.decisionAuthRef.current.generation === gen) options.decisionAuthRef.current.feedGeneration = gen;
      },
      onClear: () => {
        setFeedState(null);
        options.decisionAuthRef.current.feedGeneration = null;
      },
      onNotice: (text) => setNotice(text),
    });
  };
  useEffect(() => {
    const gen = generationRef.current.advance();
    syncSessionDecisionAuth(options.decisionAuthRef, profile, activeProjectId, gen);
    setFeedState(null);
    setSessionBinding(null);
    if (!profile) {
      setTab('connect');
      return () => { generationRef.current.advance(); };
    }
    setDraft(profile);
    const next = createSessionTransport(profile, options);
    const unsub = subscribeSessionTransport({
      transport: next, gen, guard: generationRef.current, setConnState,
      refresh: () => { void refreshFeed(next, gen); },
    });
    setSessionBinding({ transport: next, gen });
    return () => {
      generationRef.current.advance();
      unsub();
      next.close();
      setSessionBinding(null);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile, activeProjectId, sessionEpoch]);
  const handleDecision = async (item: MobileApprovalItem, decision: 'approve' | 'reject'): Promise<void> => {
    const active = sessionBinding?.transport ?? null;
    const capturedGen = sessionGen;
    if (!active || !generationRef.current.isCurrent(capturedGen)) return;
    await dispatchSessionDecision({
      active, capturedGen, guard: generationRef.current, item, decision, feedState,
      profile, activeProjectId, ambiguousDeepLink, decisionAuthRef: options.decisionAuthRef,
      onNotice: (text) => setNotice(text),
      onRefresh: () => refreshFeed(active, capturedGen, activeProjectId),
    });
  };
  useEffect(() => {
    options.onDecisionHandlerChange?.(handleDecision);
    return () => options.onDecisionHandlerChange?.(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [handleDecision, options.onDecisionHandlerChange]);
  return { transport, sessionGen, connState, feedState, setFeedState, notice, setNotice, generationRef, refreshFeed, handleDecision };
}

interface DeviceBootstrapArgs {
  storage?: StorageLike;
  locks?: LockManagerLike;
  windowTarget?: WindowLike;
  identityEpochRef?: React.RefObject<number>;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setDecisionsBlocked?: (blocked: boolean) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (deepLink: AmbiguousDeepLink | null) => void;
}

function useDeviceBootstrap(args: DeviceBootstrapArgs): {
  deviceKeys: ExportedX25519KeyPair | null;
  setDeviceKeys: (keys: ExportedX25519KeyPair) => void;
} {
  const {
    storage,
    locks,
    windowTarget,
    identityEpochRef,
    setHostBook,
    setProfile,
    setDecisionsBlocked,
    setDraft,
    setTab,
    setNotice,
    setActiveProjectId,
    setHighlightedApprovalId,
    setAmbiguousDeepLink,
  } = args;
  const [deviceKeys, setDeviceKeys] = useState<ExportedX25519KeyPair | null>(null);
  const pairingRef = useRef<ConsumePairingHashResult | null>(null);
  const bootGenRef = useRef(0);

  useEffect(() => {
    let cancelled = false;
    const bootGen = ++bootGenRef.current;
    const startIdentityEpoch = identityEpochRef?.current ?? 0;
    const isStale = () => cancelled || bootGenRef.current !== bootGen
      || (identityEpochRef?.current ?? 0) !== startIdentityEpoch;
    if (pairingRef.current === null) {
      const loc = windowTarget?.location;
      pairingRef.current = loc
        ? consumePairingHash(
          { pathname: loc.pathname ?? '/', search: loc.search ?? '', hash: loc.hash ?? '' },
          (url) => windowTarget.history?.replaceState?.(null, '', url),
        )
        : { found: false };
    }
    const pairing = pairingRef.current;
    if (pairing.found && !pairing.ok) setNotice(`配对链接无效：${pairing.error}`);
    const pendingBundle = pairing.found && pairing.ok ? pairing.bundle : null;
    void (async () => {
      let keys: ExportedX25519KeyPair;
      try {
        keys = await loadOrCreateDeviceKeyPair(storage, locks);
      } catch {
        if (!cancelled && !isStale()) setNotice('本机密钥存储不可用，无法初始化配对身份');
        return;
      }
      if (isStale()) return;
      setDeviceKeys(keys);
      const book = loadHostProfileBook(storage);
      const active = getActiveHostProfile(book);
      if (active) {
        const reconciled = reconcileProfileWithDeviceKeys(active, keys);
        if (reconciled !== active) {
          try {
            const nextBook = await upsertHostProfileLocked(book, reconciled, { storage, locks });
            if (isStale()) return;
            setHostBook(nextBook);
            setProfile(reconciled);
            setDecisionsBlocked?.(false);
          } catch {
            if (!isStale()) setNotice('保存主机配置失败：本地存储不可用');
          }
        }
      } else {
        const created = bindProfileToDeviceKeys(await createDefaultProfile(storage), keys);
        if (isStale()) return;
        setDraft(created);
      }
      if (!pendingBundle) return;
      try {
        const imported = await importPairingBundle(pendingBundle, keys, getActiveHostProfile(loadHostProfileBook(storage)));
        if (isStale()) return;
        const nextBook = await upsertHostProfileLocked(loadHostProfileBook(storage), imported, { storage, locks });
        if (isStale()) return;
        setHostBook(nextBook);
        setProfile(imported);
        setDecisionsBlocked?.(false);
        setDraft(imported);
        setActiveProjectId(null);
        setHighlightedApprovalId(null);
        setAmbiguousDeepLink(null);
        setTab('feed');
        setNotice('已通过配对链接导入配置');
      } catch (err) {
        if (!isStale()) setNotice(`配对导入失败：${err instanceof Error ? err.message : '未知错误'}`);
      }
    })();
    return () => {
      cancelled = true;
      bootGenRef.current += 1;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { deviceKeys, setDeviceKeys };
}

interface ProfileActionsArgs {
  storage?: StorageLike;
  locks?: LockManagerLike;
  draft: ConnectionProfile | null;
  deviceKeys: ExportedX25519KeyPair | null;
  generationRef: { current: ProfileGenerationGuard };
  hostBook: HostProfileBook;
  setDeviceKeys: (keys: ExportedX25519KeyPair) => void;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setDecisionsBlocked?: (blocked: boolean) => void;
  blockIdentityReset: () => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (deepLink: AmbiguousDeepLink | null) => void;
}

function copyDevicePublicKey(deviceKeys: ExportedX25519KeyPair | null, setNotice: (notice: string | null) => void) {
  const key = deviceKeys?.publicKey;
  if (!key) return;
  const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined;
  if (!clipboard) {
    setNotice('当前环境不支持自动复制，请手动复制公钥');
    return;
  }
  void clipboard.writeText(key)
    .then(() => setNotice('设备公钥已复制'))
    .catch(() => setNotice('复制失败，请手动复制公钥'));
}

async function importPairingIntoBook(args: {
  raw: string;
  storage?: StorageLike;
  locks?: LockManagerLike;
  deviceKeys: ExportedX25519KeyPair | null;
  generationRef: { current: ProfileGenerationGuard };
  onNotice: (notice: string) => void;
  onApplied: (profile: ConnectionProfile, book: HostProfileBook) => void;
}): Promise<void> {
  if (!args.deviceKeys) {
    args.onNotice('设备密钥尚未就绪');
    return;
  }
  const parsed = parsePairingInput(args.raw);
  if (!parsed.ok) {
    args.onNotice(`配对链接无效：${parsed.error}`);
    return;
  }
  const gen = args.generationRef.current.current();
  try {
    const existing = getActiveHostProfile(loadHostProfileBook(args.storage));
    const next = await importPairingBundle(parsed.bundle, args.deviceKeys, existing);
    if (!args.generationRef.current.isCurrent(gen)) return;
    const nextBook = await upsertHostProfileLocked(
      loadHostProfileBook(args.storage), next, { storage: args.storage, locks: args.locks },
    );
    args.onApplied(next, nextBook);
  } catch (err) {
    if (args.generationRef.current.isCurrent(gen)) {
      args.onNotice(`配对导入失败：${err instanceof Error ? err.message : '未知错误'}`);
    }
  }
}

function useProfileActions(args: ProfileActionsArgs) {
  const {
    storage,
    locks,
    draft,
    deviceKeys,
    generationRef,
    hostBook,
    setDeviceKeys,
    setHostBook,
    setProfile,
    setDecisionsBlocked,
    blockIdentityReset,
    setDraft,
    setTab,
    setNotice,
    setActiveProjectId,
    setHighlightedApprovalId,
    setAmbiguousDeepLink,
  } = args;
  const clearDeepLinkScope = () => {
    setActiveProjectId(null);
    setHighlightedApprovalId(null);
    setAmbiguousDeepLink(null);
  };
  const applyDraft = async () => {
    if (!draft) return;
    try {
      const next = prepareProfileForSave(draft, deviceKeys);
      const nextBook = await upsertHostProfileLocked(hostBook, next, { storage, locks });
      setHostBook(nextBook);
      setProfile(next);
      setDecisionsBlocked?.(false);
      setDraft(next);
      clearDeepLinkScope();
      setTab('feed');
      setNotice('连接配置已保存');
    } catch {
      setNotice('保存配置失败：本地存储不可用，已保留现有配置');
    }
  };
  const importPairingInput = (raw: string) => importPairingIntoBook({
    raw, storage, locks, deviceKeys, generationRef, onNotice: setNotice,
    onApplied: (next, nextBook) => {
      setHostBook(nextBook);
      setProfile(next);
      setDecisionsBlocked?.(false);
      setDraft(next);
      clearDeepLinkScope();
      setTab('feed');
      setNotice('已通过配对链接导入配置');
    },
  });
  const resetDeviceKeys = async () => {
    blockIdentityReset();
    try {
      const { nextKeys, nextDraft } = await executeResetDeviceKeys({ storage, locks });
      setDeviceKeys(nextKeys);
      setDraft(nextDraft);
      setProfile(null);
      setHostBook(loadHostProfileBook(storage));
      clearDeepLinkScope();
      setNotice('已重置本机密钥，请重新配对');
    } catch {
      setNotice('重置密钥失败：本地存储不可用，已保留现有配置');
    }
  };
  const addHostDraft = () => {
    if (!deviceKeys) {
      setNotice('设备密钥尚未就绪');
      return;
    }
    setDraft(buildDefaultProfileForKeys(deviceKeys));
    setTab('connect');
    setNotice('请填写新主机配置后保存');
  };

  return {
    applyDraft,
    importPairingInput,
    resetDeviceKeys,
    addHostDraft,
    copyDevicePublicKey: () => copyDevicePublicKey(deviceKeys, setNotice),
  };
}

interface HostControlsArgs {
  storage?: StorageLike;
  locks?: LockManagerLike;
  hostBook: HostProfileBook;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  deviceKeys: ExportedX25519KeyPair | null;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setDecisionsBlocked?: (blocked: boolean) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (deepLink: AmbiguousDeepLink | null) => void;
}

function useHostBookControls(args: HostControlsArgs) {
  const {
    storage,
    locks,
    hostBook,
    ambiguousDeepLink,
    deviceKeys,
    setHostBook,
    setProfile,
    setDecisionsBlocked,
    setDraft,
    setTab,
    setNotice,
    setActiveProjectId,
    setHighlightedApprovalId,
    setAmbiguousDeepLink,
  } = args;

  const switchHost = async (entryId: string) => {
    try {
      const nextBook = await switchActiveHostLocked(hostBook, entryId, { storage, locks });
      const nextProfile = getActiveHostProfile(nextBook);
      setHostBook(nextBook);
      setProfile(nextProfile);
      setDecisionsBlocked?.(false);
      setDraft(nextProfile);
      setActiveProjectId(null);
      setHighlightedApprovalId(null);
      setAmbiguousDeepLink(null);
      const entry = nextBook.hosts.find((host) => host.id === entryId);
      setNotice(`已切换到主机：${entry?.label ?? entryId}`);
    } catch {
      setNotice('切换主机失败：本地存储不可用');
    }
  };

  const removeHost = async (entryId: string) => {
    try {
      const nextBook = await removeHostProfileLocked(hostBook, entryId, { storage, locks });
      const nextProfile = getActiveHostProfile(nextBook);
      setHostBook(nextBook);
      setProfile(nextProfile);
      setDecisionsBlocked?.(false);
      setDraft(nextProfile ?? (deviceKeys ? buildDefaultProfileForKeys(deviceKeys) : null));
      setActiveProjectId(null);
      setHighlightedApprovalId(null);
      setAmbiguousDeepLink(null);
      setNotice('已移除已保存主机');
    } catch {
      setNotice('移除主机失败：本地存储不可用');
    }
  };

  const pickAmbiguousHost = async (entryId: string) => {
    try {
      const nextBook = await switchActiveHostLocked(hostBook, entryId, { storage, locks });
      const nextProfile = getActiveHostProfile(nextBook);
      setHostBook(nextBook);
      setProfile(nextProfile);
      setDecisionsBlocked?.(false);
      setDraft(nextProfile);
      setActiveProjectId(ambiguousDeepLink?.projectId ?? null);
      setHighlightedApprovalId(ambiguousDeepLink?.targetId ?? null);
      setAmbiguousDeepLink(null);
      if (ambiguousDeepLink) setTab(ambiguousDeepLink.tab);
      setNotice('已选择主机，请手动确认审批');
    } catch {
      setNotice('切换主机失败：本地存储不可用');
    }
  };

  return { switchHost, removeHost, pickAmbiguousHost };
}

function useDeepLinkRouting(
  windowTarget: WindowLike | undefined,
  hostBook: HostProfileBook,
  actions: AppStateSetters,
  storage?: StorageLike,
  locks?: LockManagerLike,
) {
  const actionsRef = useRef(actions);
  actionsRef.current = actions;
  const hostBookRef = useRef(hostBook);
  hostBookRef.current = hostBook;

  useEffect(() => {
    if (!windowTarget?.addEventListener) return;
    const onHashChange = () => {
      void applyDeepLinkHashForBook(
        hashForWindow(windowTarget),
        hostBookRef.current,
        actionsRef.current,
        storage,
        locks,
      );
    };
    onHashChange();
    windowTarget.addEventListener('hashchange', onHashChange);
    return () => windowTarget.removeEventListener?.('hashchange', onHashChange);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
}

interface CrossTabSyncArgs {
  identityReloadSeq: React.RefObject<number>;
  windowTarget?: WindowLike;
  storage?: StorageLike;
  locks?: LockManagerLike;
  actions: AppStateSetters;
  getContext: () => HostBookStorageSyncContext;
  onDeviceKeysReloaded: (keys: ExportedX25519KeyPair) => void;
  onIdentityTeardown: () => void;
  onIdentityReloadFailed: () => void;
}

function useCrossTabStorageSync(args: CrossTabSyncArgs) {
  const argsRef = useRef(args);
  argsRef.current = args;
  useEffect(() => {
    if (!args.windowTarget?.addEventListener) return;
    const onStorage = (event: WindowStorageEventLike) => {
      const current = argsRef.current;
      if (event.key !== HOST_BOOK_STORAGE_KEY && event.key !== DEVICE_KEYPAIR_STORAGE_KEY && event.key !== null) return;
      if (event.key === DEVICE_KEYPAIR_STORAGE_KEY || event.key === null) {
        const seq = ++current.identityReloadSeq.current;
        // Synchronous teardown before awaiting the identity reload.
        current.onIdentityTeardown();
        void (async () => {
          try {
            const keys = await loadOrCreateDeviceKeyPair(current.storage, current.locks);
            if (current.identityReloadSeq.current !== seq) return;
            current.onDeviceKeysReloaded(keys);
          } catch {
            if (current.identityReloadSeq.current === seq) current.onIdentityReloadFailed();
          }
        })();
      }
      if (event.key === HOST_BOOK_STORAGE_KEY || event.key === null) {
        applyHostBookStorageSync(current.actions, current.storage, current.getContext());
      }
    };
    args.windowTarget.addEventListener('storage', onStorage);
    return () => args.windowTarget?.removeEventListener?.('storage', onStorage);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
}

interface AppSyncArgs {
  identityReloadSeq: React.RefObject<number>;
  windowTarget?: WindowLike;
  storage?: StorageLike;
  locks?: LockManagerLike;
  hostBook: HostProfileBook;
  localActiveEntryId: string | null;
  localActiveEntryIdRef: React.RefObject<string | null>;
  activeProjectId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  appActions: AppStateSetters;
  setDraft: (profile: ConnectionProfile | null) => void;
  teardownIdentity: () => void;
  setDeviceKeys: (keys: ExportedX25519KeyPair) => void;
  clearNotice: () => void;
}

function useAppCrossTabSync(args: AppSyncArgs) {
  useDeepLinkRouting(args.windowTarget, args.hostBook, args.appActions, args.storage, args.locks);
  useCrossTabStorageSync({
    identityReloadSeq: args.identityReloadSeq,
    windowTarget: args.windowTarget,
    storage: args.storage,
    locks: args.locks,
    actions: args.appActions,
    getContext: () => ({
      activeEntryId: args.localActiveEntryIdRef.current,
      activeProjectId: args.activeProjectId,
      ambiguousDeepLink: args.ambiguousDeepLink,
      locationHash: hashForWindow(args.windowTarget),
    }),
    onDeviceKeysReloaded: (keys) => {
      args.setDeviceKeys(keys);
      args.setDraft(buildDefaultProfileForKeys(keys));
    },
    onIdentityTeardown: () => {
      args.teardownIdentity();
      args.clearNotice();
    },
    onIdentityReloadFailed: () => {
      args.appActions.setDecisionsBlocked?.(true);
      args.appActions.setProfile(null);
      args.appActions.setLocalActiveEntryId?.(null);
      args.appActions.setNotice('设备密钥重载失败，已阻止审批');
    },
  });
}

interface AppControllerArgs {
  windowTarget?: WindowLike;
  storage?: StorageLike;
  locks?: LockManagerLike;
  transportFactory?: (profile: ConnectionProfile) => RemoteTransport;
  generationRef: React.RefObject<ProfileGenerationGuard>;
  decisionAuthRef: React.RefObject<DecisionAuthState>;
  onDecisionHandlerChange?: AppProps['onDecisionHandlerChange'];
  hostBook: HostProfileBook;
  profile: ConnectionProfile | null;
  draft: ConnectionProfile | null;
  localActiveEntryId: string | null;
  localActiveEntryIdRef: React.RefObject<string | null>;
  activeProjectId: string | null;
  highlightedApprovalId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  sessionEpoch: number;
  identityReloadSeq: React.RefObject<number>;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setLocalActiveEntryId: (entryId: string | null) => void;
  setDecisionsBlocked: (blocked: boolean) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (link: AmbiguousDeepLink | null) => void;
  setSessionEpoch: (update: (epoch: number) => number) => void;
}

function useAppController(args: AppControllerArgs) {
  const common = {
    setHostBook: args.setHostBook,
    setProfile: args.setProfile,
    setLocalActiveEntryId: args.setLocalActiveEntryId,
    setDecisionsBlocked: args.setDecisionsBlocked,
    setDraft: args.setDraft,
    setTab: args.setTab,
    setActiveProjectId: args.setActiveProjectId,
    setHighlightedApprovalId: args.setHighlightedApprovalId,
    setAmbiguousDeepLink: args.setAmbiguousDeepLink,
  };
  const session = useRemoteSession(
    args.profile, args.activeProjectId, args.sessionEpoch, args.ambiguousDeepLink,
    {
      transportFactory: args.transportFactory, storage: args.storage, locks: args.locks,
      generationRef: args.generationRef, decisionAuthRef: args.decisionAuthRef,
      onDecisionHandlerChange: args.onDecisionHandlerChange,
    },
    args.setTab, args.setDraft,
  );
  const bootstrap = useDeviceBootstrap({
    ...common, storage: args.storage, locks: args.locks, windowTarget: args.windowTarget,
    setNotice: session.setNotice, identityEpochRef: args.identityReloadSeq,
  });
  const blockIdentityReset = () => {
    args.identityReloadSeq.current += 1;
    args.decisionAuthRef.current = { ...BLOCKED_DECISION_AUTH };
    args.generationRef.current.advance();
  };
  const actions = useProfileActions({
    ...common, storage: args.storage, locks: args.locks,
    draft: args.draft, deviceKeys: bootstrap.deviceKeys, generationRef: args.generationRef,
    hostBook: args.hostBook, setDeviceKeys: bootstrap.setDeviceKeys, setNotice: session.setNotice,
    blockIdentityReset,
  });
  const appActions: AppStateSetters = {
    ...common, setNotice: session.setNotice,
    advanceGeneration: () => args.setSessionEpoch((epoch) => epoch + 1),
    clearFeedState: () => {
      session.setFeedState(null);
      args.decisionAuthRef.current.feedGeneration = null;
    },
  };
  const controls = useHostBookControls({
    ...common, storage: args.storage, locks: args.locks,
    hostBook: args.hostBook, ambiguousDeepLink: args.ambiguousDeepLink,
    deviceKeys: bootstrap.deviceKeys, setNotice: session.setNotice,
  });
  const teardownIdentity = () => {
    args.decisionAuthRef.current = { ...BLOCKED_DECISION_AUTH };
    args.generationRef.current.advance();
    args.setProfile(null);
    args.setLocalActiveEntryId(null);
    session.setFeedState(null);
    args.setActiveProjectId(null);
    args.setHighlightedApprovalId(null);
    args.setAmbiguousDeepLink(null);
    args.setSessionEpoch((epoch) => epoch + 1);
  };
  useAppCrossTabSync({
    identityReloadSeq: args.identityReloadSeq, windowTarget: args.windowTarget,
    storage: args.storage, locks: args.locks,
    hostBook: args.hostBook, localActiveEntryId: args.localActiveEntryId,
    localActiveEntryIdRef: args.localActiveEntryIdRef,
    activeProjectId: args.activeProjectId, ambiguousDeepLink: args.ambiguousDeepLink,
    appActions, setDraft: args.setDraft, teardownIdentity,
    setDeviceKeys: bootstrap.setDeviceKeys, clearNotice: () => session.setNotice(null),
  });
  return { session, bootstrap, actions, controls };
}

export interface AppProps {
  transportFactory?: (profile: ConnectionProfile) => RemoteTransport;
  storage?: StorageLike;
  locks?: LockManagerLike;
  windowTarget?: WindowLike;
  onDecisionHandlerChange?: (handler: ((item: MobileApprovalItem, decision: 'approve' | 'reject') => Promise<void>) | null) => void;
}

interface InitialDeepLinkState {
  tab: Tab;
  entryId: string | null;
  profile: ConnectionProfile | null;
  activeProjectId: string | null;
  highlightedApprovalId: string | null;
  ambiguousDeepLink: AmbiguousDeepLink | null;
}

function deriveInitialDeepLinkState(book: HostProfileBook, rawHash: string): InitialDeepLinkState {
  const profile = getActiveHostProfile(book);
  const state: InitialDeepLinkState = {
    tab: 'feed',
    entryId: book.activeId,
    profile,
    activeProjectId: null,
    highlightedApprovalId: null,
    ambiguousDeepLink: null,
  };
  const route = parseDeepLinkHash(typeof rawHash === 'string' ? rawHash.trim() : '');
  if (!route) return state;
  const resolved = resolveDeepLinkForHostBook(route, book);
  if (resolved.kind === 'switch_and_highlight') {
    const entry = book.hosts.find((host) => host.id === resolved.entryId);
    return {
      tab: resolved.tab,
      entryId: resolved.entryId,
      profile: entry?.profile ?? profile,
      activeProjectId: resolved.projectId ?? null,
      highlightedApprovalId: resolved.targetId ?? null,
      ambiguousDeepLink: null,
    };
  }
  if (resolved.kind === 'ambiguous_host') {
    return {
      tab: resolved.tab, entryId: null, profile,
      activeProjectId: null, highlightedApprovalId: null,
      ambiguousDeepLink: { ...resolved, explicitHostId: route.hostId },
    };
  }
  if (resolved.kind === 'host_not_found') {
    return { ...state, entryId: null, activeProjectId: null, highlightedApprovalId: null, ambiguousDeepLink: null };
  }
  return {
    tab: resolved.tab,
    entryId: book.activeId,
    profile,
    activeProjectId: resolved.projectId ?? null,
    highlightedApprovalId: resolved.targetId ?? null,
    ambiguousDeepLink: null,
  };
}

export function App(props: AppProps = {}) {
  const { transportFactory, storage, locks, windowTarget: explicitWindowTarget, onDecisionHandlerChange } = props;
  const windowTarget = resolveWindowTarget(explicitWindowTarget);
  const initialBookRef = useRef<HostProfileBook | null>(null);
  if (initialBookRef.current === null) initialBookRef.current = loadHostProfileBook(storage);
  const initialDeepLinkRef = useRef<InitialDeepLinkState | null>(null);
  if (initialDeepLinkRef.current === null) {
    initialDeepLinkRef.current = deriveInitialDeepLinkState(initialBookRef.current, hashForWindow(windowTarget));
  }
  const initialDeepLink = initialDeepLinkRef.current;
  const [tab, setTab] = useState<Tab>(initialDeepLink.tab);
  const [hostBook, setHostBook] = useState<HostProfileBook>(initialBookRef.current);
  const [profile, setProfileState] = useState<ConnectionProfile | null>(initialDeepLink.profile);
  const [localActiveEntryId, setLocalActiveEntryIdState] = useState<string | null>(initialDeepLink.entryId);
  const localActiveEntryIdRef = useRef<string | null>(initialDeepLink.entryId);
  const [draft, setDraft] = useState<ConnectionProfile | null>(null);
  const [activeProjectId, setActiveProjectId] = useState<string | null>(initialDeepLink.activeProjectId);
  const [highlightedApprovalId, setHighlightedApprovalId] = useState<string | null>(initialDeepLink.highlightedApprovalId);
  const [ambiguousDeepLink, setAmbiguousDeepLink] = useState<AmbiguousDeepLink | null>(initialDeepLink.ambiguousDeepLink);
  const [sessionEpoch, setSessionEpoch] = useState(0);
  const identityReloadSeq = useRef(0);
  const generationRef = useRef(createProfileGenerationGuard());
  const decisionAuthRef = useRef<DecisionAuthState>({ ...BLOCKED_DECISION_AUTH, blocked: false });
  const setLocalActiveEntryId = (entryId: string | null) => {
    localActiveEntryIdRef.current = entryId;
    setLocalActiveEntryIdState(entryId);
  };
  const setProfile = (next: ConnectionProfile | null) => {
    setLocalActiveEntryId(next ? deriveHostEntryId(next) : null);
    setProfileState(next);
  };
  const setDecisionsBlocked = (blocked: boolean) => {
    decisionAuthRef.current = { ...decisionAuthRef.current, blocked };
  };
  const { session, bootstrap, actions, controls } = useAppController({
    windowTarget, storage, locks, transportFactory, generationRef, decisionAuthRef,
    onDecisionHandlerChange, hostBook, profile, draft,
    localActiveEntryId: localActiveEntryId, localActiveEntryIdRef, activeProjectId,
    highlightedApprovalId, ambiguousDeepLink, sessionEpoch, identityReloadSeq,
    setHostBook, setProfile, setLocalActiveEntryId, setDecisionsBlocked,
    setDraft, setTab, setActiveProjectId, setHighlightedApprovalId,
    setAmbiguousDeepLink, setSessionEpoch,
  });
  return (
    <AppView
      tab={tab}
      setTab={setTab}
      localActiveEntryId={localActiveEntryId}
      title={session.feedState?.feed.project_id ?? profile?.hostId ?? '未连接'}
      connState={session.connState}
      notice={session.notice}
      feed={session.feedState?.feed ?? null}
      approvalsCount={session.feedState?.feed.pending_approvals?.length ?? 0}
      onRefresh={() => void session.refreshFeed()}
      onDecision={(item, decision) => void session.handleDecision(item, decision)}
      draft={draft}
      onDraftChange={setDraft}
      onApply={() => void actions.applyDraft()}
      deviceKey={bootstrap.deviceKeys?.publicKey ?? ''}
      onCopyPublicKey={actions.copyDevicePublicKey}
      onImportPairing={actions.importPairingInput}
      onResetKeys={() => void actions.resetDeviceKeys()}
      transport={session.transport}
      onNotice={session.setNotice}
      hostBook={hostBook}
      highlightedApprovalId={highlightedApprovalId}
      ambiguousDeepLink={ambiguousDeepLink}
      onPickAmbiguousHost={(entryId) => void controls.pickAmbiguousHost(entryId)}
      onSwitchHost={(entryId) => void controls.switchHost(entryId)}
      onRemoveHost={(entryId) => void controls.removeHost(entryId)}
      onAddHost={actions.addHostDraft}
    />
  );
}
