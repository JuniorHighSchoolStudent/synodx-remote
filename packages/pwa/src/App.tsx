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
  executeResetDeviceKeys,
  loadOrCreateDeviceKeyPair,
  prepareProfileForSave,
  reconcileProfileWithDeviceKeys,
  type StorageLike,
} from './lib/keyStore.js';
import {
  getActiveHostProfile,
  HOST_BOOK_STORAGE_KEY,
  loadHostProfileBook,
  removeHostProfile,
  switchActiveHost,
  upsertHostProfile,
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
  type RemoteTransport,
} from './lib/transport.js';

export type Tab = 'feed' | 'approvals' | 'connect';

export type AmbiguousDeepLink = Extract<ResolvedDeepLink, { kind: 'ambiguous_host' }>;

const INITIAL_CONN_STATE: ConnectionStatus = { connected: false, hostOnline: false, note: '未配对' };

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

export interface AppStateSetters {
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (link: AmbiguousDeepLink | null) => void;
  advanceGeneration: () => void;
}

export function applyDeepLinkHashForBook(
  rawHash: string,
  book: HostProfileBook,
  actions: AppStateSetters,
  storage?: StorageLike,
): void {
  const trimmed = typeof rawHash === 'string' ? rawHash.trim() : '';
  if (!trimmed || trimmed.startsWith('#pair=')) return;
  const route = parseDeepLinkHash(trimmed);
  if (!route) return;
  const resolved = resolveDeepLinkForHostBook(route, book);
  if (resolved.kind === 'switch_and_highlight') {
    try {
      const nextBook = switchActiveHost(book, resolved.entryId, storage);
      const nextProfile = getActiveHostProfile(nextBook);
      actions.setHostBook(nextBook);
      actions.setProfile(nextProfile);
      actions.setDraft(nextProfile);
    } catch {
      actions.setNotice('切换主机失败：本地存储不可用');
      return;
    }
    actions.setActiveProjectId(resolved.projectId ?? null);
    actions.setHighlightedApprovalId(resolved.targetId ?? null);
    actions.setAmbiguousDeepLink(null);
    actions.setTab(resolved.tab);
    actions.advanceGeneration();
    return;
  }
  if (resolved.kind === 'host_not_found') {
    actions.setNotice(`未找到目标主机：${resolved.hostId}`);
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setAmbiguousDeepLink(null);
    return;
  }
  if (resolved.kind === 'ambiguous_host') {
    actions.setAmbiguousDeepLink(resolved);
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setTab(resolved.tab);
    actions.setNotice('检测到多个主机，请选择要打开的主机');
    return;
  }
  actions.setAmbiguousDeepLink(null);
  actions.setActiveProjectId(resolved.projectId ?? null);
  actions.setHighlightedApprovalId(resolved.targetId ?? null);
  actions.setTab(resolved.tab);
}

export function applyHostBookStorageSync(actions: AppStateSetters, storage?: StorageLike): void {
  const fresh = loadHostProfileBook(storage);
  const nextProfile = getActiveHostProfile(fresh);
  actions.advanceGeneration();
  actions.setHostBook(fresh);
  actions.setProfile(nextProfile);
  actions.setDraft(nextProfile);
  actions.setActiveProjectId(null);
  actions.setHighlightedApprovalId(null);
  actions.setAmbiguousDeepLink(null);
}

export function applyManualHostSwitch(
  entryId: string,
  book: HostProfileBook,
  actions: AppStateSetters,
  storage?: StorageLike,
): boolean {
  try {
    const nextBook = switchActiveHost(book, entryId, storage);
    const nextProfile = getActiveHostProfile(nextBook);
    actions.setHostBook(nextBook);
    actions.setProfile(nextProfile);
    actions.setDraft(nextProfile);
    actions.setActiveProjectId(null);
    actions.setHighlightedApprovalId(null);
    actions.setAmbiguousDeepLink(null);
    const entry = nextBook.hosts.find((host) => host.id === entryId);
    actions.advanceGeneration();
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
}

export async function executeGuardedApprovalDecision(args: GuardedApprovalDecisionArgs): Promise<boolean> {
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
    <div className="app-shell">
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

function useConnectionSession(
  profile: ConnectionProfile | null,
  activeProjectId: string | null,
  ambiguousDeepLink: AmbiguousDeepLink | null,
  setTab: (tab: Tab) => void,
  setDraft: (profile: ConnectionProfile | null) => void,
) {
  const [transport, setTransport] = useState<RemoteTransport | null>(null);
  const [connState, setConnState] = useState<ConnectionStatus>(INITIAL_CONN_STATE);
  const [feed, setFeed] = useState<MobileFeedSnapshot | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const generationRef = useRef(createProfileGenerationGuard());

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
      onApply: (body) => setFeed(body),
      onClear: () => setFeed(null),
      onNotice: (text) => setNotice(text),
    });
  };

  useEffect(() => {
    const gen = generationRef.current.advance();
    setFeed(null);
    setTransport(null);
    if (!profile) {
      setTab('connect');
      return () => {
        generationRef.current.advance();
      };
    }
    setDraft(profile);
    const next: RemoteTransport =
      profile.mode === 'direct_http'
        ? new DirectHttpTransport(profile.directBaseUrl, profile.directToken)
        : new E2eeWssTransport(profile);
    const tracker = createAutoRefreshTracker();
    const unStatus = next.onStatus((st) => {
      if (!generationRef.current.isCurrent(gen)) return;
      setConnState(st);
      if (tracker.onStatus(st)) void refreshFeed(next, gen);
    });
    const unEvent = next.onEvent(() => {
      if (generationRef.current.isCurrent(gen)) void refreshFeed(next, gen);
    });
    setTransport(next);
    return () => {
      generationRef.current.advance();
      unStatus();
      unEvent();
      next.close();
      setTransport(null);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [profile, activeProjectId]);

  const handleDecision = async (item: MobileApprovalItem, decision: 'approve' | 'reject') => {
    const active = transport;
    if (!active) return false;
    return executeGuardedApprovalDecision({
      transport: active,
      guard: generationRef.current,
      gen: generationRef.current.current(),
      item,
      decision,
      feed,
      profile,
      activeProjectId,
      ambiguousDeepLink,
      onNotice: (text) => setNotice(text),
      onRefresh: () => refreshFeed(active, generationRef.current.current(), activeProjectId),
    });
  };

  return { transport, connState, feed, notice, setNotice, generationRef, refreshFeed, handleDecision };
}

interface DeviceBootstrapArgs {
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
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
    setHostBook,
    setProfile,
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
    let alive = true;
    const bootGen = ++bootGenRef.current;
    if (pairingRef.current === null) {
      pairingRef.current = typeof window !== 'undefined' && window.location
        ? consumePairingHash(window.location, (url) => window.history?.replaceState?.(null, '', url))
        : { found: false };
    }
    const pairing = pairingRef.current;
    if (pairing.found && !pairing.ok) setNotice(`配对链接无效：${pairing.error}`);
    const pendingBundle = pairing.found && pairing.ok ? pairing.bundle : null;
    void (async () => {
      let keys: ExportedX25519KeyPair;
      try {
        keys = await loadOrCreateDeviceKeyPair();
      } catch {
        if (alive) setNotice('本机密钥存储不可用，无法初始化配对身份');
        return;
      }
      if (!alive || bootGenRef.current !== bootGen) return;
      setDeviceKeys(keys);
      const book = loadHostProfileBook();
      const active = getActiveHostProfile(book);
      if (active) {
        const reconciled = reconcileProfileWithDeviceKeys(active, keys);
        if (reconciled !== active) {
          try {
            const nextBook = upsertHostProfile(book, reconciled);
            setHostBook(nextBook);
            setProfile(reconciled);
          } catch {
            if (alive) setNotice('保存主机配置失败：本地存储不可用');
          }
        }
      } else {
        const created = bindProfileToDeviceKeys(await createDefaultProfile(), keys);
        if (alive && bootGenRef.current === bootGen) setDraft(created);
      }
      if (!pendingBundle) return;
      try {
        const imported = await importPairingBundle(pendingBundle, keys, getActiveHostProfile(loadHostProfileBook()));
        if (!alive || bootGenRef.current !== bootGen) return;
        const nextBook = upsertHostProfile(loadHostProfileBook(), imported);
        setHostBook(nextBook);
        setProfile(imported);
        setDraft(imported);
        setActiveProjectId(null);
        setHighlightedApprovalId(null);
        setAmbiguousDeepLink(null);
        setTab('feed');
        setNotice('已通过配对链接导入配置');
      } catch (err) {
        if (alive && bootGenRef.current === bootGen) {
          setNotice(`配对导入失败：${err instanceof Error ? err.message : '未知错误'}`);
        }
      }
    })();
    return () => {
      alive = false;
      bootGenRef.current += 1;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { deviceKeys, setDeviceKeys };
}

interface ProfileActionsArgs {
  draft: ConnectionProfile | null;
  deviceKeys: ExportedX25519KeyPair | null;
  generationRef: { current: ProfileGenerationGuard };
  hostBook: HostProfileBook;
  setDeviceKeys: (keys: ExportedX25519KeyPair) => void;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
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

function useProfileActions(args: ProfileActionsArgs) {
  const {
    draft,
    deviceKeys,
    generationRef,
    hostBook,
    setDeviceKeys,
    setHostBook,
    setProfile,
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

  const applyDraft = () => {
    if (!draft) return;
    try {
      const next = prepareProfileForSave(draft, deviceKeys);
      const nextBook = upsertHostProfile(hostBook, next);
      setHostBook(nextBook);
      setProfile(next);
      setDraft(next);
      clearDeepLinkScope();
      setTab('feed');
      setNotice('连接配置已保存');
    } catch {
      setNotice('保存配置失败：本地存储不可用，已保留现有配置');
    }
  };

  const importPairingInput = async (raw: string) => {
    if (!deviceKeys) {
      setNotice('设备密钥尚未就绪');
      return;
    }
    const parsed = parsePairingInput(raw);
    if (!parsed.ok) {
      setNotice(`配对链接无效：${parsed.error}`);
      return;
    }
    const gen = generationRef.current.current();
    try {
      const existing = getActiveHostProfile(loadHostProfileBook());
      const next = await importPairingBundle(parsed.bundle, deviceKeys, existing);
      if (!generationRef.current.isCurrent(gen)) return;
      const nextBook = upsertHostProfile(loadHostProfileBook(), next);
      setHostBook(nextBook);
      setProfile(next);
      setDraft(next);
      clearDeepLinkScope();
      setTab('feed');
      setNotice('已通过配对链接导入配置');
    } catch (err) {
      if (generationRef.current.isCurrent(gen)) {
        setNotice(`配对导入失败：${err instanceof Error ? err.message : '未知错误'}`);
      }
    }
  };

  const resetDeviceKeys = async () => {
    try {
      const { nextKeys, nextDraft } = await executeResetDeviceKeys();
      setDeviceKeys(nextKeys);
      setDraft(nextDraft);
      setProfile(null);
      setHostBook(loadHostProfileBook());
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
  hostBook: HostProfileBook;
  ambiguousDeepLink: AmbiguousDeepLink | null;
  deviceKeys: ExportedX25519KeyPair | null;
  setHostBook: (book: HostProfileBook) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
  setActiveProjectId: (projectId: string | null) => void;
  setHighlightedApprovalId: (id: string | null) => void;
  setAmbiguousDeepLink: (deepLink: AmbiguousDeepLink | null) => void;
  advanceGeneration: () => void;
}

function useHostBookControls(args: HostControlsArgs) {
  const {
    hostBook,
    ambiguousDeepLink,
    deviceKeys,
    setHostBook,
    setProfile,
    setDraft,
    setTab,
    setNotice,
    setActiveProjectId,
    setHighlightedApprovalId,
    setAmbiguousDeepLink,
    advanceGeneration,
  } = args;

  const switchHost = (entryId: string) => {
    applyManualHostSwitch(entryId, hostBook, {
      setHostBook,
      setProfile,
      setDraft,
      setTab,
      setNotice,
      setActiveProjectId,
      setHighlightedApprovalId,
      setAmbiguousDeepLink,
      advanceGeneration,
    });
  };

  const removeHost = (entryId: string) => {
    try {
      const nextBook = removeHostProfile(hostBook, entryId);
      const nextProfile = getActiveHostProfile(nextBook);
      setHostBook(nextBook);
      setProfile(nextProfile);
      setDraft(nextProfile ?? (deviceKeys ? buildDefaultProfileForKeys(deviceKeys) : null));
      setActiveProjectId(null);
      setHighlightedApprovalId(null);
      setAmbiguousDeepLink(null);
      setNotice('已移除已保存主机');
    } catch {
      setNotice('移除主机失败：本地存储不可用');
    }
  };

  const pickAmbiguousHost = (entryId: string) => {
    try {
      const nextBook = switchActiveHost(hostBook, entryId);
      const nextProfile = getActiveHostProfile(nextBook);
      setHostBook(nextBook);
      setProfile(nextProfile);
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

function useDeepLinkRouting(hostBook: HostProfileBook, actions: AppStateSetters) {
  const actionsRef = useRef(actions);
  actionsRef.current = actions;
  const hostBookRef = useRef(hostBook);
  hostBookRef.current = hostBook;

  useEffect(() => {
    if (typeof window === 'undefined' || !window.addEventListener) return;
    const onHashChange = () => {
      applyDeepLinkHashForBook(window.location?.hash ?? '', hostBookRef.current, actionsRef.current);
    };
    onHashChange();
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
}

function useHostBookStorageSync(actions: AppStateSetters) {
  const actionsRef = useRef(actions);
  actionsRef.current = actions;
  useEffect(() => {
    if (typeof window === 'undefined' || !window.addEventListener) return;
    const onStorage = (event: StorageEvent) => {
      if (event.key !== HOST_BOOK_STORAGE_KEY && event.key !== null) return;
      applyHostBookStorageSync(actionsRef.current);
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
}

export function App() {
  const initialBookRef = useRef<HostProfileBook | null>(null);
  if (initialBookRef.current === null) initialBookRef.current = loadHostProfileBook();
  const [tab, setTab] = useState<Tab>('feed');
  const [hostBook, setHostBook] = useState<HostProfileBook>(initialBookRef.current);
  const [profile, setProfile] = useState<ConnectionProfile | null>(() => getActiveHostProfile(initialBookRef.current!));
  const [draft, setDraft] = useState<ConnectionProfile | null>(null);
  const [activeProjectId, setActiveProjectId] = useState<string | null>(null);
  const [highlightedApprovalId, setHighlightedApprovalId] = useState<string | null>(null);
  const [ambiguousDeepLink, setAmbiguousDeepLink] = useState<AmbiguousDeepLink | null>(null);
  const session = useConnectionSession(profile, activeProjectId, ambiguousDeepLink, setTab, setDraft);
  const bootstrap = useDeviceBootstrap({
    setHostBook,
    setProfile,
    setDraft,
    setTab,
    setNotice: session.setNotice,
    setActiveProjectId,
    setHighlightedApprovalId,
    setAmbiguousDeepLink,
  });
  const actions = useProfileActions({
    draft,
    deviceKeys: bootstrap.deviceKeys,
    generationRef: session.generationRef,
    hostBook,
    setDeviceKeys: bootstrap.setDeviceKeys,
    setHostBook,
    setProfile,
    setDraft,
    setTab,
    setNotice: session.setNotice,
    setActiveProjectId,
    setHighlightedApprovalId,
    setAmbiguousDeepLink,
  });
  const advanceGeneration = () => {
    session.generationRef.current.advance();
  };
  const appActions: AppStateSetters = {
    setHostBook,
    setProfile,
    setDraft,
    setTab,
    setNotice: session.setNotice,
    setActiveProjectId,
    setHighlightedApprovalId,
    setAmbiguousDeepLink,
    advanceGeneration,
  };
  const controls = useHostBookControls({
    hostBook,
    ambiguousDeepLink,
    deviceKeys: bootstrap.deviceKeys,
    setHostBook,
    setProfile,
    setDraft,
    setTab,
    setNotice: session.setNotice,
    setActiveProjectId,
    setHighlightedApprovalId,
    setAmbiguousDeepLink,
    advanceGeneration,
  });
  useDeepLinkRouting(hostBook, appActions);
  useHostBookStorageSync(appActions);
  return (
    <AppView
      tab={tab}
      setTab={setTab}
      title={session.feed?.project_id ?? profile?.hostId ?? '未连接'}
      connState={session.connState}
      notice={session.notice}
      feed={session.feed}
      approvalsCount={session.feed?.pending_approvals?.length ?? 0}
      onRefresh={() => void session.refreshFeed()}
      onDecision={(item, decision) => void session.handleDecision(item, decision)}
      draft={draft}
      onDraftChange={setDraft}
      onApply={actions.applyDraft}
      deviceKey={bootstrap.deviceKeys?.publicKey ?? ''}
      onCopyPublicKey={actions.copyDevicePublicKey}
      onImportPairing={actions.importPairingInput}
      onResetKeys={() => void actions.resetDeviceKeys()}
      transport={session.transport}
      onNotice={session.setNotice}
      hostBook={hostBook}
      highlightedApprovalId={highlightedApprovalId}
      ambiguousDeepLink={ambiguousDeepLink}
      onPickAmbiguousHost={controls.pickAmbiguousHost}
      onSwitchHost={controls.switchHost}
      onRemoveHost={controls.removeHost}
      onAddHost={actions.addHostDraft}
    />
  );
}
