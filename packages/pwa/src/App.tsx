import React, { useEffect, useRef, useState } from 'react';
import type { MobileApprovalItem, MobileFeedSnapshot } from '@synodx/protocol';
import { VoiceBar } from './components/VoiceBar.js';
import { clearProfile, createDefaultProfile, loadSavedProfile, saveProfile } from './lib/keyStore.js';
import {
  buildApprovalRequest,
  createAutoRefreshTracker,
  createProfileGenerationGuard,
  runGuardedFeedRefresh,
  type ConnectionStatus,
} from './lib/feedState.js';
import {
  DirectHttpTransport,
  E2eeWssTransport,
  type ConnectionProfile,
  type RemoteTransport,
} from './lib/transport.js';

type Tab = 'feed' | 'approvals' | 'connect';

const INITIAL_CONN_STATE: ConnectionStatus = { connected: false, hostOnline: false, note: '未配对' };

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

function ApprovalsPanel({ approvals, onDecision }: {
  approvals: MobileApprovalItem[];
  onDecision: (item: MobileApprovalItem, decision: 'approve' | 'reject') => void;
}) {
  return (
    <div className="card">
      <strong>待办与审批（{approvals.length}）</strong>
      {approvals.length === 0 ? (
        <div style={{ fontSize: 13, color: 'var(--muted)' }}>当前无待审批事项。</div>
      ) : (
        approvals.map((item) => (
          <div key={item.id} style={{ padding: 12, borderRadius: 10, background: 'var(--surface-alt)', display: 'flex', flexDirection: 'column', gap: 8 }}>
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

function ConnectPanel({ draft, onDraftChange, onApply, onReset }: {
  draft: ConnectionProfile;
  onDraftChange: (next: ConnectionProfile) => void;
  onApply: () => void;
  onReset: () => void;
}) {
  return (
    <div className="card">
      <strong>连接与 E2EE 配对</strong>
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
        <button className="btn btn-danger" onClick={onReset}>重置</button>
      </div>
    </div>
  );
}

function AppView(props: {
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
  onReset: () => void;
  transport: RemoteTransport | null;
  onNotice: (notice: string) => void;
}) {
  const { tab, setTab, title, connState, notice, feed, approvalsCount } = props;
  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <strong style={{ fontSize: 16 }}>SynodX Remote</strong>
          <div style={{ fontSize: 11, color: 'var(--muted)' }}>{title}</div>
        </div>
        <span className="badge">
          <span style={{ color: connState.connected && connState.hostOnline ? 'var(--success)' : 'var(--warn)' }}>●</span>
          {connState.note}
        </span>
      </header>

      <main style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 12 }}>
        {notice && (
          <div className="card" style={{ borderColor: 'var(--accent)', padding: '8px 12px', fontSize: 13 }}>
            {notice}
          </div>
        )}
        {tab === 'feed' && (
          <FeedPanel feed={feed} approvalsCount={approvalsCount} onRefresh={props.onRefresh} />
        )}
        {tab === 'approvals' && (
          <ApprovalsPanel
            approvals={feed?.pending_approvals ?? []}
            onDecision={props.onDecision}
          />
        )}
        {tab === 'connect' && props.draft && (
          <ConnectPanel
            draft={props.draft}
            onDraftChange={props.onDraftChange}
            onApply={props.onApply}
            onReset={props.onReset}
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

export function App() {
  const [tab, setTab] = useState<Tab>('feed');
  const [profile, setProfile] = useState<ConnectionProfile | null>(() => loadSavedProfile());
  const [draft, setDraft] = useState<ConnectionProfile | null>(null);
  const [transport, setTransport] = useState<RemoteTransport | null>(null);
  const [connState, setConnState] = useState<ConnectionStatus>(INITIAL_CONN_STATE);
  const [feed, setFeed] = useState<MobileFeedSnapshot | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const generationRef = useRef(createProfileGenerationGuard());
  useEffect(() => {
    const gen = generationRef.current.advance();
    setFeed(null);
    setTransport(null);
    if (!profile) {
      void createDefaultProfile().then((created) => {
        if (generationRef.current.isCurrent(gen)) setDraft(created);
      });
      setTab('connect');
      return () => { generationRef.current.advance(); };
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
  }, [profile]);
  const refreshFeed = async (active: RemoteTransport | null = transport, gen = generationRef.current.current()) => {
    if (!active) return;
    await runGuardedFeedRefresh<MobileFeedSnapshot>(
      generationRef.current, gen,
      () => active.request<MobileFeedSnapshot>('GET', '/api/v1/mobile/feed'),
      (body) => setFeed(body),
      (err) => setNotice(err instanceof Error ? err.message : '拉取进度失败'),
    );
  };
  const handleDecision = async (item: MobileApprovalItem, decision: 'approve' | 'reject') => {
    const active = transport;
    if (!active) return;
    const req = buildApprovalRequest(item, decision, feed?.inbox_revision ?? 1, `pwa-${item.id}-${Date.now()}`);
    if (!req) return;
    const gen = generationRef.current.current();
    try {
      const res = await active.request(req.method, req.path, { body: req.body });
      if (!generationRef.current.isCurrent(gen)) return;
      setNotice(res.status === 200 ? `已提交：${decision === 'approve' ? '批准' : '打回'}` : `审批失败 (${res.status})`);
      await refreshFeed(active, gen);
    } catch (err) {
      if (generationRef.current.isCurrent(gen)) {
        setNotice(err instanceof Error ? err.message : '审批失败');
      }
    }
  };
  const applyDraft = () => {
    if (!draft) return;
    saveProfile(draft);
    setProfile({ ...draft });
    setTab('feed');
    setNotice('连接配置已保存');
  };
  return (
    <AppView
      tab={tab}
      setTab={setTab}
      title={feed?.project_id ?? profile?.hostId ?? '未连接'}
      connState={connState}
      notice={notice}
      feed={feed}
      approvalsCount={feed?.pending_approvals?.length ?? 0}
      onRefresh={() => void refreshFeed()}
      onDecision={(item, decision) => void handleDecision(item, decision)}
      draft={draft}
      onDraftChange={setDraft}
      onApply={applyDraft}
      onReset={() => { clearProfile(); setProfile(null); }}
      transport={transport}
      onNotice={setNotice}
    />
  );
}
