import React, { useEffect, useState } from 'react';
import type { MobileApprovalItem, MobileFeedSnapshot } from '@synodx/protocol';
import { VoiceBar } from './components/VoiceBar.js';
import { clearProfile, createDefaultProfile, loadSavedProfile, saveProfile } from './lib/keyStore.js';
import {
  DirectHttpTransport,
  E2eeWssTransport,
  type ConnectionProfile,
  type RemoteTransport,
} from './lib/transport.js';

type Tab = 'feed' | 'approvals' | 'connect';

export function App() {
  const [tab, setTab] = useState<Tab>('feed');
  const [profile, setProfile] = useState<ConnectionProfile | null>(() => loadSavedProfile());
  const [draft, setDraft] = useState<ConnectionProfile | null>(null);
  const [transport, setTransport] = useState<RemoteTransport | null>(null);
  const [connState, setConnState] = useState<{ connected: boolean; hostOnline: boolean; note?: string }>({
    connected: false,
    hostOnline: false,
    note: '未配对',
  });
  const [feed, setFeed] = useState<MobileFeedSnapshot | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!profile) {
      void createDefaultProfile().then(setDraft);
      setTab('connect');
      return;
    }
    setDraft(profile);
    const next: RemoteTransport =
      profile.mode === 'direct_http'
        ? new DirectHttpTransport(profile.directBaseUrl, profile.directToken)
        : new E2eeWssTransport(profile);
    const unStatus = next.onStatus(setConnState);
    const unEvent = next.onEvent(() => {
      void refreshFeed(next);
    });
    setTransport(next);
    return () => {
      unStatus();
      unEvent();
      next.close();
    };
  }, [profile]);

  const refreshFeed = async (active: RemoteTransport | null = transport) => {
    if (!active) return;
    try {
      const res = await active.request<MobileFeedSnapshot>('GET', '/api/v1/mobile/feed');
      if (res.status === 200 && res.body) setFeed(res.body);
    } catch (err) {
      setNotice(err instanceof Error ? err.message : '拉取进度失败');
    }
  };

  const handleDecision = async (item: MobileApprovalItem, decision: 'approve' | 'reject') => {
    if (!transport) return;
    const res = await transport.request('POST', '/api/v1/intents', {
      body: {
        intent_type: 'resolve_help_request',
        idempotency_key: `pwa-${item.id}-${Date.now()}`,
        expected_revision: item.expected_revision ?? feed?.inbox_revision ?? 1,
        payload: { help_id: item.id, decision, note: decision === 'approve' ? '移动端批准' : '移动端打回' },
      },
    });
    setNotice(res.status === 200 ? `已提交：${decision === 'approve' ? '批准' : '打回'}` : `审批失败 (${res.status})`);
    await refreshFeed();
  };

  const applyDraft = () => {
    if (!draft) return;
    saveProfile(draft);
    setProfile({ ...draft });
    setTab('feed');
    setNotice('连接配置已保存');
  };

  const approvals = feed?.pending_approvals ?? [];

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <strong style={{ fontSize: 16 }}>SynodX Remote</strong>
          <div style={{ fontSize: 11, color: 'var(--muted)' }}>{feed?.project_id ?? profile?.hostId ?? '未连接'}</div>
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
          <>
            <div className="card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>活跃进度</strong>
                <button className="btn" onClick={() => void refreshFeed()}>刷新</button>
              </div>
              <div style={{ fontSize: 13, color: 'var(--muted)' }}>
                调度状态：{feed?.dispatch_state ?? '未知'} · 待审批：{approvals.length}
              </div>
              {(feed?.active_tasks ?? []).length === 0 ? (
                <div style={{ fontSize: 13, color: 'var(--muted)' }}>暂无活跃任务，可在底部语音或文字派活。</div>
              ) : (
                feed!.active_tasks.map((t) => (
                  <div key={t.id} style={{ padding: 10, borderRadius: 10, background: 'var(--surface-alt)' }}>
                    <div style={{ fontWeight: 600, fontSize: 14 }}>{t.title}</div>
                    <div style={{ fontSize: 12, color: 'var(--muted)', marginTop: 4 }}>阶段：{t.stage} · {t.status}</div>
                  </div>
                ))
              )}
            </div>
          </>
        )}

        {tab === 'approvals' && (
          <div className="card">
            <strong>待办与审批（{approvals.length}）</strong>
            {approvals.length === 0 ? (
              <div style={{ fontSize: 13, color: 'var(--muted)' }}>当前无待审批事项。</div>
            ) : (
              approvals.map((item) => (
                <div key={item.id} style={{ padding: 12, borderRadius: 10, background: 'var(--surface-alt)', display: 'flex', flexDirection: 'column', gap: 8 }}>
                  <div style={{ fontWeight: 600 }}>{item.title}</div>
                  <div style={{ fontSize: 13, color: 'var(--muted)' }}>{item.summary}</div>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button className="btn btn-primary" onClick={() => void handleDecision(item, 'approve')}>批准</button>
                    <button className="btn btn-danger" onClick={() => void handleDecision(item, 'reject')}>打回</button>
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {tab === 'connect' && draft && (
          <div className="card">
            <strong>连接与 E2EE 配对</strong>
            <select
              className="input"
              value={draft.mode}
              onChange={(e) => setDraft({ ...draft, mode: e.target.value as ConnectionProfile['mode'] })}
            >
              <option value="relay_e2ee">公网零知识 E2EE WSS 中继</option>
              <option value="direct_http">局域网 / Tailscale 直连</option>
            </select>
            {draft.mode === 'relay_e2ee' ? (
              <>
                <input className="input" placeholder="Relay WSS URL" value={draft.relayWsUrl} onChange={(e) => setDraft({ ...draft, relayWsUrl: e.target.value })} />
                <input className="input" placeholder="Host ID" value={draft.hostId} onChange={(e) => setDraft({ ...draft, hostId: e.target.value })} />
                <input className="input" placeholder="Device ID" value={draft.deviceId} onChange={(e) => setDraft({ ...draft, deviceId: e.target.value })} />
                <input className="input" placeholder="Host X25519 公钥" value={draft.hostPublicKey} onChange={(e) => setDraft({ ...draft, hostPublicKey: e.target.value })} />
                <input className="input" placeholder="Relay Ticket" value={draft.relayTicket} onChange={(e) => setDraft({ ...draft, relayTicket: e.target.value })} />
              </>
            ) : (
              <>
                <input className="input" placeholder="直连基地址 (如 https://host.ts.net)" value={draft.directBaseUrl} onChange={(e) => setDraft({ ...draft, directBaseUrl: e.target.value })} />
                <input className="input" placeholder="Device Bearer Token" value={draft.directToken} onChange={(e) => setDraft({ ...draft, directToken: e.target.value })} />
              </>
            )}
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn btn-primary" onClick={applyDraft}>保存并连接</button>
              <button className="btn btn-danger" onClick={() => { clearProfile(); setProfile(null); }}>重置</button>
            </div>
          </div>
        )}
      </main>

      <VoiceBar transport={transport} projectId={feed?.project_id ?? 'default'} onDispatched={setNotice} />

      <nav className="bottom-nav">
        <div className="bottom-nav-inner">
          <button className={`nav-tab ${tab === 'feed' ? 'active' : ''}`} onClick={() => setTab('feed')}>进度</button>
          <button className={`nav-tab ${tab === 'approvals' ? 'active' : ''}`} onClick={() => setTab('approvals')}>
            审批{approvals.length > 0 ? ` (${approvals.length})` : ''}
          </button>
          <button className={`nav-tab ${tab === 'connect' ? 'active' : ''}`} onClick={() => setTab('connect')}>连接</button>
        </div>
      </nav>
    </div>
  );
}
