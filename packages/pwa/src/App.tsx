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
  clearProfile,
  createDefaultProfile,
  loadOrCreateDeviceKeyPair,
  loadSavedProfile,
  reconcileProfileWithDeviceKeys,
  rotateDeviceKeyPair,
  saveProfile,
} from './lib/keyStore.js';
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

function ConnectPanel({ draft, deviceKey, onDraftChange, onApply, onImportPairing, onCopyPublicKey, onResetKeys }: {
  draft: ConnectionProfile;
  deviceKey: string;
  onDraftChange: (next: ConnectionProfile) => void;
  onApply: () => void;
  onImportPairing: (raw: string) => Promise<void>;
  onCopyPublicKey: () => void;
  onResetKeys: () => void;
}) {
  return (
    <div className="card">
      <strong>连接与 E2EE 配对</strong>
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
  deviceKey: string;
  onCopyPublicKey: () => void;
  onImportPairing: (raw: string) => Promise<void>;
  onResetKeys: () => void;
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
            deviceKey={props.deviceKey}
            onDraftChange={props.onDraftChange}
            onApply={props.onApply}
            onImportPairing={props.onImportPairing}
            onCopyPublicKey={props.onCopyPublicKey}
            onResetKeys={props.onResetKeys}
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
  ) => {
    if (!active) return;
    await runGuardedFeedRefresh<MobileFeedSnapshot>(
      generationRef.current,
      gen,
      () => active.request<MobileFeedSnapshot>('GET', '/api/v1/mobile/feed'),
      (body) => setFeed(body),
      (err) => setNotice(err instanceof Error ? err.message : '拉取进度失败'),
    );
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
  }, [profile]);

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

  return { transport, connState, feed, notice, setNotice, generationRef, refreshFeed, handleDecision };
}

function useDeviceBootstrap(args: {
  setProfile: (profile: ConnectionProfile | null) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
}): {
  deviceKeys: ExportedX25519KeyPair | null;
  setDeviceKeys: (keys: ExportedX25519KeyPair) => void;
} {
  const { setProfile, setDraft, setTab, setNotice } = args;
  const [deviceKeys, setDeviceKeys] = useState<ExportedX25519KeyPair | null>(null);
  const pairingRef = useRef<ConsumePairingHashResult | null>(null);
  const bootGenRef = useRef(0);

  useEffect(() => {
    let alive = true;
    const bootGen = ++bootGenRef.current;
    if (pairingRef.current === null) {
      pairingRef.current = typeof window !== 'undefined'
        ? consumePairingHash(window.location, (url) => window.history.replaceState(null, '', url))
        : { found: false };
    }
    const pairing = pairingRef.current;
    if (pairing.found && !pairing.ok) setNotice(`配对链接无效：${pairing.error}`);
    const pendingBundle = pairing.found && pairing.ok ? pairing.bundle : null;
    void (async () => {
      let keys: ExportedX25519KeyPair;
      try {
        keys = await loadOrCreateDeviceKeyPair();
      } catch (err) {
        if (alive) setNotice(err instanceof Error ? err.message : '设备密钥初始化失败');
        return;
      }
      if (!alive || bootGenRef.current !== bootGen) return;
      setDeviceKeys(keys);
      const saved = loadSavedProfile();
      if (saved) {
        const reconciled = reconcileProfileWithDeviceKeys(saved, keys);
        if (reconciled !== saved) {
          saveProfile(reconciled);
          setProfile(reconciled);
        }
      } else {
        const created = bindProfileToDeviceKeys(await createDefaultProfile(), keys);
        if (alive && bootGenRef.current === bootGen) setDraft(created);
      }
      if (!pendingBundle) return;
      try {
        const imported = await importPairingBundle(pendingBundle, keys, loadSavedProfile());
        if (!alive || bootGenRef.current !== bootGen) return;
        saveProfile(imported);
        setProfile(imported);
        setDraft(imported);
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
  }, []);

  return { deviceKeys, setDeviceKeys };
}

function useProfileActions(args: {
  draft: ConnectionProfile | null;
  deviceKeys: ExportedX25519KeyPair | null;
  generationRef: { current: ProfileGenerationGuard };
  setDeviceKeys: (keys: ExportedX25519KeyPair) => void;
  setProfile: (profile: ConnectionProfile | null) => void;
  setDraft: (profile: ConnectionProfile | null) => void;
  setTab: (tab: Tab) => void;
  setNotice: (notice: string | null) => void;
}) {
  const { draft, deviceKeys, generationRef, setDeviceKeys, setProfile, setDraft, setTab, setNotice } = args;

  const applyDraft = () => {
    if (!draft) return;
    const next = draft.mode === 'relay_e2ee' && deviceKeys
      ? bindProfileToDeviceKeys(draft, deviceKeys)
      : draft;
    saveProfile(next);
    setProfile(next);
    setDraft(next);
    setTab('feed');
    setNotice('连接配置已保存');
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
      const next = await importPairingBundle(parsed.bundle, deviceKeys, loadSavedProfile());
      if (!generationRef.current.isCurrent(gen)) return;
      saveProfile(next);
      setProfile(next);
      setDraft(next);
      setTab('feed');
      setNotice('已通过配对链接导入配置');
    } catch (err) {
      if (generationRef.current.isCurrent(gen)) {
        setNotice(`配对导入失败：${err instanceof Error ? err.message : '未知错误'}`);
      }
    }
  };

  const resetDeviceKeys = async () => {
    const keys = await rotateDeviceKeyPair();
    clearProfile();
    const created = bindProfileToDeviceKeys(await createDefaultProfile(), keys);
    setDeviceKeys(keys);
    setProfile(null);
    setDraft(created);
    setTab('connect');
    setNotice('设备密钥已重置，请重新配对');
  };

  const copyDevicePublicKey = () => {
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
  };

  return { applyDraft, importPairingInput, resetDeviceKeys, copyDevicePublicKey };
}

export function App() {
  const [tab, setTab] = useState<Tab>('feed');
  const [profile, setProfile] = useState<ConnectionProfile | null>(() => loadSavedProfile());
  const [draft, setDraft] = useState<ConnectionProfile | null>(null);
  const session = useConnectionSession(profile, setTab, setDraft);
  const bootstrap = useDeviceBootstrap({
    setProfile,
    setDraft,
    setTab,
    setNotice: session.setNotice,
  });
  const actions = useProfileActions({
    draft,
    deviceKeys: bootstrap.deviceKeys,
    generationRef: session.generationRef,
    setDeviceKeys: bootstrap.setDeviceKeys,
    setProfile,
    setDraft,
    setTab,
    setNotice: session.setNotice,
  });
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
    />
  );
}
