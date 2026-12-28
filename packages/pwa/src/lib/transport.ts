import {
  assertValidRelayWsUrl,
  channelWatermarkKey,
  decodeRelayTicketPayloadUnsafe,
  deriveE2eeSession,
  isValidE2eeWireFrame,
  RPC_SCHEMA,
  type DeviceRole,
  type E2eeChannelSession,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
} from '@synodx/protocol';
import {
  loadChannelWatermarks,
  reserveNextClientSendSeq,
  saveChannelWatermarks,
  WatermarkStorageError,
  type StorageLike,
} from './keyStore.js';
import type { ConnectionStatus } from './feedState.js';

export interface ConnectionProfile {
  mode: 'relay_e2ee' | 'direct_http';
  hostId: string;
  deviceId: string;
  relayWsUrl: string;
  relayTicket: string;
  hostPublicKey: string;
  clientPrivateKeyPkcs8: string;
  clientPublicKey?: string;
  keyEpoch?: number;
  hostKeyEpoch?: number;
  issuedTtlSec?: number;
  role?: DeviceRole;
  allowedProjects?: string[] | null;
  accessRevision?: number;
  directBaseUrl: string;
  directToken: string;
}

export interface TransportIdentityKey {
  hostId: string;
  deviceId: string;
  hostPublicKey: string;
  keyEpoch: number;
}

export interface RemoteTransport {
  readonly mode: ConnectionProfile['mode'];
  readonly capabilities?: { webPushManagement: boolean; remoteSession?: boolean };
  request<T = unknown>(
    method: 'GET' | 'POST',
    path: string,
    options?: { query?: Record<string, string>; body?: Record<string, unknown> },
  ): Promise<{ status: number; body: T }>;
  onEvent(handler: (evt: RpcEventEnvelope) => void): () => void;
  onStatus(handler: (state: ConnectionStatus) => void): () => void;
  updateRelayTicket?(nextTicket: string, expectedIdentity: TransportIdentityKey): boolean;
  close(): void;
}

export interface LockManagerLike {
  request<T>(name: string, callback: () => Promise<T>): Promise<T>;
}

export interface WebSocketLike {
  readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onclose: ((ev: { code?: number; reason?: string }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onopen: ((ev: unknown) => void) | null;
}

export interface E2eeWssTransportOptions {
  storage?: StorageLike;
  wsFactory?: (url: string) => WebSocketLike;
  locks?: LockManagerLike;
  beforeSealHook?: () => Promise<void>;
  reconnectDelayMs?: number;
  rpcTimeoutMs?: number;
  nowMs?: () => number;
}

interface PendingRequest {
  resolve(res: RpcResponseEnvelope): void;
  reject(err: Error): void;
}

const WATERMARK_STORAGE_UNAVAILABLE_NOTE = '本地序列号存储不可用，无法安全续接会话';
const REVOKED_STATUS: ConnectionStatus = {
  connected: false, hostOnline: false, note: '设备已被吊销', phase: 'revoked', closeCode: 4003,
};
const KEY_ROTATION_STATUS: ConnectionStatus = {
  connected: false, hostOnline: false, note: '宿主机密钥已轮换，请重新配对', phase: 'key_rotation_required', closeCode: 4004,
};
const REPLACED_STATUS: ConnectionStatus = {
  connected: false, hostOnline: false, note: '连接已被其他标签页接管', phase: 'replaced', closeCode: 4001,
};
const TICKET_EXPIRED_STATUS: ConnectionStatus = {
  connected: false, hostOnline: false, note: '中继凭证已过期，请重新配对', phase: 'ticket_expired',
};
const inProcessChannelLocks = new Map<string, Promise<void>>();

async function withInProcessChannelLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const previous = inProcessChannelLocks.get(key) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  const tail = previous.then(() => current);
  inProcessChannelLocks.set(key, tail);
  await previous;
  try {
    return await fn();
  } finally {
    release();
    if (inProcessChannelLocks.get(key) === tail) inProcessChannelLocks.delete(key);
  }
}

export class DirectHttpTransport implements RemoteTransport {
  readonly mode = 'direct_http' as const;
  readonly capabilities = { webPushManagement: false, remoteSession: false } as const;
  private readonly baseUrl: string;
  private readonly token: string;

  constructor(baseUrl: string, token: string) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.token = token;
  }

  async request<T = unknown>(
    method: 'GET' | 'POST',
    path: string,
    options?: { query?: Record<string, string>; body?: Record<string, unknown> },
  ): Promise<{ status: number; body: T }> {
    const url = new URL(`${this.baseUrl}${path}`);
    if (options?.query) {
      for (const [k, v] of Object.entries(options.query)) url.searchParams.set(k, v);
    }
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    const init: RequestInit = { method, headers, credentials: 'include' };
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(options?.body ?? {});
    }
    const res = await fetch(url.toString(), init);
    const body = (await res.json().catch(() => null)) as T;
    return { status: res.status, body };
  }

  onEvent(): () => void {
    return () => undefined;
  }

  onStatus(handler: (state: ConnectionStatus) => void): () => void {
    const emit = () => {
      const online = globalThis.navigator?.onLine !== false;
      handler({
        connected: online,
        hostOnline: online,
        note: online ? 'LAN/直连模式' : '浏览器离线，LAN/直连不可用',
        phase: online ? 'connected' : 'disconnected',
      });
    };
    emit();
    const win = typeof window !== 'undefined' ? window : null;
    if (!win || typeof win.addEventListener !== 'function') return () => undefined;
    win.addEventListener('online', emit);
    win.addEventListener('offline', emit);
    return () => {
      win.removeEventListener('online', emit);
      win.removeEventListener('offline', emit);
    };
  }

  close(): void {
    // Stateless HTTP transport
  }
}

type TerminalState = null | 'revoked' | 'key_rotation_required' | 'replaced' | 'ticket_expired';

export class E2eeWssTransport implements RemoteTransport {
  readonly mode = 'relay_e2ee' as const;
  readonly capabilities = { webPushManagement: true, remoteSession: true } as const;
  private readonly profile: ConnectionProfile;
  private readonly options: E2eeWssTransportOptions;
  private readonly storage?: StorageLike;
  private readonly channelKey: string;
  private readonly lockName: string;
  private readonly wsFactory?: (url: string) => WebSocketLike;
  private readonly nowMs: () => number;
  private currentRelayTicket: string;
  private session: E2eeChannelSession | null = null;
  private ws: WebSocketLike | null = null;
  private relayUrl = '';
  private closed = false;
  private terminalState: TerminalState = null;
  private initPromise: Promise<void> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private reqCounter = 0;
  private readonly pending = new Map<string, PendingRequest>();
  private readonly eventListeners = new Set<(evt: RpcEventEnvelope) => void>();
  private readonly statusListeners = new Set<(state: ConnectionStatus) => void>();

  constructor(profile: ConnectionProfile, options: E2eeWssTransportOptions = {}) {
    this.profile = profile;
    this.options = options;
    this.storage = options.storage;
    this.wsFactory = options.wsFactory;
    this.nowMs = options.nowMs ?? (() => Date.now());
    this.currentRelayTicket = profile.relayTicket;
    this.channelKey = channelWatermarkKey({
      hostId: profile.hostId,
      hostPublicKey: profile.hostPublicKey,
      deviceId: profile.deviceId,
      clientPublicKey: profile.clientPublicKey ?? 'legacy',
      keyEpoch: profile.keyEpoch ?? 1,
    });
    this.lockName = `synodx-remote-ch:${this.channelKey}`;
    void this.initAndConnect().catch(() => undefined);
  }

  ready(): Promise<void> {
    return this.initAndConnect();
  }

  updateRelayTicket(nextTicket: string, expectedIdentity: TransportIdentityKey): boolean {
    if (this.closed || this.terminalState !== null || typeof nextTicket !== 'string' || !nextTicket) {
      return false;
    }
    const epoch = this.profile.keyEpoch ?? 1;
    if (
      expectedIdentity.hostId !== this.profile.hostId
      || expectedIdentity.deviceId !== this.profile.deviceId
      || expectedIdentity.hostPublicKey !== this.profile.hostPublicKey
      || expectedIdentity.keyEpoch !== epoch
    ) {
      return false;
    }
    this.currentRelayTicket = nextTicket;
    return true;
  }

  private statusForTerminal(kind: Exclude<TerminalState, null>): ConnectionStatus {
    if (kind === 'revoked') return REVOKED_STATUS;
    if (kind === 'key_rotation_required') return KEY_ROTATION_STATUS;
    if (kind === 'replaced') return REPLACED_STATUS;
    return TICKET_EXPIRED_STATUS;
  }

  private emitStatus(state: ConnectionStatus): void {
    const next = this.terminalState ? this.statusForTerminal(this.terminalState) : state;
    for (const fn of this.statusListeners) fn(next);
  }

  private enterTerminalState(kind: Exclude<TerminalState, null>): void {
    if (this.terminalState === 'revoked') return;
    this.terminalState = kind;
    if (this.reconnectTimer !== null) {
      globalThis.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    const ws = this.ws;
    this.ws = null;
    if (ws) {
      ws.onmessage = null;
      ws.onclose = null;
      ws.onerror = null;
      ws.onopen = null;
      try {
        ws.close();
      } catch {
        // Ignore close errors.
      }
    }
    const errCode = kind === 'revoked' ? 'relay_revoked'
      : kind === 'key_rotation_required' ? 'key_rotation_required'
        : kind === 'replaced' ? 'relay_replaced' : 'ticket_expired';
    for (const [reqId, waiter] of this.pending) {
      this.pending.delete(reqId);
      waiter.reject(new Error(errCode));
    }
    this.emitStatus(this.statusForTerminal(kind));
  }

  private safeErrorLabel(err: unknown): string {
    let label = 'unknown_error';
    if (err && typeof err === 'object') {
      const code = (err as { code?: unknown }).code;
      if (typeof code === 'string' && code.length > 0) label = code;
      else if (err instanceof Error && err.message) label = err.message;
    } else if (typeof err === 'string' && err.length > 0) {
      label = err;
    }
    for (const secret of [this.profile.relayTicket, this.currentRelayTicket]) {
      if (secret) label = label.split(secret).join('[redacted]');
    }
    return label;
  }

  private initAndConnect(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = this.doInitAndConnect().catch((err: unknown) => {
        this.emitStatus(
          err instanceof WatermarkStorageError
            ? { connected: false, hostOnline: false, note: WATERMARK_STORAGE_UNAVAILABLE_NOTE }
            : { connected: false, hostOnline: false, note: `E2EE 初始化失败：${this.safeErrorLabel(err)}`, phase: 'disconnected' },
        );
        throw err;
      });
    }
    return this.initPromise;
  }

  private async doInitAndConnect(): Promise<void> {
    if (this.closed || this.terminalState !== null) return;
    this.emitStatus({ connected: false, hostOnline: false, note: '正在建立 E2EE 连接…', phase: 'connecting' });
    const relayUrl = assertValidRelayWsUrl(this.profile.relayWsUrl);
    this.relayUrl = relayUrl;
    const { sendSeq, lastRecvSeq } = loadChannelWatermarks(this.channelKey, this.storage);
    const session = await deriveE2eeSession({
      hostId: this.profile.hostId,
      channelId: this.profile.deviceId,
      role: 'client',
      localPrivateKeyPkcs8: this.profile.clientPrivateKeyPkcs8,
      peerPublicKey: this.profile.hostPublicKey,
      keyEpoch: this.profile.keyEpoch ?? 1,
      initialSendSeq: sendSeq,
      initialLastRecvSeq: lastRecvSeq,
    });
    if (this.closed || this.terminalState !== null) return;
    this.session = session;
    this.connectSocket();
  }

  private withChannelLock<T>(fn: () => Promise<T>): Promise<T> {
    const injected = this.options.locks;
    if (injected) return injected.request(this.lockName, fn);
    const navLocks = (globalThis as unknown as { navigator?: { locks?: LockManagerLike } }).navigator?.locks;
    if (navLocks && typeof navLocks.request === 'function') {
      return navLocks.request(this.lockName, fn);
    }
    return withInProcessChannelLock(this.lockName, fn);
  }

  private scheduleReconnect(): void {
    if (this.closed || this.terminalState !== null || this.reconnectTimer !== null) return;
    const delay = this.options.reconnectDelayMs ?? 2000;
    this.reconnectTimer = globalThis.setTimeout(() => {
      this.reconnectTimer = null;
      if (this.closed || this.terminalState !== null || !this.session) return;
      try {
        this.connectSocket();
      } catch (err) {
        if (err instanceof WatermarkStorageError) {
          this.emitStatus({ connected: false, hostOnline: false, note: WATERMARK_STORAGE_UNAVAILABLE_NOTE });
        }
      }
    }, delay);
  }

  private isCurrentTicketExpired(): boolean {
    const decoded = decodeRelayTicketPayloadUnsafe(this.currentRelayTicket);
    if (!decoded) return false;
    return decoded.exp <= Math.floor(this.nowMs() / 1000);
  }

  private handleSocketClose(ws: WebSocketLike, ev: { code?: number; reason?: string } | undefined): void {
    if (this.ws === ws) this.ws = null;
    const code = typeof ev?.code === 'number' ? ev.code : undefined;
    const reason = typeof ev?.reason === 'string' ? ev.reason : '';
    if (code === 4003 || this.terminalState === 'revoked') {
      this.enterTerminalState('revoked');
      return;
    }
    if (code === 4004 || this.terminalState === 'key_rotation_required') {
      this.enterTerminalState('key_rotation_required');
      return;
    }
    if (code === 4001) {
      this.enterTerminalState('replaced');
      return;
    }
    if (reason.includes('ticket_expired') || this.isCurrentTicketExpired()) {
      this.enterTerminalState('ticket_expired');
      return;
    }
    this.emitStatus({
      connected: false,
      hostOnline: false,
      note: '连接中断，正在重连…',
      phase: 'disconnected',
      ...(code !== undefined ? { closeCode: code } : {}),
    });
    if (!this.closed) this.scheduleReconnect();
  }

  private connectSocket(): void {
    if (this.closed || this.terminalState !== null || !this.session) return;
    if (this.isCurrentTicketExpired()) {
      this.enterTerminalState('ticket_expired');
      return;
    }
    this.emitStatus({ connected: false, hostOnline: false, note: '正在连接中继…', phase: 'connecting' });
    const stored = loadChannelWatermarks(this.channelKey, this.storage);
    this.session.syncWatermarks(stored.sendSeq, stored.lastRecvSeq);
    const url = new URL(this.relayUrl || this.profile.relayWsUrl);
    url.searchParams.set('role', 'client');
    url.searchParams.set('host_id', this.profile.hostId);
    url.searchParams.set('device_id', this.profile.deviceId);
    url.searchParams.set('after_seq', String(this.session.currentLastRecvSeq));
    url.searchParams.set('ticket', this.currentRelayTicket);
    let ws: WebSocketLike;
    try {
      ws = this.wsFactory
        ? this.wsFactory(url.toString())
        : (new WebSocket(url.toString()) as unknown as WebSocketLike);
    } catch (err) {
      this.emitStatus({
        connected: false,
        hostOnline: false,
        note: `连接失败：${this.safeErrorLabel(err)}`,
        phase: 'disconnected',
      });
      return;
    }
    this.ws = ws;
    ws.onmessage = (ev) => { void this.handleMessage(String(ev.data)).catch(() => undefined); };
    ws.onclose = (ev) => this.handleSocketClose(ws, ev);
    ws.onerror = () => {
      if (this.terminalState !== null) return;
      this.emitStatus({ connected: false, hostOnline: false, note: '连接异常，正在重连…', phase: 'disconnected' });
    };
    ws.onopen = () => undefined;
  }

  private handleControlFrame(record: Record<string, unknown>): boolean {
    if (record.type === 'revoke_channel') {
      const nextKind = record.reason === 'key_rotation_required' ? 'key_rotation_required' : 'revoked';
      this.enterTerminalState(nextKind);
      return true;
    }
    if (record.type === 'welcome') {
      this.emitStatus({ connected: true, hostOnline: Boolean(record.host_online), note: 'E2EE WSS 已连接', phase: 'connected' });
      return true;
    }
    if (record.type === 'presence') {
      this.emitStatus({
        connected: true,
        hostOnline: Boolean(record.online),
        note: record.online ? '宿主机在线' : '宿主机离线',
        phase: 'connected',
      });
      return true;
    }
    return false;
  }

  private async handleMessage(raw: string): Promise<void> {
    if (this.closed || this.terminalState !== null) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;
    if (this.handleControlFrame(parsed as Record<string, unknown>)) return;
    if (!this.session || !isValidE2eeWireFrame(parsed)) return;
    const frame = parsed;
    let plain: RpcResponseEnvelope | RpcEventEnvelope | null = null;
    try {
      plain = await this.withChannelLock(async () => {
        const session = this.session;
        if (!session || this.closed) return null;
        const currentLastRecvSeq = loadChannelWatermarks(this.channelKey, this.storage).lastRecvSeq;
        session.syncWatermarks(undefined, currentLastRecvSeq);
        const opened = await session.open<RpcResponseEnvelope | RpcEventEnvelope>(frame);
        saveChannelWatermarks(this.channelKey, { lastRecvSeq: frame.seq }, this.storage);
        return opened;
      });
    } catch (err) {
      if (err instanceof WatermarkStorageError) {
        this.emitStatus({ connected: false, hostOnline: false, note: WATERMARK_STORAGE_UNAVAILABLE_NOTE });
      }
      return;
    }
    if (!plain) return;
    if (plain.kind === 'res') {
      const waiter = this.pending.get(plain.req_id);
      if (waiter) {
        this.pending.delete(plain.req_id);
        waiter.resolve(plain);
      }
    } else if (plain.kind === 'event') {
      for (const fn of this.eventListeners) fn(plain);
    }
  }

  async request<T = unknown>(
    method: 'GET' | 'POST',
    path: string,
    options?: { query?: Record<string, string>; body?: Record<string, unknown> },
  ): Promise<{ status: number; body: T }> {
    const reqId = typeof globalThis.crypto?.randomUUID === 'function'
      ? globalThis.crypto.randomUUID()
      : `r-${Date.now()}-${++this.reqCounter}`;
    const rpc: RpcRequestEnvelope = {
      schema: RPC_SCHEMA,
      kind: 'req',
      req_id: reqId,
      method,
      path,
      query: options?.query,
      body: options?.body,
    };
    let resolveResponse!: (value: { status: number; body: T }) => void;
    let rejectResponse!: (reason: unknown) => void;
    const responsePromise = new Promise<{ status: number; body: T }>((resolve, reject) => {
      resolveResponse = resolve;
      rejectResponse = reject;
    });
    try {
      await this.withChannelLock(async () => {
        if (this.closed || this.terminalState !== null || !this.session || !this.ws || this.ws.readyState !== 1) {
          throw new Error(this.terminalState === 'revoked' ? 'relay_revoked' : 'relay_not_connected');
        }
        const session = this.session;
        const ws = this.ws;
        const nextSeq = reserveNextClientSendSeq(this.channelKey, this.storage);
        session.syncWatermarks(nextSeq - 1);
        if (this.options.beforeSealHook) await this.options.beforeSealHook();
        const sealed = await session.seal(rpc);
        if (this.closed || this.terminalState !== null || this.ws !== ws || ws.readyState !== 1) {
          throw new Error(this.terminalState === 'revoked' ? 'relay_revoked' : 'relay_not_connected');
        }
        const timeoutMs = this.options.rpcTimeoutMs ?? 15_000;
        const timer = globalThis.setTimeout(() => {
          const pending = this.pending.get(reqId);
          if (!pending) return;
          this.pending.delete(reqId);
          pending.reject(new Error('rpc_timeout'));
        }, timeoutMs);
        this.pending.set(reqId, {
          resolve: (res) => {
            globalThis.clearTimeout(timer);
            resolveResponse({ status: res.status, body: res.body as T });
          },
          reject: (err) => {
            globalThis.clearTimeout(timer);
            rejectResponse(err);
          },
        });
        try {
          ws.send(JSON.stringify(sealed));
        } catch (err) {
          const pending = this.pending.get(reqId);
          if (pending) {
            this.pending.delete(reqId);
            pending.reject(err instanceof Error ? err : new Error('relay_send_failed'));
          }
        }
      });
    } catch (err) {
      rejectResponse(err);
    }
    return responsePromise;
  }

  onEvent(handler: (evt: RpcEventEnvelope) => void): () => void {
    this.eventListeners.add(handler);
    return () => this.eventListeners.delete(handler);
  }

  onStatus(handler: (state: ConnectionStatus) => void): () => void {
    this.statusListeners.add(handler);
    if (this.terminalState !== null) handler(this.statusForTerminal(this.terminalState));
    return () => this.statusListeners.delete(handler);
  }

  close(): void {
    this.closed = true;
    if (this.reconnectTimer !== null) {
      globalThis.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    for (const [reqId, waiter] of this.pending) {
      this.pending.delete(reqId);
      waiter.reject(new Error('relay_closed'));
    }
    const ws = this.ws;
    this.ws = null;
    if (ws) {
      try {
        ws.close();
      } catch {
        // Ignore close errors.
      }
    }
  }
}
