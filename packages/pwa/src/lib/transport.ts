import {
  deriveE2eeSession,
  isValidE2eeWireFrame,
  RPC_SCHEMA,
  type E2eeChannelSession,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
} from '@synodx/protocol';

export interface ConnectionProfile {
  mode: 'relay_e2ee' | 'direct_http';
  hostId: string;
  deviceId: string;
  relayWsUrl: string;
  relayTicket: string;
  hostPublicKey: string;
  clientPrivateKeyPkcs8: string;
  directBaseUrl: string;
  directToken: string;
}

export interface RemoteTransport {
  readonly mode: ConnectionProfile['mode'];
  request<T = unknown>(method: 'GET' | 'POST', path: string, options?: { query?: Record<string, string>; body?: Record<string, unknown> }): Promise<{ status: number; body: T }>;
  onEvent(handler: (evt: RpcEventEnvelope) => void): () => void;
  onStatus(handler: (state: { connected: boolean; hostOnline: boolean; note?: string }) => void): () => void;
  close(): void;
}

export class DirectHttpTransport implements RemoteTransport {
  readonly mode = 'direct_http' as const;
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

  onStatus(handler: (state: { connected: boolean; hostOnline: boolean; note?: string }) => void): () => void {
    handler({ connected: true, hostOnline: true, note: 'LAN/直连模式' });
    return () => undefined;
  }

  close(): void {
    // Stateless HTTP transport
  }
}

export class E2eeWssTransport implements RemoteTransport {
  readonly mode = 'relay_e2ee' as const;
  private readonly profile: ConnectionProfile;
  private session: E2eeChannelSession | null = null;
  private ws: WebSocket | null = null;
  private closed = false;
  private reqCounter = 0;
  private readonly pending = new Map<string, (res: RpcResponseEnvelope) => void>();
  private readonly eventListeners = new Set<(evt: RpcEventEnvelope) => void>();
  private readonly statusListeners = new Set<(state: { connected: boolean; hostOnline: boolean; note?: string }) => void>();

  constructor(profile: ConnectionProfile) {
    this.profile = profile;
    void this.initAndConnect();
  }

  private emitStatus(state: { connected: boolean; hostOnline: boolean; note?: string }): void {
    for (const fn of this.statusListeners) fn(state);
  }

  private async initAndConnect(): Promise<void> {
    this.session = await deriveE2eeSession({
      hostId: this.profile.hostId,
      channelId: this.profile.deviceId,
      role: 'client',
      localPrivateKeyPkcs8: this.profile.clientPrivateKeyPkcs8,
      peerPublicKey: this.profile.hostPublicKey,
    });
    this.connectSocket();
  }

  private connectSocket(): void {
    if (this.closed || !this.session) return;
    const url = new URL(this.profile.relayWsUrl);
    url.searchParams.set('role', 'client');
    url.searchParams.set('host_id', this.profile.hostId);
    url.searchParams.set('device_id', this.profile.deviceId);
    url.searchParams.set('after_seq', String(this.session.currentLastRecvSeq));
    url.searchParams.set('ticket', this.profile.relayTicket);

    const ws = new WebSocket(url.toString());
    this.ws = ws;
    ws.onmessage = (ev) => {
      void this.handleMessage(String(ev.data));
    };
    ws.onclose = (ev) => {
      this.emitStatus({ connected: false, hostOnline: false, note: ev.code === 4003 ? '设备已被吊销' : '连接中断，正在重连…' });
      if (!this.closed && ev.code !== 4003) {
        window.setTimeout(() => this.connectSocket(), 2000);
      }
    };
  }

  private async handleMessage(raw: string): Promise<void> {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (parsed.type === 'welcome') {
      this.emitStatus({ connected: true, hostOnline: Boolean(parsed.host_online), note: 'E2EE WSS 已连接' });
      return;
    }
    if (parsed.type === 'presence') {
      this.emitStatus({ connected: true, hostOnline: Boolean(parsed.online), note: parsed.online ? '宿主机在线' : '宿主机离线' });
      return;
    }
    if (!this.session || !isValidE2eeWireFrame(parsed)) return;
    const plain = await this.session.open<RpcResponseEnvelope | RpcEventEnvelope>(parsed);
    if (plain.kind === 'res') {
      const waiter = this.pending.get(plain.req_id);
      if (waiter) {
        this.pending.delete(plain.req_id);
        waiter(plain);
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
    if (!this.session || !this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error('relay_not_connected');
    }
    const reqId = `r-${++this.reqCounter}`;
    const rpc: RpcRequestEnvelope = {
      schema: RPC_SCHEMA,
      kind: 'req',
      req_id: reqId,
      method,
      path,
      query: options?.query,
      body: options?.body,
    };
    const sealed = await this.session.seal(rpc);
    return new Promise((resolve, reject) => {
      const timer = window.setTimeout(() => {
        this.pending.delete(reqId);
        reject(new Error('rpc_timeout'));
      }, 15_000);
      this.pending.set(reqId, (res) => {
        window.clearTimeout(timer);
        resolve({ status: res.status, body: res.body as T });
      });
      this.ws!.send(JSON.stringify(sealed));
    });
  }

  onEvent(handler: (evt: RpcEventEnvelope) => void): () => void {
    this.eventListeners.add(handler);
    return () => this.eventListeners.delete(handler);
  }

  onStatus(handler: (state: { connected: boolean; hostOnline: boolean; note?: string }) => void): () => void {
    this.statusListeners.add(handler);
    return () => this.statusListeners.delete(handler);
  }

  close(): void {
    this.closed = true;
    this.ws?.close();
  }
}
