import {
  deriveE2eeSession,
  isValidE2eeWireFrame,
  RPC_SCHEMA,
  sanitizeNotifySummary,
  type E2eeChannelSession,
  type NotifySummary,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
} from '@synodx/protocol';
import type { NotificationDispatcher } from '@synodx/notifier';
import { WebSocket } from 'ws';
import type { HostBridgeStore } from './hostStore.js';
import { LoopbackSynodxClient } from './localClient.js';
import { LoopbackSseSubscriber } from './sseSubscriber.js';

export interface HostOutboundBridgeOptions {
  relayWsUrl: string;
  relayHostSecret: string;
  localSynodxUrl: string;
  store: HostBridgeStore;
  notifier?: NotificationDispatcher;
  pingIntervalMs?: number;
  initialBackoffMs?: number;
  maxBackoffMs?: number;
  fetchFn?: typeof fetch;
  enableSseSubscription?: boolean;
  sseAuthToken?: string;
  sseAuthMode?: 'bearer' | 'session_token';
  sseProjectId?: string;
  sseTelemetryThrottleMs?: number;
  sseMaxEventBytes?: number;
}

export class HostOutboundBridge {
  private readonly options: HostOutboundBridgeOptions;
  private readonly localClient: LoopbackSynodxClient;
  private readonly sseSubscriber: LoopbackSseSubscriber | null;
  private readonly sessions = new Map<string, E2eeChannelSession>();
  private ws: WebSocket | null = null;
  private stopped = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private backoffMs: number;
  private connectedPromiseResolve: (() => void) | null = null;

  constructor(options: HostOutboundBridgeOptions) {
    this.options = options;
    this.localClient = new LoopbackSynodxClient(options.localSynodxUrl, {
      fetchFn: options.fetchFn,
      hostId: options.store.hostId,
      getLatestCursor: () => this.sseSubscriber?.getLatestCursor() ?? '',
    });
    this.sseSubscriber = options.enableSseSubscription ? this.createSseSubscriber() : null;
    this.backoffMs = options.initialBackoffMs ?? 500;
  }

  private createSseSubscriber(): LoopbackSseSubscriber {
    const options = this.options;
    return new LoopbackSseSubscriber({
      localSynodxUrl: options.localSynodxUrl,
      authToken: options.sseAuthToken,
      authMode: options.sseAuthMode,
      projectId: options.sseProjectId,
      telemetryThrottleMs: options.sseTelemetryThrottleMs,
      maxEventBytes: options.sseMaxEventBytes,
      fetchFn: options.fetchFn,
      onEvent: (evt, notify) => this.broadcastEvent(evt, notify),
      onDeviceRevoked: (deviceId) => {
        const dev = this.options.store.getDevice(deviceId);
        if (dev && !dev.revoked) this.revokeDevice(deviceId);
      },
    });
  }

  start(): Promise<void> {
    this.stopped = false;
    this.sseSubscriber?.start();
    return new Promise((resolve) => {
      this.connectedPromiseResolve = resolve;
      this.connect();
    });
  }

  async stop(): Promise<void> {
    this.stopped = true;
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    if (this.pingTimer) clearInterval(this.pingTimer);
    this.reconnectTimer = null;
    this.pingTimer = null;
    await this.sseSubscriber?.stop();
    if (this.ws) {
      const sock = this.ws;
      this.ws = null;
      await new Promise<void>((resolve) => {
        if (sock.readyState === WebSocket.CLOSED) return resolve();
        sock.once('close', () => resolve());
        sock.close();
      });
    }
  }

  private connect(): void {
    if (this.stopped) return;
    const url = new URL(this.options.relayWsUrl);
    url.searchParams.set('role', 'host');
    url.searchParams.set('host_id', this.options.store.hostId);
    const ws = new WebSocket(url.toString(), {
      headers: { 'X-Synodx-Relay-Auth': `Bearer ${this.options.relayHostSecret}` },
    });
    this.ws = ws;

    ws.on('open', () => {
      this.backoffMs = this.options.initialBackoffMs ?? 500;
      this.startHeartbeat(ws);
    });

    ws.on('message', (data) => {
      void this.handleMessage(data.toString('utf-8'));
    });

    ws.on('close', () => {
      if (this.pingTimer) clearInterval(this.pingTimer);
      this.pingTimer = null;
      if (this.ws === ws) this.ws = null;
      if (!this.stopped) this.scheduleReconnect();
    });

    ws.on('error', () => {
      // Close handler triggers exponential backoff reconnect
    });
  }

  private startHeartbeat(ws: WebSocket): void {
    if (this.pingTimer) clearInterval(this.pingTimer);
    const interval = this.options.pingIntervalMs ?? 25_000;
    this.pingTimer = setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'ping', ts: Date.now() }));
      }
    }, interval);
  }

  private scheduleReconnect(): void {
    const delay = this.backoffMs;
    const maxDelay = this.options.maxBackoffMs ?? 30_000;
    this.backoffMs = Math.min(maxDelay, delay * 2);
    this.reconnectTimer = setTimeout(() => this.connect(), delay);
  }

  private async getOrCreateSession(deviceId: string): Promise<E2eeChannelSession | null> {
    const device = this.options.store.getDevice(deviceId);
    if (!device || device.revoked) return null;
    const existing = this.sessions.get(deviceId);
    if (existing && existing.keyEpoch === device.keyEpoch) return existing;
    const created = await deriveE2eeSession({
      hostId: this.options.store.hostId,
      channelId: deviceId,
      role: 'host',
      localPrivateKeyPkcs8: this.options.store.hostPrivateKeyPkcs8,
      peerPublicKey: device.clientPublicKey,
      keyEpoch: device.keyEpoch,
    });
    this.sessions.set(deviceId, created);
    return created;
  }

  private async handleMessage(raw: string): Promise<void> {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return;
    }
    if (parsed.type === 'welcome') {
      this.connectedPromiseResolve?.();
      this.connectedPromiseResolve = null;
      return;
    }
    if (!isValidE2eeWireFrame(parsed) || parsed.recipient !== 'host') return;
    const device = this.options.store.getDevice(parsed.channel_id);
    if (!device || device.revoked) {
      this.sendRevoke(parsed.channel_id);
      return;
    }
    const session = await this.getOrCreateSession(parsed.channel_id);
    if (!session) return;
    let rpc: RpcRequestEnvelope;
    try {
      rpc = await session.open<RpcRequestEnvelope>(parsed);
    } catch {
      return;
    }
    if (rpc.schema !== RPC_SCHEMA || rpc.kind !== 'req' || typeof rpc.req_id !== 'string') return;
    const response = await this.localClient.executeRpc(rpc, device.deviceToken);
    const sealed = await session.seal(response);
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(sealed));
    }
  }

  async broadcastEvent(
    event: Omit<RpcEventEnvelope, 'schema' | 'kind'>,
    notifySummary?: NotifySummary,
  ): Promise<void> {
    const envelope: RpcEventEnvelope = { schema: RPC_SCHEMA, kind: 'event', ...event };
    for (const device of this.options.store.listActiveDevices()) {
      const session = await this.getOrCreateSession(device.deviceId);
      if (!session || this.ws?.readyState !== WebSocket.OPEN) continue;
      const sealed = await session.seal(envelope);
      this.ws.send(JSON.stringify(sealed));
    }
    if (notifySummary && this.options.notifier) {
      await this.options.notifier.dispatch(sanitizeNotifySummary(notifySummary));
    }
  }

  revokeDevice(deviceId: string): boolean {
    const revoked = this.options.store.revokeDevice(deviceId);
    this.sessions.delete(deviceId);
    this.sendRevoke(deviceId);
    return revoked;
  }

  private sendRevoke(channelId: string): void {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: 'revoke_channel', host_id: this.options.store.hostId, channel_id: channelId }));
    }
  }
}
