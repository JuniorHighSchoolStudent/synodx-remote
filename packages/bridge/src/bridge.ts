import {
  deriveE2eeSession,
  isValidE2eeWireFrame,
  RPC_SCHEMA,
  sanitizeNotifySummary,
  type E2eeChannelSession,
  type E2eeWireFrame,
  type NotifySummary,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
} from '@synodx/protocol';
import type { NotificationDispatcher } from '@synodx/notifier';
import { WebSocket } from 'ws';
import type { HostBridgeStore, PairedRemoteDevice } from './hostStore.js';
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
  feishuLongConn?: { start(): void; stop(): Promise<void> };
  beforeSessionDeriveHook?: (device: PairedRemoteDevice) => Promise<void> | void;
  beforeBroadcastQueueHook?: (deviceId: string) => Promise<void> | void;
}

interface CachedSession {
  session: E2eeChannelSession;
  keyEpoch: number;
  clientPublicKey: string;
}

interface RpcOrigin {
  deviceId: string;
  keyEpoch: number;
  clientPublicKey: string;
  deviceToken: string;
}

interface InboundRpc {
  rpc: RpcRequestEnvelope;
  origin: RpcOrigin;
}

export class HostOutboundBridge {
  private readonly options: HostOutboundBridgeOptions;
  private readonly localClient: LoopbackSynodxClient;
  private readonly sseSubscriber: LoopbackSseSubscriber | null;
  private readonly sessions = new Map<string, CachedSession>();
  private readonly pendingSessions = new Map<string, Promise<E2eeChannelSession>>();
  private readonly deviceQueues = new Map<string, Promise<void>>();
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
      hostId: options.store.hostId,
      telemetryThrottleMs: options.sseTelemetryThrottleMs,
      maxEventBytes: options.sseMaxEventBytes,
      fetchFn: options.fetchFn,
      onEvent: (evt, notify) => this.broadcastEvent(evt, notify),
      onDeviceRevoked: async (deviceId) => {
        await this.revokeDeviceAsync(deviceId);
      },
    });
  }

  start(): Promise<void> {
    this.stopped = false;
    this.sseSubscriber?.start();
    this.options.feishuLongConn?.start();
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
    await this.options.feishuLongConn?.stop();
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
      void this.handleMessage(data.toString('utf-8')).catch(() => undefined);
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

  private enqueueDeviceWork<T>(deviceId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.deviceQueues.get(deviceId) ?? Promise.resolve();
    const result = prev.catch(() => undefined).then(fn);
    const tail = result.then(
      () => undefined,
      () => undefined,
    );
    this.deviceQueues.set(deviceId, tail);
    void tail.then(() => {
      if (this.deviceQueues.get(deviceId) === tail) this.deviceQueues.delete(deviceId);
    });
    return result;
  }

  private getOrCreateSessionForDevice(device: PairedRemoteDevice): Promise<E2eeChannelSession> {
    const cached = this.sessions.get(device.deviceId);
    if (cached && cached.keyEpoch === device.keyEpoch && cached.clientPublicKey === device.clientPublicKey) {
      return Promise.resolve(cached.session);
    }
    const pendingKey = `${device.deviceId}:${device.keyEpoch}:${device.clientPublicKey}`;
    const pending = this.pendingSessions.get(pendingKey);
    if (pending) return pending;
    let derivation!: Promise<E2eeChannelSession>;
    derivation = (async () => {
      await this.options.beforeSessionDeriveHook?.(device);
      const watermarks = this.options.store.loadChannelWatermarks(
        device.deviceId,
        device.clientPublicKey,
        device.keyEpoch,
      );
      const session = await deriveE2eeSession({
        hostId: this.options.store.hostId,
        channelId: device.deviceId,
        role: 'host',
        localPrivateKeyPkcs8: this.options.store.hostPrivateKeyPkcs8,
        peerPublicKey: device.clientPublicKey,
        keyEpoch: device.keyEpoch,
        initialSendSeq: watermarks.sendSeq,
        initialLastRecvSeq: watermarks.lastRecvSeq,
      });
      this.sessions.set(device.deviceId, {
        session,
        keyEpoch: device.keyEpoch,
        clientPublicKey: device.clientPublicKey,
      });
      return session;
    })().finally(() => {
      if (this.pendingSessions.get(pendingKey) === derivation) this.pendingSessions.delete(pendingKey);
    });
    this.pendingSessions.set(pendingKey, derivation);
    return derivation;
  }

  private async handlePhaseA(parsed: E2eeWireFrame, deviceId: string): Promise<InboundRpc | null> {
    const device = this.options.store.getDevice(deviceId);
    if (!device || device.revoked) {
      this.sessions.delete(deviceId);
      this.sendRevoke(deviceId);
      return null;
    }
    const session = await this.getOrCreateSessionForDevice(device);
    let rpc: RpcRequestEnvelope;
    try {
      rpc = await session.open<RpcRequestEnvelope>(parsed);
    } catch {
      return null;
    }
    if (rpc.schema !== RPC_SCHEMA || rpc.kind !== 'req' || typeof rpc.req_id !== 'string') return null;
    await this.options.store.saveChannelWatermarks(device.deviceId, device.clientPublicKey, device.keyEpoch, {
      lastRecvSeq: parsed.seq,
    });
    return {
      rpc,
      origin: {
        deviceId: device.deviceId,
        keyEpoch: device.keyEpoch,
        clientPublicKey: device.clientPublicKey,
        deviceToken: device.deviceToken,
      },
    };
  }

  private async handlePhaseC(response: RpcResponseEnvelope, origin: RpcOrigin): Promise<void> {
    const currentDevice = this.options.store.getDevice(origin.deviceId);
    if (!currentDevice || currentDevice.revoked) {
      this.sessions.delete(origin.deviceId);
      return;
    }
    if (currentDevice.keyEpoch !== origin.keyEpoch || currentDevice.clientPublicKey !== origin.clientPublicKey) {
      return;
    }
    const session = await this.getOrCreateSessionForDevice(currentDevice);
    const sealed = await session.seal(response);
    await this.options.store.saveChannelWatermarks(
      currentDevice.deviceId,
      currentDevice.clientPublicKey,
      currentDevice.keyEpoch,
      { sendSeq: sealed.seq },
    );
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(sealed));
    }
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
    const frame = parsed;
    const deviceId = frame.channel_id;
    let inbound: InboundRpc | null;
    try {
      inbound = await this.enqueueDeviceWork(deviceId, () => this.handlePhaseA(frame, deviceId));
    } catch {
      return;
    }
    if (!inbound) return;
    let response: RpcResponseEnvelope;
    try {
      response = await this.localClient.executeRpc(inbound.rpc, inbound.origin.deviceToken);
    } catch {
      return;
    }
    try {
      await this.enqueueDeviceWork(inbound.origin.deviceId, () => this.handlePhaseC(response, inbound!.origin));
    } catch {
      // Fail closed on watermark/lock errors: never crash the daemon loop.
    }
  }

  async broadcastEvent(
    event: Omit<RpcEventEnvelope, 'schema' | 'kind'>,
    notifySummary?: NotifySummary,
  ): Promise<void> {
    const envelope: RpcEventEnvelope = { schema: RPC_SCHEMA, kind: 'event', ...event };
    const devices = this.options.store.listActiveDevices();
    const notifierPromise =
      notifySummary && this.options.notifier
        ? this.options.notifier.dispatch(sanitizeNotifySummary(notifySummary))
        : Promise.resolve();
    const deliveries = Promise.allSettled(
      devices.map((captured) =>
        this.enqueueDeviceWork(captured.deviceId, () => this.deliverBroadcast(captured, envelope)),
      ),
    );
    await Promise.allSettled([notifierPromise, deliveries]);
  }

  private async deliverBroadcast(captured: PairedRemoteDevice, envelope: RpcEventEnvelope): Promise<void> {
    await this.options.beforeBroadcastQueueHook?.(captured.deviceId);
    const current = this.options.store.getDevice(captured.deviceId);
    if (!current || current.revoked) {
      this.sessions.delete(captured.deviceId);
      return;
    }
    if (current.keyEpoch !== captured.keyEpoch || current.clientPublicKey !== captured.clientPublicKey) {
      return;
    }
    const session = await this.getOrCreateSessionForDevice(current);
    const sealed = await session.seal(envelope);
    await this.options.store.saveChannelWatermarks(current.deviceId, current.clientPublicKey, current.keyEpoch, {
      sendSeq: sealed.seq,
    });
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(sealed));
    }
  }

  revokeDevice(deviceId: string): boolean {
    const revoked = this.options.store.revokeDevice(deviceId);
    this.sessions.delete(deviceId);
    this.sendRevoke(deviceId);
    return revoked;
  }

  async revokeDeviceAsync(deviceId: string): Promise<boolean> {
    const revoked = await this.options.store.revokeDeviceAsync(deviceId);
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
