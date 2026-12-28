import {
  deriveE2eeSession,
  isValidE2eeWireFrame,
  RPC_SCHEMA,
  sanitizeNotifySummary,
  WEBPUSH_SUBSCRIBE_PATH,
  WEBPUSH_UNSUBSCRIBE_PATH,
  WEBPUSH_VAPID_KEY_PATH,
  type E2eeChannelSession,
  type E2eeWireFrame,
  type NotifySummary,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
  type WebPushSubscriptionInput,
} from '@synodx/protocol';
import { resolveSafePushTarget, type NotificationDispatcher, type WebPushLookupFn } from '@synodx/notifier';
import path from 'node:path';
import { WebSocket } from 'ws';
import {
  readAuthoritativeHostState,
  type AuthoritativeHostStateResult,
  type HostBridgeStore,
  type PairedRemoteDevice,
} from './hostStore.js';
import { LoopbackSynodxClient } from './localClient.js';
import { LoopbackSseSubscriber } from './sseSubscriber.js';
import { WebPushSubscriptionCoordinator, type ReadAuthStateFn } from './webpushStore.js';
import type { WeComCallbackHandler, WeComCallbackReqFrame, WeComCallbackResFrame } from './wecomCallbackHandler.js';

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
  webPushCoordinator?: WebPushSubscriptionCoordinator;
  webPushVapidPublicKey?: string;
  webPushAllowLoopbackEndpoint?: boolean;
  webPushLookupFn?: WebPushLookupFn;
  wecomCallbackHandler?: WeComCallbackHandler;
  readAuthoritativeState?: () => Promise<AuthoritativeHostStateResult>;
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
  private readonly readAuthState: ReadAuthStateFn;
  private readonly sessions = new Map<string, CachedSession>();
  private readonly pendingSessions = new Map<string, Promise<E2eeChannelSession>>();
  private readonly deviceQueues = new Map<string, Promise<void>>();
  private ws: WebSocket | null = null;
  private stopped = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private backoffMs: number;
  private connectedPromiseResolve: (() => void) | null = null;
  private defaultWebPushCoordinator?: WebPushSubscriptionCoordinator;

  constructor(options: HostOutboundBridgeOptions) {
    this.options = options;
    this.localClient = new LoopbackSynodxClient(options.localSynodxUrl, {
      fetchFn: options.fetchFn,
      hostId: options.store.hostId,
      getLatestCursor: () => this.sseSubscriber?.getLatestCursor() ?? '',
    });
    this.sseSubscriber = options.enableSseSubscription ? this.createSseSubscriber() : null;
    this.readAuthState = options.readAuthoritativeState ?? (() =>
      readAuthoritativeHostState(options.store.stateFilePath, options.store.hostId, options.store.hostPublicKey));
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
    if (this.options.webPushCoordinator) {
      void this.options.webPushCoordinator.reconcileActiveDevices(this.readAuthState).catch(() => undefined);
    }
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
      const live = this.options.store.getDevice(device.deviceId);
      if (
        live && !live.revoked &&
        live.keyEpoch === device.keyEpoch &&
        live.clientPublicKey === device.clientPublicKey
      ) {
        this.sessions.set(device.deviceId, {
          session,
          keyEpoch: device.keyEpoch,
          clientPublicKey: device.clientPublicKey,
        });
      }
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
    if (parsed.type === 'wecom_callback_req' && typeof parsed.callback_id === 'string') {
      this.handleWeComCallbackFrame(parsed as unknown as WeComCallbackReqFrame);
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
      const webPushResponse = await this.tryHandleWebPushRpc(inbound.rpc, inbound.origin);
      response = webPushResponse
        ?? await this.localClient.executeRpc(inbound.rpc, inbound.origin.deviceToken);
    } catch {
      return;
    }
    try {
      await this.enqueueDeviceWork(inbound.origin.deviceId, () => this.handlePhaseC(response, inbound!.origin));
    } catch {
      // Fail closed on watermark/lock errors: never crash the daemon loop.
    }
  }

  private handleWeComCallbackFrame(req: WeComCallbackReqFrame): void {
    const handler = this.options.wecomCallbackHandler;
    if (!handler) {
      const disabled: WeComCallbackResFrame = {
        type: 'wecom_callback_res',
        callback_id: req.callback_id,
        status: 503,
        content_type: 'text/plain; charset=utf-8',
        body: 'wecom_callback_disabled',
      };
      if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(disabled));
      return;
    }
    void handler.handleRequest(req).then((resFrame) => {
      if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(resFrame));
    }).catch(() => undefined);
  }

  private webPushRes(
    rpc: RpcRequestEnvelope,
    status: number,
    body: Record<string, unknown>,
  ): RpcResponseEnvelope {
    return { schema: RPC_SCHEMA, kind: 'res', req_id: rpc.req_id, status, body };
  }

  private async verifyWebPushOrigin(origin: RpcOrigin): Promise<number | null> {
    let auth: AuthoritativeHostStateResult;
    try {
      auth = await this.readAuthState();
    } catch {
      return 503;
    }
    if (!auth.ok) return 503;
    const dev = auth.state.devices[origin.deviceId];
    if (
      !dev || dev.revoked ||
      dev.clientPublicKey !== origin.clientPublicKey ||
      dev.keyEpoch !== origin.keyEpoch
    ) return 403;
    return null;
  }

  private async tryHandleWebPushRpc(
    rpc: RpcRequestEnvelope,
    origin: RpcOrigin,
  ): Promise<RpcResponseEnvelope | null> {
    if (rpc.path === WEBPUSH_VAPID_KEY_PATH) return this.handleWebPushVapidKey(rpc, origin);
    if (rpc.path === WEBPUSH_SUBSCRIBE_PATH) return this.handleWebPushSubscribe(rpc, origin);
    if (rpc.path === WEBPUSH_UNSUBSCRIBE_PATH) return this.handleWebPushUnsubscribe(rpc, origin);
    return null;
  }

  private async handleWebPushVapidKey(
    rpc: RpcRequestEnvelope,
    origin: RpcOrigin,
  ): Promise<RpcResponseEnvelope> {
    const denied = await this.verifyWebPushOrigin(origin);
    if (denied !== null) {
      return this.webPushRes(rpc, denied, {
        error: denied === 503 ? 'host_state_unavailable' : 'device_unauthorized',
      });
    }
    const enabled = Boolean(this.options.webPushCoordinator && this.options.webPushVapidPublicKey);
    return this.webPushRes(rpc, 200, {
      enabled,
      public_key: enabled ? this.options.webPushVapidPublicKey ?? null : null,
    });
  }

  private parseWebPushSubscription(raw: unknown): WebPushSubscriptionInput {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('invalid_webpush_endpoint');
    const rec = raw as Record<string, unknown>;
    const keys = rec.keys;
    if (
      typeof rec.endpoint !== 'string' || !rec.endpoint.trim() ||
      !keys || typeof keys !== 'object' || Array.isArray(keys)
    ) throw new Error('invalid_webpush_endpoint');
    const keyRec = keys as Record<string, unknown>;
    if (typeof keyRec.p256dh !== 'string' || typeof keyRec.auth !== 'string') {
      throw new Error('invalid_webpush_endpoint');
    }
    return { endpoint: rec.endpoint, keys: { p256dh: keyRec.p256dh, auth: keyRec.auth } };
  }

  private async handleWebPushSubscribe(
    rpc: RpcRequestEnvelope,
    origin: RpcOrigin,
  ): Promise<RpcResponseEnvelope> {
    const coordinator = this.options.webPushCoordinator;
    if (!coordinator || !this.options.webPushVapidPublicKey) {
      return this.webPushRes(rpc, 503, { error: 'webpush_disabled' });
    }
    let sub: WebPushSubscriptionInput;
    try {
      sub = this.parseWebPushSubscription(rpc.body);
      await resolveSafePushTarget(sub.endpoint, {
        allowLoopbackEndpoint: this.options.webPushAllowLoopbackEndpoint,
        lookupFn: this.options.webPushLookupFn,
      });
    } catch {
      return this.webPushRes(rpc, 400, { error: 'invalid_webpush_endpoint' });
    }
    const identity = {
      deviceId: origin.deviceId,
      clientPublicKey: origin.clientPublicKey,
      keyEpoch: origin.keyEpoch,
    };
    const result = await coordinator.upsertSubscription(identity, sub, this.readAuthState)
      .catch(() => ({ ok: false as const, status: 503 as const, error: 'host_state_unavailable' }));
    if (!result.ok) return this.webPushRes(rpc, result.status, { error: result.error });
    return this.webPushRes(rpc, 200, { ok: true, subscription_id: result.subscription_id });
  }

  private async handleWebPushUnsubscribe(
    rpc: RpcRequestEnvelope,
    origin: RpcOrigin,
  ): Promise<RpcResponseEnvelope> {
    const coordinator = this.options.webPushCoordinator;
    if (!coordinator) return this.webPushRes(rpc, 503, { error: 'webpush_disabled' });
    const endpoint = rpc.body?.endpoint;
    if (typeof endpoint !== 'string' || !endpoint.trim()) {
      return this.webPushRes(rpc, 400, { error: 'invalid_endpoint' });
    }
    const identity = {
      deviceId: origin.deviceId,
      clientPublicKey: origin.clientPublicKey,
      keyEpoch: origin.keyEpoch,
    };
    const result = await coordinator.removeOwnSubscription(identity, endpoint, this.readAuthState)
      .catch(() => ({ ok: false as const, status: 503 as const, error: 'host_state_unavailable' }));
    if (!result.ok) return this.webPushRes(rpc, result.status, { error: result.error });
    return this.webPushRes(rpc, 200, { ok: true, removed: result.removed });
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

  private hasNewerLiveGeneration(deviceId: string, revokedKeyEpoch: number): boolean {
    const cached = this.sessions.get(deviceId);
    const currentDevice = this.options.store.getDevice(deviceId);
    return Boolean(
      (cached && cached.keyEpoch > revokedKeyEpoch) ||
      (currentDevice && !currentDevice.revoked && currentDevice.keyEpoch > revokedKeyEpoch),
    );
  }

  private invalidateRevokedGeneration(deviceId: string, revokedKeyEpoch?: number): void {
    const cached = this.sessions.get(deviceId);
    if (cached && (revokedKeyEpoch === undefined || cached.keyEpoch <= revokedKeyEpoch)) {
      this.sessions.delete(deviceId);
    }
    this.sendRevoke(deviceId, revokedKeyEpoch);
  }

  private webPushCoordinatorForCleanup(): WebPushSubscriptionCoordinator {
    if (this.options.webPushCoordinator) return this.options.webPushCoordinator;
    if (!this.defaultWebPushCoordinator) {
      this.defaultWebPushCoordinator = new WebPushSubscriptionCoordinator(
        path.dirname(this.options.store.stateFilePath),
      );
    }
    return this.defaultWebPushCoordinator;
  }

  private async cleanupRevokedWebPush(
    deviceId: string,
    revokedKeyEpoch: number | undefined,
  ): Promise<{ webpushCleanupOk: boolean; webpushCleanupPending: boolean }> {
    if (revokedKeyEpoch === undefined) return { webpushCleanupOk: true, webpushCleanupPending: false };
    try {
      const coordinator = this.webPushCoordinatorForCleanup();
      coordinator.recordRevocation(deviceId, revokedKeyEpoch);
      await coordinator.removeSubscriptionsUpToEpoch(deviceId, revokedKeyEpoch);
      return { webpushCleanupOk: true, webpushCleanupPending: false };
    } catch {
      return { webpushCleanupOk: false, webpushCleanupPending: true };
    }
  }

  revokeDevice(deviceId: string): boolean {
    let invalidated = false;
    const { revoked, revokedKeyEpoch } = this.options.store.revokeDeviceWithEpoch(
      deviceId,
      undefined,
      (epoch) => {
        invalidated = true;
        this.invalidateRevokedGeneration(deviceId, epoch);
      },
    );
    if (!revoked) return false;
    if (!invalidated) this.invalidateRevokedGeneration(deviceId, revokedKeyEpoch);
    if (revokedKeyEpoch !== undefined) {
      void this.cleanupRevokedWebPush(deviceId, revokedKeyEpoch).catch(() => undefined);
    }
    return true;
  }

  async revokeDeviceAsync(deviceId: string): Promise<boolean> {
    let invalidated = false;
    const { revoked, revokedKeyEpoch } = await this.options.store.revokeDeviceWithEpochAsync(
      deviceId,
      undefined,
      (epoch) => {
        invalidated = true;
        this.invalidateRevokedGeneration(deviceId, epoch);
      },
    );
    if (!revoked) return false;
    if (!invalidated) this.invalidateRevokedGeneration(deviceId, revokedKeyEpoch);
    await this.cleanupRevokedWebPush(deviceId, revokedKeyEpoch);
    return true;
  }

  private sendRevoke(channelId: string, revokedKeyEpoch?: number): void {
    if (this.ws?.readyState !== WebSocket.OPEN) return;
    if (revokedKeyEpoch !== undefined && this.hasNewerLiveGeneration(channelId, revokedKeyEpoch)) return;
    this.ws.send(JSON.stringify({ type: 'revoke_channel', host_id: this.options.store.hostId, channel_id: channelId }));
  }
}
