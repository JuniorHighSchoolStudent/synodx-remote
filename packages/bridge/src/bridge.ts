import {
  authorizeRpcRequest,
  deriveE2eeSession,
  isProjectAllowed,
  isSafeProjectScopeId,
  isValidE2eeWireFrame,
  mintRelayTicket,
  REMOTE_SESSION_PATH,
  REMOTE_TICKET_RENEW_PATH,
  RPC_SCHEMA,
  sanitizeNotifySummary,
  WEBPUSH_SUBSCRIBE_PATH,
  WEBPUSH_UNSUBSCRIBE_PATH,
  WEBPUSH_VAPID_KEY_PATH,
  type AccessUpdatedEventPayload,
  type AllowedRpcRouteKind,
  type DeviceRole,
  type E2eeChannelSession,
  type E2eeWireFrame,
  type NotifySummary,
  type RemoteSessionInfoResponse,
  type RemoteTicketRenewResponse,
  type RevokeChannelReason,
  type RpcEventEnvelope,
  type RpcRequestEnvelope,
  type RpcResponseEnvelope,
  type WebPushSubscriptionInput,
} from '@synodx/protocol';
import { resolveSafePushTarget, type NotificationDispatcher, type WebPushLookupFn } from '@synodx/notifier';
import path from 'node:path';
import { WebSocket } from 'ws';
import {
  AuthoritativeHostStateMonitor,
  effectiveHostKeyEpoch,
  effectiveRevision,
  type AuthoritativeHostStateResult,
  type HostBridgeState,
  type HostBridgeStore,
  type PairedRemoteDevice,
  type PendingChannelReset,
} from './hostStore.js';
import { LoopbackSynodxClient, verifyScopedReadProvenance } from './localClient.js';
import { LoopbackSseSubscriber, type SseEventMeta } from './sseSubscriber.js';
import {
  filterProjectsResponseForScope,
  projectResponseForViewer,
  sanitizeRestrictedErrorBody,
} from './viewerProjection.js';
import { WebPushSubscriptionCoordinator, type ReadAuthStateFn } from './webpushStore.js';
import type { WeComCallbackHandler, WeComCallbackReqFrame, WeComCallbackResFrame } from './wecomCallbackHandler.js';

const DEFAULT_TICKET_TTL_SEC = 2_592_000;
const MIN_TICKET_TTL_SEC = 60;
const MAX_TICKET_TTL_SEC = 7_776_000;
const MAX_UNACKED_RESET_ATTEMPTS = 3;
const VIEWER_SAFE_EVENT_FIELDS = ['project_id', 'status', 'event_type', 'turn_id', 'help_id'] as const;

export interface HostOutboundBridgeOptions {
  relayWsUrl: string;
  relayHostSecret: string;
  relayTicketSecret?: string;
  defaultTicketTtlSec?: number;
  minTicketTtlSec?: number;
  maxTicketTtlSec?: number;
  localSynodxUrl: string;
  store: HostBridgeStore;
  stateMonitor?: AuthoritativeHostStateMonitor;
  notifier?: NotificationDispatcher;
  pingIntervalMs?: number;
  reconcileIntervalMs?: number;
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
  beforeDispatchHook?: (rpc: RpcRequestEnvelope, device: PairedRemoteDevice) => Promise<void> | void;
  beforePhaseCHook?: (rpc: RpcRequestEnvelope, device: PairedRemoteDevice) => Promise<void> | void;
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
  hostKeyEpoch: number;
  hostPublicKey: string;
  clientPublicKey: string;
}

interface RpcOrigin {
  deviceId: string;
  keyEpoch: number;
  hostKeyEpoch: number;
  hostPublicKey: string;
  clientPublicKey: string;
  deviceToken: string;
  role: DeviceRole;
  allowedProjects?: string[];
  accessRevision: number;
  routeKind: AllowedRpcRouteKind;
  resolvedProjectId?: string;
}

interface InboundRpc {
  rpc: RpcRequestEnvelope;
  origin: RpcOrigin;
  immediateResponse?: RpcResponseEnvelope;
  failClosedStateUnavailable?: boolean;
}

interface AccessUpdateTask {
  device: PairedRemoteDevice;
  hostKeyEpoch: number;
  hostPublicKey: string;
  hostPrivateKeyPkcs8: string;
  accessRevision: number;
}

interface ReconcileEffects {
  auth: AuthoritativeHostStateResult;
  resetsToFlush: Array<[string, PendingChannelReset]>;
  accessUpdates: AccessUpdateTask[];
  purgesToRun: Array<[string, number]>;
}

function isSuccessStatus(status: number): boolean {
  return status >= 200 && status < 300;
}

function sameAllowedProjects(a?: readonly string[], b?: readonly string[]): boolean {
  if (a === undefined && b === undefined) return true;
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function isSameChannelGeneration(
  state: HostBridgeState,
  dev: PairedRemoteDevice | undefined,
  origin: Pick<RpcOrigin, 'keyEpoch' | 'hostKeyEpoch' | 'hostPublicKey' | 'clientPublicKey'>,
): dev is PairedRemoteDevice {
  return Boolean(
    dev &&
      !dev.revoked &&
      dev.keyEpoch === origin.keyEpoch &&
      dev.clientPublicKey === origin.clientPublicKey &&
      effectiveHostKeyEpoch(state) === origin.hostKeyEpoch &&
      state.hostKeyPair.publicKey === origin.hostPublicKey,
  );
}

function hasAccessFieldChanged(state: HostBridgeState, dev: PairedRemoteDevice, origin: RpcOrigin): boolean {
  return (
    dev.role !== origin.role ||
    !sameAllowedProjects(dev.allowedProjects, origin.allowedProjects) ||
    effectiveRevision(state) !== origin.accessRevision ||
    dev.deviceToken !== origin.deviceToken ||
    dev.keyEpoch !== origin.keyEpoch ||
    effectiveHostKeyEpoch(state) !== origin.hostKeyEpoch
  );
}

function resolveBroadcastProjectScope(
  event: Pick<RpcEventEnvelope, 'payload'>,
  notifySummary?: NotifySummary,
  meta?: SseEventMeta,
): string | undefined {
  if (isSafeProjectScopeId(meta?.scopeProjectId)) return meta.scopeProjectId.trim();
  if (isSafeProjectScopeId(notifySummary?.scope_project_id)) return notifySummary.scope_project_id.trim();
  if (isSafeProjectScopeId(event.payload?.project_id)) return String(event.payload.project_id).trim();
  if (isSafeProjectScopeId(event.payload?.project)) return String(event.payload.project).trim();
  return undefined;
}

function projectBroadcastForDevice(envelope: RpcEventEnvelope, role: DeviceRole): RpcEventEnvelope {
  if (role !== 'viewer') return envelope;
  if (Object.keys(envelope.payload).length === 0) return envelope;
  const safePayload: Record<string, unknown> = { redacted: true };
  for (const field of VIEWER_SAFE_EVENT_FIELDS) {
    const val = envelope.payload[field];
    if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
      safePayload[field] = val;
    }
  }
  return { ...envelope, payload: safePayload };
}

export class HostOutboundBridge {
  private readonly options: HostOutboundBridgeOptions;
  private readonly localClient: LoopbackSynodxClient;
  private readonly sseSubscriber: LoopbackSseSubscriber | null;
  private readonly stateMonitor: AuthoritativeHostStateMonitor;
  private readonly readAuthState: ReadAuthStateFn;
  private readonly sessions = new Map<string, CachedSession>();
  private readonly pendingSessions = new Map<string, Promise<E2eeChannelSession>>();
  private readonly deviceQueues = new Map<string, Promise<void>>();
  private readonly unackedResetAttempts = new Map<string, number>();
  private readonly inflightPurges = new Set<string>();
  private reconcileChain: Promise<void> = Promise.resolve();
  private lastObservedState: HostBridgeState;
  private ws: WebSocket | null = null;
  private stopped = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private reconcileTimer: ReturnType<typeof setInterval> | null = null;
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
    this.lastObservedState = options.store.snapshot();
    this.stateMonitor =
      options.stateMonitor ??
      new AuthoritativeHostStateMonitor({
        stateFilePath: options.store.stateFilePath,
        expectedHostId: options.store.hostId,
        initialState: this.lastObservedState,
      });
    this.readAuthState = options.readAuthoritativeState ?? (() => this.stateMonitor.read());
    this.sseSubscriber = options.enableSseSubscription ? this.createSseSubscriber() : null;
    this.backoffMs = options.initialBackoffMs ?? 500;
  }

  get authoritativeStateMonitor(): AuthoritativeHostStateMonitor {
    return this.stateMonitor;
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
      onEvent: (evt, notify, meta) => this.broadcastEvent(evt, notify, meta),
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
    const intervalMs = this.options.reconcileIntervalMs;
    if (intervalMs && intervalMs > 0) {
      this.reconcileTimer = setInterval(() => {
        if (!this.stopped) void this.reconcileState().catch(() => undefined);
      }, intervalMs);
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
    if (this.reconcileTimer) clearInterval(this.reconcileTimer);
    this.reconnectTimer = null;
    this.pingTimer = null;
    this.reconcileTimer = null;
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

  /** Serializes state observation without awaiting device queues, then dispatches side effects outside lock. */
  async reconcileState(): Promise<AuthoritativeHostStateResult> {
    let effects!: ReconcileEffects;
    const prev = this.reconcileChain;
    let release!: () => void;
    this.reconcileChain = new Promise<void>((resolve) => { release = resolve; });
    await prev;
    try {
      effects = await this.computeReconcileEffectsLocked();
    } finally {
      release();
    }
    for (const [deviceId, reset] of effects.resetsToFlush) {
      this.sendPendingChannelReset(deviceId, reset);
    }
    for (const task of effects.accessUpdates) {
      void this.enqueueDeviceWork(task.device.deviceId, () => this.deliverAccessUpdate(task)).catch(() => undefined);
    }
    for (const [deviceId, upToEpoch] of effects.purgesToRun) {
      void this.runPendingWebPushPurge(deviceId, upToEpoch).catch(() => undefined);
    }
    return effects.auth;
  }

  private async computeReconcileEffectsLocked(): Promise<ReconcileEffects> {
    let auth: AuthoritativeHostStateResult;
    try {
      auth = await this.readAuthState();
    } catch {
      auth = { ok: false, reason: 'unreadable' };
    }
    if (!auth.ok) return { auth, resetsToFlush: [], accessUpdates: [], purgesToRun: [] };
    const prev = this.lastObservedState;
    const next = auth.state;
    const hostRotated =
      effectiveHostKeyEpoch(next) > effectiveHostKeyEpoch(prev) ||
      next.hostKeyPair.publicKey !== prev.hostKeyPair.publicKey;
    if (hostRotated) this.sessions.clear();
    const resetsToFlush = Object.entries(next.pendingChannelResets ?? {});
    const purgesToRun = Object.entries(next.pendingWebPushPurges ?? {});
    const accessUpdates: AccessUpdateTask[] = [];
    for (const [deviceId, nextDev] of Object.entries(next.devices)) {
      const cached = this.sessions.get(deviceId);
      if (
        cached &&
        (nextDev.revoked ||
          cached.keyEpoch !== nextDev.keyEpoch ||
          cached.clientPublicKey !== nextDev.clientPublicKey ||
          cached.hostPublicKey !== next.hostKeyPair.publicKey)
      ) {
        this.sessions.delete(deviceId);
      }
      const prevDev = prev.devices[deviceId];
      if (
        !hostRotated &&
        prevDev &&
        !prevDev.revoked &&
        !nextDev.revoked &&
        prevDev.keyEpoch === nextDev.keyEpoch &&
        prevDev.clientPublicKey === nextDev.clientPublicKey &&
        (prevDev.role !== nextDev.role || !sameAllowedProjects(prevDev.allowedProjects, nextDev.allowedProjects))
      ) {
        accessUpdates.push({
          device: nextDev,
          hostKeyEpoch: effectiveHostKeyEpoch(next),
          hostPublicKey: next.hostKeyPair.publicKey,
          hostPrivateKeyPkcs8: next.hostKeyPair.privateKeyPkcs8,
          accessRevision: effectiveRevision(next),
        });
      }
    }
    for (const [deviceId, reset] of resetsToFlush) {
      const cached = this.sessions.get(deviceId);
      if (cached && cached.keyEpoch <= reset.upToKeyEpoch) this.sessions.delete(deviceId);
    }
    this.lastObservedState = next;
    return { auth, resetsToFlush, accessUpdates, purgesToRun };
  }

  private sendPendingChannelReset(deviceId: string, reset: PendingChannelReset): void {
    if (this.ws?.readyState !== WebSocket.OPEN) return;
    const key = `${deviceId}:${reset.resetId}`;
    const attempts = this.unackedResetAttempts.get(key) ?? 0;
    if (attempts >= MAX_UNACKED_RESET_ATTEMPTS) return;
    this.unackedResetAttempts.set(key, attempts + 1);
    if (attempts + 1 === MAX_UNACKED_RESET_ATTEMPTS) {
      console.warn(
        `[synodx-bridge] channel reset ${reset.resetId} for ${deviceId} reached max ${MAX_UNACKED_RESET_ATTEMPTS} unacked attempts this WS session`,
      );
    }
    this.ws.send(
      JSON.stringify({
        type: 'revoke_channel',
        host_id: this.options.store.hostId,
        channel_id: deviceId,
        reason: reset.reason,
        up_to_key_epoch: reset.upToKeyEpoch,
        reset_id: reset.resetId,
      }),
    );
  }

  private async runPendingWebPushPurge(deviceId: string, upToEpoch: number): Promise<void> {
    const key = `${deviceId}:${upToEpoch}`;
    if (this.inflightPurges.has(key)) return;
    this.inflightPurges.add(key);
    try {
      const coordinator = this.webPushCoordinatorForCleanup();
      coordinator.recordRevocation(deviceId, upToEpoch);
      await coordinator.removeSubscriptionsUpToEpoch(deviceId, upToEpoch);
      try {
        await this.options.store.clearPendingWebPushPurgeStatusAsync(deviceId, upToEpoch);
      } catch (err) {
        const code = err instanceof Error ? err.message : 'clear_failed';
        console.warn(`[synodx-bridge] failed to clear pending WebPush purge for ${deviceId} (epoch ${upToEpoch}): ${code}`);
      }
    } finally {
      this.inflightPurges.delete(key);
    }
  }

  private async deliverAccessUpdate(task: AccessUpdateTask): Promise<void> {
    const auth = await this.reconcileState();
    if (!auth.ok) return;
    const current = auth.state.devices[task.device.deviceId];
    if (
      !current ||
      current.revoked ||
      current.keyEpoch !== task.device.keyEpoch ||
      current.clientPublicKey !== task.device.clientPublicKey ||
      auth.state.hostKeyPair.publicKey !== task.hostPublicKey
    ) {
      return;
    }
    const payload: AccessUpdatedEventPayload = {
      role: current.role,
      allowed_projects: current.allowedProjects ? [...current.allowedProjects] : null,
      access_revision: effectiveRevision(auth.state),
      host_key_epoch: effectiveHostKeyEpoch(auth.state),
    };
    const envelope: RpcEventEnvelope = {
      schema: RPC_SCHEMA,
      kind: 'event',
      cursor_id: `access:${payload.access_revision}`,
      event_type: 'access_updated',
      state_revision: String(payload.access_revision),
      payload: payload as unknown as Record<string, unknown>,
    };
    const session = await this.getOrCreateSessionForDevice(current, auth.state);
    const sealed = await session.seal(envelope);
    await this.options.store.saveChannelWatermarks(
      current.deviceId,
      current.clientPublicKey,
      current.keyEpoch,
      { sendSeq: sealed.seq },
      auth.state.hostKeyPair.publicKey,
    );
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(sealed));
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
      this.unackedResetAttempts.clear();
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

  private getOrCreateSessionForDevice(
    device: PairedRemoteDevice,
    authState: HostBridgeState = this.lastObservedState,
  ): Promise<E2eeChannelSession> {
    const hostEpoch = effectiveHostKeyEpoch(authState);
    const hostPub = authState.hostKeyPair.publicKey;
    const cached = this.sessions.get(device.deviceId);
    if (
      cached &&
      cached.keyEpoch === device.keyEpoch &&
      cached.hostKeyEpoch === hostEpoch &&
      cached.hostPublicKey === hostPub &&
      cached.clientPublicKey === device.clientPublicKey
    ) {
      return Promise.resolve(cached.session);
    }
    const pendingKey = `${device.deviceId}:${hostEpoch}:${hostPub}:${device.keyEpoch}:${device.clientPublicKey}`;
    const pending = this.pendingSessions.get(pendingKey);
    if (pending) return pending;
    let derivation!: Promise<E2eeChannelSession>;
    derivation = (async () => {
      await this.options.beforeSessionDeriveHook?.(device);
      const watermarks = this.options.store.loadChannelWatermarks(
        device.deviceId,
        device.clientPublicKey,
        device.keyEpoch,
        hostPub,
      );
      const session = await deriveE2eeSession({
        hostId: authState.hostId,
        channelId: device.deviceId,
        role: 'host',
        localPrivateKeyPkcs8: authState.hostKeyPair.privateKeyPkcs8,
        peerPublicKey: device.clientPublicKey,
        keyEpoch: device.keyEpoch,
        initialSendSeq: watermarks.sendSeq,
        initialLastRecvSeq: watermarks.lastRecvSeq,
      });
      const liveAuth = await this.readAuthState().catch(() => ({ ok: false as const, reason: 'unreadable' as const }));
      const liveDev = liveAuth.ok ? liveAuth.state.devices[device.deviceId] : undefined;
      if (
        liveAuth.ok &&
        liveDev &&
        !liveDev.revoked &&
        liveDev.keyEpoch === device.keyEpoch &&
        liveDev.clientPublicKey === device.clientPublicKey &&
        liveAuth.state.hostKeyPair.publicKey === hostPub &&
        effectiveHostKeyEpoch(liveAuth.state) === hostEpoch
      ) {
        this.sessions.set(device.deviceId, {
          session,
          keyEpoch: device.keyEpoch,
          hostKeyEpoch: hostEpoch,
          hostPublicKey: hostPub,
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

  private async handleUnavailableStateFrame(
    parsed: E2eeWireFrame,
    deviceId: string,
  ): Promise<InboundRpc | null> {
    const cached = this.sessions.get(deviceId);
    const lastDev = this.lastObservedState.devices[deviceId];
    if (!cached || !lastDev || lastDev.revoked || cached.keyEpoch !== parsed.key_epoch) return null;
    let rpc: RpcRequestEnvelope;
    try {
      rpc = await cached.session.open<RpcRequestEnvelope>(parsed);
    } catch {
      return null;
    }
    if (
      rpc.schema !== RPC_SCHEMA ||
      rpc.kind !== 'req' ||
      typeof rpc.req_id !== 'string' ||
      (rpc.method !== 'GET' && rpc.method !== 'POST') ||
      typeof rpc.path !== 'string'
    ) {
      return null;
    }
    return {
      rpc,
      failClosedStateUnavailable: true,
      origin: {
        deviceId: lastDev.deviceId,
        keyEpoch: cached.keyEpoch,
        hostKeyEpoch: cached.hostKeyEpoch,
        hostPublicKey: cached.hostPublicKey,
        clientPublicKey: cached.clientPublicKey,
        deviceToken: lastDev.deviceToken,
        role: lastDev.role,
        allowedProjects: lastDev.allowedProjects ? [...lastDev.allowedProjects] : undefined,
        accessRevision: effectiveRevision(this.lastObservedState),
        routeKind: 'bridge_local',
      },
      immediateResponse: {
        schema: RPC_SCHEMA,
        kind: 'res',
        req_id: rpc.req_id,
        status: 503,
        body: { error: 'host_state_unavailable' },
      },
    };
  }

  private async handlePhaseA(parsed: E2eeWireFrame, deviceId: string): Promise<InboundRpc | null> {
    const auth = await this.reconcileState();
    if (!auth.ok) return this.handleUnavailableStateFrame(parsed, deviceId);
    const state = auth.state;
    const device = state.devices[deviceId];
    if (!device || device.revoked) {
      this.sessions.delete(deviceId);
      const pending = state.pendingChannelResets?.[deviceId];
      if (pending) this.sendPendingChannelReset(deviceId, pending);
      else this.sendRevoke(deviceId, device?.keyEpoch, 'channel_revoked');
      return null;
    }
    if (parsed.key_epoch < device.keyEpoch) {
      const pending = state.pendingChannelResets?.[deviceId];
      if (pending) this.sendPendingChannelReset(deviceId, pending);
      else this.sendRevoke(deviceId, device.keyEpoch - 1, 'key_rotation_required');
      return null;
    }
    if (parsed.key_epoch !== device.keyEpoch) return null;
    const session = await this.getOrCreateSessionForDevice(device, state);
    let rpc: RpcRequestEnvelope;
    try {
      rpc = await session.open<RpcRequestEnvelope>(parsed);
    } catch {
      return null;
    }
    if (
      rpc.schema !== RPC_SCHEMA ||
      rpc.kind !== 'req' ||
      typeof rpc.req_id !== 'string' ||
      (rpc.method !== 'GET' && rpc.method !== 'POST') ||
      typeof rpc.path !== 'string'
    ) {
      return null;
    }
    await this.options.store.saveChannelWatermarks(
      device.deviceId,
      device.clientPublicKey,
      device.keyEpoch,
      { lastRecvSeq: parsed.seq },
      state.hostKeyPair.publicKey,
    );
    const pendingReset = state.pendingChannelResets?.[deviceId];
    if (pendingReset && parsed.key_epoch > pendingReset.upToKeyEpoch) {
      void this.options.store
        .clearPendingChannelResetAsync(deviceId, { supersededByKeyEpoch: parsed.key_epoch })
        .catch(() => undefined);
    }
    const authz = authorizeRpcRequest(device.role, device.allowedProjects, rpc);
    const origin: RpcOrigin = {
      deviceId: device.deviceId,
      keyEpoch: device.keyEpoch,
      hostKeyEpoch: effectiveHostKeyEpoch(state),
      hostPublicKey: state.hostKeyPair.publicKey,
      clientPublicKey: device.clientPublicKey,
      deviceToken: device.deviceToken,
      role: device.role,
      allowedProjects: device.allowedProjects ? [...device.allowedProjects] : undefined,
      accessRevision: effectiveRevision(state),
      routeKind: authz.allowed ? authz.routeKind : 'bridge_local',
      resolvedProjectId: authz.allowed ? authz.resolvedProjectId : undefined,
    };
    if (!authz.allowed) {
      return {
        rpc,
        origin,
        immediateResponse: {
          schema: RPC_SCHEMA,
          kind: 'res',
          req_id: rpc.req_id,
          status: authz.status,
          body: { error: authz.error },
        },
      };
    }
    return { rpc, origin };
  }

  private async dispatchInboundRpc(inbound: InboundRpc): Promise<RpcResponseEnvelope | null> {
    if (inbound.immediateResponse) return inbound.immediateResponse;
    const { rpc, origin } = inbound;
    const beforeAuth = await this.reconcileState();
    if (!beforeAuth.ok) {
      return { schema: RPC_SCHEMA, kind: 'res', req_id: rpc.req_id, status: 503, body: { error: 'host_state_unavailable' } };
    }
    const preDev = beforeAuth.state.devices[origin.deviceId];
    if (preDev) await this.options.beforeDispatchHook?.(rpc, preDev);

    const auth = await this.reconcileState();
    if (!auth.ok) {
      return { schema: RPC_SCHEMA, kind: 'res', req_id: rpc.req_id, status: 503, body: { error: 'host_state_unavailable' } };
    }
    const dev = auth.state.devices[origin.deviceId];
    if (!isSameChannelGeneration(auth.state, dev, origin)) {
      this.sessions.delete(origin.deviceId);
      const pending = auth.state.pendingChannelResets?.[origin.deviceId];
      if (pending) this.sendPendingChannelReset(origin.deviceId, pending);
      return null;
    }
    const dispatchAuthz = authorizeRpcRequest(dev.role, dev.allowedProjects, rpc);
    if (!dispatchAuthz.allowed) {
      return { schema: RPC_SCHEMA, kind: 'res', req_id: rpc.req_id, status: 403, body: { error: 'access_revoked_or_changed' } };
    }
    if (dispatchAuthz.routeKind === 'bridge_local') {
      return this.handleBridgeLocalRpc(rpc, origin, auth.state, dev);
    }
    if (dev.deviceToken !== origin.deviceToken) {
      return {
        schema: RPC_SCHEMA,
        kind: 'res',
        req_id: rpc.req_id,
        status: 409,
        body: { error: 'device_credential_rotated_retry' },
      };
    }
    return this.localClient.executeRpc(rpc, dev.deviceToken, {
      requiredProjectScope: dev.allowedProjects ? dispatchAuthz.resolvedProjectId : undefined,
    });
  }

  private async finalizePhaseCResponse(
    rpc: RpcRequestEnvelope,
    rawResponse: RpcResponseEnvelope,
    origin: RpcOrigin,
    state: HostBridgeState,
    dev: PairedRemoteDevice,
  ): Promise<RpcResponseEnvelope> {
    const authz = authorizeRpcRequest(dev.role, dev.allowedProjects, rpc);
    if (!authz.allowed) {
      return { schema: RPC_SCHEMA, kind: 'res', req_id: rpc.req_id, status: 403, body: { error: 'access_revoked_or_changed' } };
    }
    if (rpc.path === REMOTE_SESSION_PATH || rpc.path === REMOTE_TICKET_RENEW_PATH) {
      if (hasAccessFieldChanged(state, dev, origin)) {
        return this.handleBridgeLocalRpc(rpc, origin, state, dev);
      }
      return rawResponse;
    }
    if (authz.routeKind === 'bridge_local') return rawResponse;
    if (dev.deviceToken !== origin.deviceToken) {
      return {
        schema: RPC_SCHEMA,
        kind: 'res',
        req_id: rpc.req_id,
        status: 409,
        body: { error: 'device_credential_rotated_retry' },
      };
    }
    if (authz.routeKind === 'projects_list') {
      if (isSuccessStatus(rawResponse.status) && (dev.allowedProjects !== undefined || dev.role === 'viewer')) {
        const filtered = filterProjectsResponseForScope(rawResponse.body, dev.allowedProjects, dev.role === 'viewer');
        if (!filtered.ok) {
          return {
            schema: RPC_SCHEMA,
            kind: 'res',
            req_id: rpc.req_id,
            status: dev.allowedProjects !== undefined ? 403 : 502,
            body: { error: dev.allowedProjects !== undefined ? 'project_scope_forbidden' : 'viewer_projection_failed' },
          };
        }
        return { ...rawResponse, body: filtered.body };
      }
      if (!isSuccessStatus(rawResponse.status) && (dev.allowedProjects !== undefined || dev.role === 'viewer')) {
        return { ...rawResponse, body: sanitizeRestrictedErrorBody(rawResponse.status, rawResponse.body) };
      }
      return rawResponse;
    }
    if (authz.routeKind === 'scoped_read') {
      if (isSuccessStatus(rawResponse.status)) {
        if (dev.allowedProjects !== undefined) {
          if (!authz.resolvedProjectId || !verifyScopedReadProvenance(rpc.path, rawResponse.body, authz.resolvedProjectId)) {
            return { schema: RPC_SCHEMA, kind: 'res', req_id: rpc.req_id, status: 403, body: { error: 'project_scope_forbidden' } };
          }
        }
        if (dev.role === 'viewer') {
          const projected = projectResponseForViewer(rpc.path, rawResponse.body, dev.allowedProjects);
          if (!projected.ok) {
            return { schema: RPC_SCHEMA, kind: 'res', req_id: rpc.req_id, status: 502, body: { error: 'viewer_projection_failed' } };
          }
          return { ...rawResponse, body: projected.body };
        }
      } else if (dev.allowedProjects !== undefined || dev.role === 'viewer') {
        return { ...rawResponse, body: sanitizeRestrictedErrorBody(rawResponse.status, rawResponse.body) };
      }
      return rawResponse;
    }
    if (authz.routeKind === 'scoped_write' && !isSuccessStatus(rawResponse.status) && dev.allowedProjects !== undefined) {
      return { ...rawResponse, body: sanitizeRestrictedErrorBody(rawResponse.status, rawResponse.body) };
    }
    return rawResponse;
  }

  private async handlePhaseC(
    rpc: RpcRequestEnvelope,
    rawResponse: RpcResponseEnvelope,
    origin: RpcOrigin,
    preserveImmediateResponse?: boolean,
    failClosedStateUnavailable?: boolean,
  ): Promise<void> {
    const preAuth = await this.reconcileState();
    const preDev = preAuth.ok ? preAuth.state.devices[origin.deviceId] : undefined;
    if (preDev) await this.options.beforePhaseCHook?.(rpc, preDev);

    const auth = await this.reconcileState();
    if (!auth.ok) {
      if (failClosedStateUnavailable) {
        const cached = this.sessions.get(origin.deviceId);
        if (cached && cached.keyEpoch === origin.keyEpoch && cached.clientPublicKey === origin.clientPublicKey) {
          const sealed = await cached.session.seal(rawResponse);
          if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify(sealed));
        }
      }
      return;
    }
    const state = auth.state;
    const currentDevice = state.devices[origin.deviceId];
    if (!isSameChannelGeneration(state, currentDevice, origin)) {
      this.sessions.delete(origin.deviceId);
      const pending = state.pendingChannelResets?.[origin.deviceId];
      if (pending) this.sendPendingChannelReset(origin.deviceId, pending);
      return;
    }
    const finalResponse = preserveImmediateResponse
      ? rawResponse
      : await this.finalizePhaseCResponse(rpc, rawResponse, origin, state, currentDevice);
    const session = await this.getOrCreateSessionForDevice(currentDevice, state);
    const sealed = await session.seal(finalResponse);
    await this.options.store.saveChannelWatermarks(
      currentDevice.deviceId,
      currentDevice.clientPublicKey,
      currentDevice.keyEpoch,
      { sendSeq: sealed.seq },
      state.hostKeyPair.publicKey,
    );
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(sealed));
    }
  }

  private async handleRevokeChannelAck(channelId: string, resetId?: string): Promise<void> {
    const trimmed = resetId?.trim();
    if (!trimmed) return;
    const cleared = await this.options.store
      .clearPendingChannelResetAsync(channelId, { resetId: trimmed })
      .catch(() => false);
    if (cleared) {
      this.unackedResetAttempts.delete(`${channelId}:${trimmed}`);
      await this.reconcileState().catch(() => undefined);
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
      await this.reconcileState().catch(() => undefined);
      this.connectedPromiseResolve?.();
      this.connectedPromiseResolve = null;
      return;
    }
    if (parsed.type === 'revoke_channel_ack' && typeof parsed.channel_id === 'string') {
      await this.handleRevokeChannelAck(
        parsed.channel_id,
        typeof parsed.reset_id === 'string' ? parsed.reset_id : undefined,
      );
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
    let response: RpcResponseEnvelope | null;
    try {
      response = await this.dispatchInboundRpc(inbound);
    } catch {
      return;
    }
    if (!response) return;
    try {
      await this.enqueueDeviceWork(inbound.origin.deviceId, () =>
        this.handlePhaseC(
          inbound!.rpc,
          response!,
          inbound!.origin,
          Boolean(inbound!.immediateResponse),
          inbound!.failClosedStateUnavailable,
        ),
      );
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

  private localRes(
    rpc: RpcRequestEnvelope,
    status: number,
    body: Record<string, unknown>,
  ): RpcResponseEnvelope {
    return { schema: RPC_SCHEMA, kind: 'res', req_id: rpc.req_id, status, body };
  }

  private async handleBridgeLocalRpc(
    rpc: RpcRequestEnvelope,
    origin: RpcOrigin,
    state: HostBridgeState,
    dev: PairedRemoteDevice,
  ): Promise<RpcResponseEnvelope> {
    if (rpc.path === REMOTE_SESSION_PATH) return this.handleRemoteSession(rpc, state, dev);
    if (rpc.path === REMOTE_TICKET_RENEW_PATH) return this.handleRemoteTicketRenew(rpc, state, dev);
    if (rpc.path === WEBPUSH_VAPID_KEY_PATH) return this.handleWebPushVapidKey(rpc, origin);
    if (rpc.path === WEBPUSH_SUBSCRIBE_PATH) return this.handleWebPushSubscribe(rpc, origin);
    if (rpc.path === WEBPUSH_UNSUBSCRIBE_PATH) return this.handleWebPushUnsubscribe(rpc, origin);
    return this.localRes(rpc, 403, { error: 'rpc_route_not_allowed' });
  }

  private handleRemoteSession(
    rpc: RpcRequestEnvelope,
    state: HostBridgeState,
    dev: PairedRemoteDevice,
  ): RpcResponseEnvelope {
    const body: RemoteSessionInfoResponse = {
      ok: true,
      host_id: state.hostId,
      device_id: dev.deviceId,
      role: dev.role,
      allowed_projects: dev.allowedProjects ? [...dev.allowedProjects] : null,
      key_epoch: dev.keyEpoch,
      host_key_epoch: effectiveHostKeyEpoch(state),
      access_revision: effectiveRevision(state),
      ticket_renewal_enabled: Boolean(
        this.options.relayTicketSecret && this.options.relayTicketSecret.length >= 16,
      ),
    };
    return this.localRes(rpc, 200, body as unknown as Record<string, unknown>);
  }

  private async handleRemoteTicketRenew(
    rpc: RpcRequestEnvelope,
    state: HostBridgeState,
    dev: PairedRemoteDevice,
  ): Promise<RpcResponseEnvelope> {
    const secret = this.options.relayTicketSecret;
    if (!secret || secret.length < 16) {
      return this.localRes(rpc, 503, { error: 'ticket_renewal_disabled' });
    }
    const minTtl = this.options.minTicketTtlSec ?? MIN_TICKET_TTL_SEC;
    const maxTtl = this.options.maxTicketTtlSec ?? MAX_TICKET_TTL_SEC;
    const defaultTtl = this.options.defaultTicketTtlSec ?? DEFAULT_TICKET_TTL_SEC;
    let issuedTtlSec = defaultTtl;
    if (rpc.body !== undefined) {
      if (!rpc.body || typeof rpc.body !== 'object' || Array.isArray(rpc.body)) {
        return this.localRes(rpc, 400, { error: 'invalid_requested_ttl_sec' });
      }
      if ('requested_ttl_sec' in rpc.body && rpc.body.requested_ttl_sec !== undefined) {
        const requested = rpc.body.requested_ttl_sec;
        if (
          typeof requested !== 'number' ||
          !Number.isSafeInteger(requested) ||
          requested < minTtl ||
          requested > maxTtl
        ) {
          return this.localRes(rpc, 400, { error: 'invalid_requested_ttl_sec' });
        }
        issuedTtlSec = requested;
      }
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const relayTicket = await mintRelayTicket(secret, {
      hostId: state.hostId,
      deviceId: dev.deviceId,
      role: dev.role,
      ttlSec: issuedTtlSec,
      nowSec,
      keyEpoch: dev.keyEpoch,
    });
    const body: RemoteTicketRenewResponse = {
      ok: true,
      relay_ticket: relayTicket,
      host_id: state.hostId,
      device_id: dev.deviceId,
      role: dev.role,
      allowed_projects: dev.allowedProjects ? [...dev.allowedProjects] : null,
      key_epoch: dev.keyEpoch,
      access_revision: effectiveRevision(state),
      expires_at: nowSec + issuedTtlSec,
      issued_ttl_sec: issuedTtlSec,
    };
    return this.localRes(rpc, 200, body as unknown as Record<string, unknown>);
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
    if (!isSameChannelGeneration(auth.state, dev, origin)) return 403;
    return null;
  }

  private async handleWebPushVapidKey(
    rpc: RpcRequestEnvelope,
    origin: RpcOrigin,
  ): Promise<RpcResponseEnvelope> {
    const denied = await this.verifyWebPushOrigin(origin);
    if (denied !== null) {
      return this.localRes(rpc, denied, {
        error: denied === 503 ? 'host_state_unavailable' : 'device_unauthorized',
      });
    }
    const enabled = Boolean(this.options.webPushCoordinator && this.options.webPushVapidPublicKey);
    return this.localRes(rpc, 200, {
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
      return this.localRes(rpc, 503, { error: 'webpush_disabled' });
    }
    let sub: WebPushSubscriptionInput;
    try {
      sub = this.parseWebPushSubscription(rpc.body);
      await resolveSafePushTarget(sub.endpoint, {
        allowLoopbackEndpoint: this.options.webPushAllowLoopbackEndpoint,
        lookupFn: this.options.webPushLookupFn,
      });
    } catch {
      return this.localRes(rpc, 400, { error: 'invalid_webpush_endpoint' });
    }
    const identity = {
      deviceId: origin.deviceId,
      clientPublicKey: origin.clientPublicKey,
      keyEpoch: origin.keyEpoch,
    };
    const result = await coordinator.upsertSubscription(identity, sub, this.readAuthState)
      .catch(() => ({ ok: false as const, status: 503 as const, error: 'host_state_unavailable' }));
    if (!result.ok) return this.localRes(rpc, result.status, { error: result.error });
    return this.localRes(rpc, 200, { ok: true, subscription_id: result.subscription_id });
  }

  private async handleWebPushUnsubscribe(
    rpc: RpcRequestEnvelope,
    origin: RpcOrigin,
  ): Promise<RpcResponseEnvelope> {
    const coordinator = this.options.webPushCoordinator;
    if (!coordinator) return this.localRes(rpc, 503, { error: 'webpush_disabled' });
    const endpoint = rpc.body?.endpoint;
    if (typeof endpoint !== 'string' || !endpoint.trim()) {
      return this.localRes(rpc, 400, { error: 'invalid_endpoint' });
    }
    const identity = {
      deviceId: origin.deviceId,
      clientPublicKey: origin.clientPublicKey,
      keyEpoch: origin.keyEpoch,
    };
    const result = await coordinator.removeOwnSubscription(identity, endpoint, this.readAuthState)
      .catch(() => ({ ok: false as const, status: 503 as const, error: 'host_state_unavailable' }));
    if (!result.ok) return this.localRes(rpc, result.status, { error: result.error });
    return this.localRes(rpc, 200, { ok: true, removed: result.removed });
  }

  async broadcastEvent(
    event: Omit<RpcEventEnvelope, 'schema' | 'kind'>,
    notifySummary?: NotifySummary,
    meta?: SseEventMeta,
  ): Promise<void> {
    const envelope: RpcEventEnvelope = { schema: RPC_SCHEMA, kind: 'event', ...event };
    const auth = await this.reconcileState();
    const sanitizedNotify = notifySummary ? sanitizeNotifySummary(notifySummary) : undefined;
    const eventProjectId = resolveBroadcastProjectScope(envelope, sanitizedNotify, meta);
    const notifierPromise =
      sanitizedNotify && this.options.notifier
        ? this.options.notifier.dispatch(sanitizedNotify)
        : Promise.resolve();
    if (!auth.ok) {
      await Promise.allSettled([notifierPromise]);
      return;
    }
    const state = auth.state;
    const devices = Object.values(state.devices).filter(
      (dev) => !dev.revoked && isProjectAllowed(eventProjectId, dev.allowedProjects),
    );
    const capturedHostEpoch = effectiveHostKeyEpoch(state);
    const capturedHostPub = state.hostKeyPair.publicKey;
    const deliveries = Promise.allSettled(
      devices.map((captured) =>
        this.enqueueDeviceWork(captured.deviceId, () =>
          this.deliverBroadcast(captured, capturedHostEpoch, capturedHostPub, envelope, eventProjectId),
        ),
      ),
    );
    await Promise.allSettled([notifierPromise, deliveries]);
  }

  private async deliverBroadcast(
    captured: PairedRemoteDevice,
    capturedHostEpoch: number,
    capturedHostPub: string,
    envelope: RpcEventEnvelope,
    eventProjectId?: string,
  ): Promise<void> {
    await this.options.beforeBroadcastQueueHook?.(captured.deviceId);
    const auth = await this.reconcileState();
    if (!auth.ok) return;
    const state = auth.state;
    const current = state.devices[captured.deviceId];
    if (
      !current ||
      current.revoked ||
      current.keyEpoch !== captured.keyEpoch ||
      current.clientPublicKey !== captured.clientPublicKey ||
      effectiveHostKeyEpoch(state) !== capturedHostEpoch ||
      state.hostKeyPair.publicKey !== capturedHostPub
    ) {
      this.sessions.delete(captured.deviceId);
      return;
    }
    if (!isProjectAllowed(eventProjectId, current.allowedProjects)) return;
    const session = await this.getOrCreateSessionForDevice(current, state);
    const outbound = projectBroadcastForDevice(envelope, current.role);
    const sealed = await session.seal(outbound);
    await this.options.store.saveChannelWatermarks(
      current.deviceId,
      current.clientPublicKey,
      current.keyEpoch,
      { sendSeq: sealed.seq },
      state.hostKeyPair.publicKey,
    );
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
    if (revokedKeyEpoch !== undefined && this.hasNewerLiveGeneration(deviceId, revokedKeyEpoch)) return;
    const pending = this.options.store.pendingChannelResets[deviceId];
    if (pending && (revokedKeyEpoch === undefined || pending.upToKeyEpoch <= revokedKeyEpoch)) {
      this.sendPendingChannelReset(deviceId, pending);
    } else {
      this.sendRevoke(deviceId, revokedKeyEpoch, 'channel_revoked');
    }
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
    } catch {
      return { webpushCleanupOk: false, webpushCleanupPending: true };
    }
    try {
      const clearStatus = await this.options.store.clearPendingWebPushPurgeStatusAsync(deviceId, revokedKeyEpoch);
      return {
        webpushCleanupOk: true,
        webpushCleanupPending: clearStatus === 'superseded',
      };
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

  private sendRevoke(channelId: string, revokedKeyEpoch?: number, reason?: RevokeChannelReason): void {
    if (this.ws?.readyState !== WebSocket.OPEN) return;
    if (revokedKeyEpoch !== undefined && this.hasNewerLiveGeneration(channelId, revokedKeyEpoch)) return;
    this.ws.send(
      JSON.stringify({
        type: 'revoke_channel',
        host_id: this.options.store.hostId,
        channel_id: channelId,
        ...(reason ? { reason } : {}),
        ...(revokedKeyEpoch !== undefined ? { up_to_key_epoch: revokedKeyEpoch } : {}),
      }),
    );
  }
}
